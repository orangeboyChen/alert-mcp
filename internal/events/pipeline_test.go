package events_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/alert-mcp/internal/api"
	"github.com/orangeboyChen/alert-mcp/internal/events"
	"github.com/orangeboyChen/alert-mcp/internal/storage"
)

// Exercise both HTTP boundaries, including the subscription handshake and the
// asynchronous PostgreSQL worker. Only the receiver's network address is local.
func TestSignedPipeline(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	for _, profile := range []string{"beta", "chatgpt"} {
		t.Run(profile, func(t *testing.T) { signedPipeline(t, dsn, profile == "chatgpt") })
	}
}

func signedPipeline(t *testing.T, dsn string, chatGPT bool) {
	g := NewWithT(t)
	secret := []byte(rand.Text())
	type message struct {
		Body         []byte
		WebhookID    string
		Subscription string
	}
	inbox := make(chan message, 12)
	var rejectNext atomic.Bool
	var signingKey atomic.Value
	signingKey.Store(secret)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		signature := hmac.New(sha256.New, signingKey.Load().([]byte))
		_, _ = io.WriteString(signature, r.Header.Get("Webhook-Id")+"."+r.Header.Get("Webhook-Timestamp")+".")
		_, _ = signature.Write(raw)
		expected := "v1," + base64.StdEncoding.EncodeToString(signature.Sum(nil))
		signatures := strings.Fields(r.Header.Get("Webhook-Signature"))
		if len(signatures) == 0 || !hmac.Equal([]byte(expected), []byte(signatures[0])) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var control struct{ Challenge string }
		_ = json.Unmarshal(raw, &control)
		inbox <- message{raw, r.Header.Get("Webhook-Id"), r.Header.Get("X-MCP-Subscription-Id")}
		if control.Challenge != "" {
			_ = json.NewEncoder(w).Encode(map[string]string{"challenge": control.Challenge})
			return
		}
		old := hmac.New(sha256.New, secret)
		_, _ = io.WriteString(old, r.Header.Get("Webhook-Id")+"."+r.Header.Get("Webhook-Timestamp")+".")
		_, _ = old.Write(raw)
		if len(signatures) != 2 || signatures[1] != "v1,"+base64.StdEncoding.EncodeToString(old.Sum(nil)) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if rejectNext.Swap(false) {
			w.WriteHeader(http.StatusGone)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()
	hooks, _ := events.New("receiver.example")
	hooks.ChatGPT = chatGPT
	hooks.RouteForTest(receiver)
	read, write := rand.Text(), rand.Text()
	db, err := storage.Open(dsn, "synthetic-disposable-installation-key", hooks)
	g.Expect(err).NotTo(HaveOccurred())
	defer func() { db.Close() }()
	server := httptest.NewTLSServer(api.Handler(db, hooks, write, read))
	defer func() { server.Close() }()

	post := func(path, key string, payload any) []byte {
		raw, err := json.Marshal(payload)
		g.Expect(err).NotTo(HaveOccurred())
		req, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+path, bytes.NewReader(raw))
		g.Expect(err).NotTo(HaveOccurred())
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		resp, err := server.Client().Do(req)
		g.Expect(err).NotTo(HaveOccurred())
		defer func() { _ = resp.Body.Close() }()
		g.Expect(resp.StatusCode).To(BeNumerically("<", 300))
		data, err := io.ReadAll(resp.Body)
		g.Expect(err).NotTo(HaveOccurred())
		return data
	}
	topic := rand.Text()
	rpc := func(method string, params any) []byte {
		t.Helper()
		return post("/mcp", read, map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params})
	}
	for _, version := range []string{"2025-03-26", "2025-06-18", "2025-11-25", "2026-07-28"} {
		init := rpc("initialize", map[string]string{"protocolVersion": version})
		g.Expect(init).To(ContainSubstring(version))
		g.Expect(init).To(ContainSubstring(`"tools":{}`))
		g.Expect(init).To(ContainSubstring(`"events":{}`))
	}
	discovery := rpc("server/discover", map[string]any{})
	g.Expect(discovery).To(ContainSubstring("2026-07-28"))
	g.Expect(discovery).To(ContainSubstring("io.modelcontextprotocol/events"))
	g.Expect(discovery).To(ContainSubstring("resultType"))
	g.Expect(rpc("tools/list", map[string]any{})).To(ContainSubstring(`"tools":[]`))
	catalog := rpc("events/list", map[string]any{})
	g.Expect(catalog).To(ContainSubstring("alert.received"))
	g.Expect(catalog).To(ContainSubstring(`"delivery":["webhook"]`))
	if chatGPT {
		g.Expect(catalog).NotTo(ContainSubstring("resultType"))
	}
	g.Expect(rpc("events/list", map[string]any{"_meta": map[string]string{"io.modelcontextprotocol/protocolVersion": "2026-07-28"}})).To(ContainSubstring("resultType"))
	const url = "https://receiver.example/alerts"
	args := map[string]any{
		"name": "alert.received", "arguments": map[string]string{"topic": topic},
		"delivery": map[string]string{"mode": "webhook", "url": url, "secret": "whsec_" + base64.StdEncoding.EncodeToString(secret)},
	}
	// An unregistered signing key must fail the challenge without creating a grant.
	delivery := args["delivery"].(map[string]string)
	registered := delivery["secret"]
	delivery["secret"] = "whsec_" + base64.StdEncoding.EncodeToString([]byte(rand.Text()))
	failed := rpc("events/subscribe", args)
	if chatGPT {
		g.Expect(failed).To(ContainSubstring("-32015"))
	} else {
		g.Expect(failed).To(ContainSubstring("-32027"))
	}
	g.Expect(failed).To(ContainSubstring("challenge_failed"))
	delivery["secret"] = registered
	data := rpc("events/subscribe", args)
	var grant struct{ Result struct{ ID string } }
	g.Expect(json.Unmarshal(data, &grant)).To(Succeed())
	g.Expect(grant.Result.ID).To(HavePrefix("sub_"))
	var challenge message
	g.Expect(inbox).To(Receive(&challenge))
	g.Expect(challenge.Subscription).To(Equal(grant.Result.ID))
	g.Expect(challenge.Body).To(ContainSubstring("verification"))
	// A failed rotation must leave the old subscription and its grant intact.
	delivery["secret"] = "whsec_" + base64.StdEncoding.EncodeToString([]byte(rand.Text()))
	g.Expect(rpc("events/subscribe", args)).To(ContainSubstring("challenge_failed"))
	delivery["secret"] = registered
	g.Expect(rpc("events/subscribe", args)).To(ContainSubstring(grant.Result.ID))
	g.Expect(inbox).To(BeEmpty())

	rotated := []byte(rand.Text())
	signingKey.Store(rotated)
	delivery["secret"] = "whsec_" + base64.StdEncoding.EncodeToString(rotated)
	g.Expect(rpc("events/subscribe", args)).To(ContainSubstring(grant.Result.ID))
	g.Expect(inbox).To(Receive(&challenge))
	g.Expect(challenge.Body).To(ContainSubstring("verification"))
	g.Expect(rpc("events/subscribe", args)).To(ContainSubstring(grant.Result.ID))
	g.Expect(inbox).To(BeEmpty())

	// Queue two messages before the worker starts. The first is stale.
	publish := func(id string, accepted int) {
		t.Helper()
		body := map[string]string{"id": id, "status": "firing", "title": "Queue"}
		g.Expect(post("/hooks/"+topic, write, body)).To(MatchJSON(fmt.Sprintf(`{"accepted":%d}`, accepted)))
	}
	rejectNext.Store(true)
	publish("stale", 1)
	publish("queued", 1)
	publish("queued", 0)

	// Restart with encrypted jobs pending. Deliver before any client refresh.
	server.Close()
	db.Close()
	bad, err := storage.Open(dsn, rand.Text()+rand.Text(), hooks)
	g.Expect(err).To(HaveOccurred())
	g.Expect(bad).To(BeNil())
	db, err = storage.Open(dsn, "synthetic-disposable-installation-key", hooks)
	g.Expect(err).NotTo(HaveOccurred())
	former := read
	read = rand.Text()
	server = httptest.NewTLSServer(api.Handler(db, hooks, write, read))
	req, err := http.NewRequestWithContext(t.Context(), "POST", server.URL+"/mcp", nil)
	g.Expect(err).NotTo(HaveOccurred())
	req.Header.Set("Authorization", "Bearer "+former)
	resp, err := server.Client().Do(req)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(resp.Body.Close()).To(Succeed())
	g.Expect(resp.StatusCode).To(Equal(http.StatusUnauthorized))
	g.Expect(rpc("events/list", map[string]any{})).To(ContainSubstring("alert.received"))

	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); db.Run(ctx) }()
	defer func() { cancel(); <-done }()

	receive := func(source, id, status string) {
		t.Helper()
		var delivered message
		g.Eventually(inbox, 5*time.Second).Should(Receive(&delivered))
		g.Expect(delivered.Subscription).To(Equal(grant.Result.ID))
		var event struct {
			Name, EventID string
			Data          struct{ Topic, Source, ID, Status, Title string }
		}
		g.Expect(json.Unmarshal(delivered.Body, &event)).To(Succeed())
		g.Expect(event.Name).To(Equal("alert.received"))
		g.Expect(event.EventID).NotTo(BeEmpty())
		if chatGPT {
			g.Expect(delivered.WebhookID).To(Equal(event.EventID))
		} else {
			g.Expect(delivered.WebhookID).To(HavePrefix("msg_"))
			g.Expect(delivered.WebhookID).NotTo(Equal(event.EventID))
		}
		g.Expect(event.Data.Topic).To(Equal(topic))
		g.Expect(event.Data.Source).To(Equal(source))
		g.Expect(event.Data.ID).To(Equal(id))
		g.Expect(event.Data.Status).To(Equal(status))
		g.Expect(event.Data.Title).To(Equal("Queue"))
	}
	receive("webhook", "stale", "firing")
	receive("webhook", "queued", "firing")

	g.Expect(rpc("events/subscribe", args)).To(ContainSubstring(grant.Result.ID))
	g.Expect(inbox).To(BeEmpty())

	batch := map[string]any{"alerts": []map[string]any{
		{"fingerprint": "queue-1", "labels": map[string]string{"alertname": "Queue"}, "status": "resolved",
			"startsAt": "2026-01-01T00:00:00Z", "endsAt": "2026-01-01T01:00:00Z"},
	}}
	g.Expect(post("/grafana/"+topic, write, batch)).To(MatchJSON(`{"accepted":1}`))
	receive("grafana", "queue-1", "resolved")

	args["delivery"] = map[string]string{"url": url}
	if chatGPT {
		for range 2 {
			g.Expect(rpc("events/unsubscribe", args)).To(MatchJSON(`{"jsonrpc":"2.0","id":1,"result":{}}`))
		}
	} else {
		g.Expect(rpc("events/unsubscribe", args)).To(MatchJSON(`{"jsonrpc":"2.0","id":1,"result":{"resultType":"complete"}}`))
		g.Expect(rpc("events/unsubscribe", args)).To(ContainSubstring("-32023"))
	}
	publish("after-unsubscribe", 1)
	g.Consistently(inbox, 1200*time.Millisecond).ShouldNot(Receive())
}
