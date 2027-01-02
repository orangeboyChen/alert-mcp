package events_test

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/alert-mcp/internal/api"
	"github.com/orangeboyChen/alert-mcp/internal/events"
	"github.com/orangeboyChen/alert-mcp/internal/storage"
)

func TestMultipleReceiverProfilesShareAnInstallation(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	g := NewWithT(t)
	type delivery struct {
		ID, EventID, SubscriptionID string
	}
	inbox := make(chan delivery, 2)
	secret := []byte(rand.Text())
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		raw, err := io.ReadAll(r.Body)
		id, stamp := r.Header.Get("Webhook-Id"), r.Header.Get("Webhook-Timestamp")
		mac := hmac.New(sha256.New, secret)
		_, _ = io.WriteString(mac, id+"."+stamp+".")
		_, _ = mac.Write(raw)
		if err != nil || !hmac.Equal([]byte(r.Header.Get("Webhook-Signature")), []byte("v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)))) {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		var obj struct{ Challenge, EventID string }
		if json.Unmarshal(raw, &obj) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if obj.Challenge != "" {
			_ = json.NewEncoder(w).Encode(map[string]string{"challenge": obj.Challenge})
			return
		}
		inbox <- delivery{id, obj.EventID, r.Header.Get("X-MCP-Subscription-Id")}
		w.WriteHeader(http.StatusNoContent)
	}))
	defer receiver.Close()

	const legacy = "https://chat.example/inbound"
	const beta = "https://agent.example:54443/inbound"
	hooks, err := events.NewConfigured("", "chatgpt", "https://chat.example=chatgpt,https://agent.example:54443=beta", "")
	g.Expect(err).NotTo(HaveOccurred())
	hooks.RouteForTest(receiver)
	db, err := storage.Open(dsn, "synthetic-disposable-installation-key", hooks)
	g.Expect(err).NotTo(HaveOccurred())
	defer db.Close()
	read, write := rand.Text(), rand.Text()
	h := api.Handler(db, hooks, write, read)
	request := func(path, key string, payload any) *httptest.ResponseRecorder {
		t.Helper()
		raw, err := json.Marshal(payload)
		g.Expect(err).NotTo(HaveOccurred())
		req := httptest.NewRequestWithContext(t.Context(), http.MethodPost, path, bytes.NewReader(raw))
		req.Header.Set("Authorization", "Bearer "+key)
		req.Header.Set("Content-Type", "application/json")
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		g.Expect(w.Code).To(BeNumerically("<", 300), w.Body.String())
		return w
	}
	topic := rand.Text()
	rpc := func(method, callback string, key []byte) string {
		t.Helper()
		dest := map[string]string{"mode": "webhook", "url": callback}
		if key != nil {
			dest["secret"] = "whsec_" + base64.StdEncoding.EncodeToString(key)
		}
		params := map[string]any{"name": "alert.received", "arguments": map[string]string{"topic": topic}, "delivery": dest}
		return request("/mcp", read, map[string]any{"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).Body.String()
	}
	g.Expect(rpc("events/subscribe", legacy, []byte(rand.Text()))).To(ContainSubstring("-32015"))
	g.Expect(rpc("events/subscribe", beta, []byte(rand.Text()))).To(ContainSubstring("-32027"))
	ids := map[string]string{}
	for _, callback := range []string{legacy, beta} {
		var grant struct{ Result struct{ ID string } }
		result := rpc("events/subscribe", callback, secret)
		if callback == beta {
			g.Expect(result).To(ContainSubstring(`"resultType":"complete"`))
		} else {
			g.Expect(result).NotTo(ContainSubstring("resultType"))
		}
		g.Expect(json.Unmarshal([]byte(result), &grant)).To(Succeed())
		g.Expect(grant.Result.ID).To(HavePrefix("sub_"))
		ids[callback] = grant.Result.ID
	}
	g.Expect(ids[legacy]).NotTo(Equal(ids[beta]))
	request("/hooks/"+topic, write, map[string]string{"id": "multi", "status": "firing", "title": "Synthetic"})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); db.Run(ctx) }()
	defer func() { cancel(); <-done }()
	got := map[string]delivery{}
	for range 2 {
		var event delivery
		g.Eventually(inbox, 5*time.Second).Should(Receive(&event))
		got[event.SubscriptionID] = event
	}
	g.Expect(got[ids[legacy]].ID).To(HavePrefix("evt_"))
	g.Expect(got[ids[legacy]].ID).To(Equal(got[ids[legacy]].EventID))
	g.Expect(got[ids[beta]].ID).To(HavePrefix("msg_"))
	g.Expect(got[ids[beta]].EventID).To(Equal(got[ids[legacy]].EventID))
	g.Expect(rpc("events/unsubscribe", legacy, nil)).NotTo(ContainSubstring("error"))
	g.Expect(rpc("events/unsubscribe", legacy, nil)).NotTo(ContainSubstring("error"))
	g.Expect(rpc("events/unsubscribe", beta, nil)).NotTo(ContainSubstring("error"))
	g.Expect(rpc("events/unsubscribe", beta, nil)).To(ContainSubstring("-32023"))
}
