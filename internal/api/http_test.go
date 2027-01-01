package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/alert-mcp/internal/events"
	"github.com/orangeboyChen/alert-mcp/internal/storage"
)

const (
	writeKey = "writer"
	readKey  = "subscriber"
	origin   = "https://receiver.example"
)

func call(h http.Handler, key, path, body string, extra ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest("POST", path, strings.NewReader(body))
	r.Header.Set("Authorization", "Bearer "+key)
	r.Header.Set("Content-Type", "application/json; charset=utf-8")
	if len(extra) == 2 {
		r.Header.Set(extra[0], extra[1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func rpc(h http.Handler, method, params string) string {
	return call(h, readKey, "/mcp", `{"jsonrpc":"2.0","id":7,"method":"`+method+`","params":`+params+`}`).Body.String()
}

func TestTransport(t *testing.T) {
	g := NewWithT(t)
	hooks, _ := events.New("receiver.example")
	h := Handler(nil, hooks, writeKey, readKey)
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/healthz", nil))
	g.Expect(w.Code).To(Equal(204))
	g.Expect(call(h, readKey, "/hooks/demo", "{}").Code).To(Equal(401))
	g.Expect(call(h, writeKey, "/mcp", "{}").Code).To(Equal(401))
	g.Expect(call(h, readKey, "/mcp", "{}", "Origin", origin).Code).To(Equal(403))
	g.Expect(call(h, readKey, "/mcp", "{}", "Content-Type", "text/plain").Code).To(Equal(415))
	g.Expect(call(h, readKey, "/mcp", strings.Repeat("a", 1<<21)).Code).To(Equal(413))
	g.Expect(call(h, readKey, "/mcp", "\xff").Code).To(Equal(400))
	g.Expect(call(h, readKey, "/mcp", `{"jsonrpc":"2.0","method":"notifications/initialized"}`).Code).To(Equal(202))
	for _, body := range []string{"{", "{}", `{"jsonrpc":"2.0","id":false,"method":"ping"}`} {
		g.Expect(call(h, readKey, "/mcp", body).Body.String()).To(ContainSubstring("error"))
	}
	for method, field := range map[string]string{
		"initialize": "protocolVersion", "server/discover": "io.modelcontextprotocol/events", "ping": "resultType", "tools/list": "[]", "events/list": "alert.received", "events/poll": "-32601"} {
		g.Expect(rpc(h, method, "{}")).To(ContainSubstring(field))
	}
	g.Expect(rpc(h, "initialize", `{"protocolVersion":"2025-06-18"}`)).To(ContainSubstring("2025-06-18"))
	for _, input := range []string{"{}", `{"unknown":true}`, `{"id":"x","title":"a","status":"error"}`, `{"id":"x","title":"a","status":"firing","message":"` + strings.Repeat("a", 250000) + `"}`} {
		g.Expect(call(h, writeKey, "/hooks/demo", input).Code).To(Equal(400))
	}
	for _, input := range []string{"{}", `{"alerts":[{}]}`, `{"alerts":[{"startsAt":"invalid"}]}`} {
		g.Expect(call(h, writeKey, "/grafana/demo", input).Code).To(Equal(400))
	}
	for _, input := range []string{"{}", `{"name":"other"}`, `{"name":"alert.received","id":"unknown"}`, `{"name":"alert.received"}`} {
		g.Expect(rpc(h, "events/subscribe", input)).To(ContainSubstring("error"))
	}
	for _, field := range []string{"", `"mode":"push",`, `"mode":"webhook","secret":"bad",`} {
		g.Expect(rpc(h, "events/subscribe", `{"name":"alert.received","arguments":{"topic":"test"},"delivery":{`+field+`"url":"https://receiver.example/in"}}`)).To(ContainSubstring("error"))
	}
}

type receiver struct{ messages chan []byte }

func (c receiver) Verify(_ context.Context, _ string, e events.Endpoint) string {
	if strings.HasSuffix(e.URL, "failed") {
		return "challenge_failed"
	}
	return ""
}
func (c receiver) Send(_ context.Context, _ string, _ events.Endpoint, _ string, data []byte) int {
	c.messages <- data
	return 200
}

func TestHTTPToQueue(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	g := NewWithT(t)
	cb := receiver{make(chan []byte, 10)}
	hooks, _ := events.New("receiver.example")
	db, err := storage.Open(dsn, rand.Text(), cb)
	g.Expect(err).NotTo(HaveOccurred())
	defer db.Close()
	h := Handler(db, hooks, writeKey, readKey)
	topic := rand.Text()
	secret := "whsec_" + base64.StdEncoding.EncodeToString([]byte(rand.Text()))
	key := `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"},"name":"alert.received","arguments":{"topic":"` + topic + `"},"delivery":{"url":"https://receiver.example/in"`
	unsub := key + `}}`
	sub := key + `,"mode":"webhook","secret":"` + secret + `"},"ttlMs":60000,"cursor":null}`
	g.Expect(rpc(h, "events/subscribe", strings.Replace(sub, "/in", "/failed", 1))).To(ContainSubstring("-32027"))
	g.Expect(rpc(h, "events/unsubscribe", sub)).To(ContainSubstring("-32602"))
	for range 2 {
		grant := rpc(h, "events/subscribe", sub)
		g.Expect(grant).To(ContainSubstring("refreshBefore"))
		g.Expect(grant).NotTo(ContainSubstring(secret))
	}
	basic := `{"id":"abc","status":"firing","title":"Queue","message":"untrusted"}`
	for i := range 2 {
		w := call(h, writeKey, "/hooks/"+topic, basic)
		g.Expect(w.Code).To(Equal(202))
		g.Expect(w.Body.String()).To(MatchJSON([]string{`{"accepted":1}`, `{"accepted":0}`}[i]))
	}
	group := `{"status":"firing","receiver":"example","alerts":[
 {"labels":{"alertname":"Offline"},"startsAt":"2026-01-01T00:00:00Z","endsAt":"0001-01-01T00:00:00Z","annotations":{"summary":"Report"}},
 {"fingerprint":"abc","status":"resolved","labels":{"service":"demo"},"annotations":{"summary":"Online","description":"OK"},"startsAt":"2026-01-01T00:00:00Z","endsAt":"2026-01-01T01:00:00Z"}]}`
	g.Expect(call(h, writeKey, "/grafana/"+topic, strings.Replace(group, "resolved", "invalid", 1)).Code).To(Equal(400))
	g.Expect(call(h, writeKey, "/grafana/"+topic, group).Body.String()).To(MatchJSON(`{"accepted":2}`))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); db.Run(ctx) }()
	defer func() { cancel(); <-done }()
	var titles []string
	for range 3 {
		var msg []byte
		g.Eventually(cb.messages, 3*time.Second).Should(Receive(&msg))
		var v struct {
			Data struct {
				Topic, Title, Status, Message string
				Labels                        map[string]string
			}
		}
		g.Expect(json.Unmarshal(msg, &v)).To(Succeed())
		g.Expect(v.Data.Topic).To(Equal(topic))
		if v.Data.Title == "Online" {
			g.Expect(v.Data.Status).To(Equal("resolved"))
			g.Expect(v.Data.Labels["service"]).To(Equal("demo"))
			g.Expect(v.Data.Message).To(Equal("OK"))
		}
		titles = append(titles, v.Data.Title)
	}
	g.Expect(titles).To(ConsistOf("Queue", "Offline", "Online"))
	g.Expect(rpc(h, "events/unsubscribe", unsub)).To(ContainSubstring("complete"))
	g.Expect(rpc(h, "events/unsubscribe", unsub)).To(ContainSubstring("-32023"))
	cancel()
	<-done
	db.Close()
	g.Expect(call(h, writeKey, "/hooks/"+topic, basic).Code).To(Equal(503))
	g.Expect(rpc(h, "events/subscribe", sub)).To(ContainSubstring("-32603"))
	g.Expect(rpc(h, "events/unsubscribe", unsub)).To(ContainSubstring("-32603"))
}
