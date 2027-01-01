package api

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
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
	h.ServeHTTP(w, httptest.NewRequest("GET", "/livez", nil))
	g.Expect(w.Code).To(Equal(204))
	for _, path := range []string{"/readyz", "/healthz"} {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest("GET", path, nil))
		g.Expect(rec.Code).To(Equal(503))
	}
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

func TestCacheableResultsByProtocol(t *testing.T) {
	g := NewWithT(t)
	hooks, err := events.New("receiver.example")
	g.Expect(err).NotTo(HaveOccurred())
	for _, chatGPT := range []bool{false, true} {
		hooks.ChatGPT = chatGPT
		h := Handler(nil, hooks, writeKey, readKey)

		decode := func(body string) object {
			result := object{}
			g.Expect(json.Unmarshal([]byte(body), &result)).To(Succeed())
			g.Expect(result).NotTo(HaveKey("error"))
			g.Expect(result["result"]).To(BeAssignableToTypeOf(object{}))
			return result["result"].(map[string]any)
		}
		expectCache := func(result object) {
			g.Expect(result).To(HaveKeyWithValue("resultType", "complete"))
			g.Expect(result).To(HaveKeyWithValue("ttlMs", float64(0)))
			g.Expect(result).To(HaveKeyWithValue("cacheScope", "private"))
		}
		discover := decode(rpc(h, "server/discover", "{}"))
		expectCache(discover)
		g.Expect(discover["supportedVersions"]).To(ContainElement("2026-07-28"))

		modernParams := `{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}`
		tools := decode(rpc(h, "tools/list", modernParams))
		expectCache(tools)
		g.Expect(tools["tools"]).To(BeEmpty())

		headerResponse := call(h, readKey, "/mcp",
			`{"jsonrpc":"2.0","id":7,"method":"tools/list","params":{}}`,
			"MCP-Protocol-Version", "2026-07-28")
		g.Expect(headerResponse.Code).To(Equal(http.StatusOK))
		expectCache(decode(headerResponse.Body.String()))

		// Legacy clients must keep the original list shape, while successful
		// non-cacheable modern operations must not grow caching fields.
		for _, legacyVersion := range []string{"2025-03-26", "2025-06-18", "2025-11-25"} {
			legacyParams := fmt.Sprintf(`{"_meta":{"io.modelcontextprotocol/protocolVersion":%q}}`, legacyVersion)
			legacy := decode(rpc(h, "tools/list", legacyParams))
			g.Expect(legacy).NotTo(HaveKey("ttlMs"))
			g.Expect(legacy).NotTo(HaveKey("cacheScope"))
			g.Expect(legacy["tools"]).To(BeEmpty())
			if chatGPT {
				g.Expect(legacy).NotTo(HaveKey("resultType"))
			} else {
				g.Expect(legacy).To(HaveKeyWithValue("resultType", "complete"))
			}
		}
		for _, method := range []string{"ping", "events/list"} {
			result := decode(rpc(h, method, modernParams))
			g.Expect(result).To(HaveKeyWithValue("resultType", "complete"))
			g.Expect(result).NotTo(HaveKey("ttlMs"))
			g.Expect(result).NotTo(HaveKey("cacheScope"))
		}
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
	db, err := storage.Open(dsn, "synthetic-disposable-installation-key", cb)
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
	truncated := strings.Replace(group, `"receiver":"example"`, `"truncatedAlerts":4`, 1)
	for _, invalid := range []string{"-1", "1.5", `"4"`} {
		g.Expect(call(h, writeKey, "/grafana/"+topic, strings.Replace(truncated, `"truncatedAlerts":4`, `"truncatedAlerts":`+invalid, 1)).Code).To(Equal(400))
	}
	partial := call(h, writeKey, "/grafana/"+topic, strings.Replace(truncated, "Online", "Synthetic", 1))
	g.Expect(partial.Code).To(Equal(202))
	g.Expect(partial.Body.String()).To(MatchJSON(`{"accepted":0,"truncatedAlerts":4}`))
	probe := func(path, key string) *httptest.ResponseRecorder {
		r := httptest.NewRequest("GET", path, nil)
		r.Header.Set("Authorization", "Bearer "+key)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	report := probe("/delivery-stats", readKey)
	g.Expect(report.Code).To(Equal(200))
	g.Expect(report.Header().Get("Cache-Control")).To(Equal("no-store"))
	g.Expect(report.Body.String()).To(ContainSubstring(`"truncatedAlerts":4`))
	g.Expect(report.Body.String()).To(ContainSubstring(`"partialBatches":1`))
	g.Expect(report.Body.String()).To(ContainSubstring(`"pending":3`))
	for _, sensitive := range []string{secret, topic, "receiver.example", "untrusted", "Queue"} {
		g.Expect(report.Body.String()).NotTo(ContainSubstring(sensitive))
	}
	g.Expect(probe("/delivery-stats", writeKey).Code).To(Equal(401))
	g.Expect(probe("/delivery-stats", readKey).Body.String()).To(ContainSubstring(`"workerOK":false`))
	g.Expect(probe("/readyz", "").Code).To(Equal(503))
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan struct{})
	go func() { defer close(done); db.Run(ctx) }()
	defer func() { cancel(); <-done }()
	g.Eventually(func() int { return probe("/readyz", "").Code }, 3*time.Second).Should(Equal(204))
	g.Expect(probe("/healthz", "").Code).To(Equal(204))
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
	g.Eventually(func() string { return probe("/delivery-stats", readKey).Body.String() }, 3*time.Second).Should(ContainSubstring(`"delivered":3`))
	g.Expect(probe("/delivery-stats", readKey).Body.String()).NotTo(ContainSubstring(topic))
	cancel()
	<-done
	g.Expect(probe("/readyz", "").Code).To(Equal(503))
	db.Close()
	g.Expect(probe("/delivery-stats", readKey).Code).To(Equal(503))
	g.Expect(probe("/healthz", "").Code).To(Equal(503))
	g.Expect(probe("/livez", "").Code).To(Equal(204))
	g.Expect(call(h, writeKey, "/hooks/"+topic, basic).Code).To(Equal(503))
	g.Expect(rpc(h, "events/subscribe", sub)).To(ContainSubstring("-32603"))
	g.Expect(rpc(h, "events/unsubscribe", unsub)).To(ContainSubstring("-32603"))
}

func TestIncidentTransitions(t *testing.T) {
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	g := NewWithT(t)
	cb := receiver{make(chan []byte, 10)}
	hooks, _ := events.New("receiver.example")
	db, err := storage.Open(dsn, "synthetic-disposable-installation-key", cb)
	g.Expect(err).NotTo(HaveOccurred())
	defer db.Close()
	h := Handler(db, hooks, writeKey, readKey)
	topic := rand.Text()
	accept := func(prefix, payload string, want int) {
		t.Helper()
		res := call(h, writeKey, prefix+topic, payload)
		g.Expect(res.Code).To(Equal(202))
		g.Expect(res.Body.String()).To(MatchJSON(fmt.Sprintf(`{"accepted":%d}`, want)))
	}
	g.Expect(call(h, writeKey, "/grafana/"+topic, `{"alerts":[{"status":"firing","labels":{"alertname":"Example"}}]}`).Code).To(Equal(400))
	partial := `{"truncatedAlerts":3,"alerts":[{"status":"firing","labels":{"alertname":"Example"},"startsAt":"2026-01-01T00:00:00Z"}]}`
	for i := range 2 {
		res := call(h, writeKey, "/grafana/"+topic, partial)
		g.Expect(res.Code).To(Equal(202))
		g.Expect(res.Body.String()).To(MatchJSON(fmt.Sprintf(`{"accepted":%d,"truncatedAlerts":3}`, 1-i)))
	}
	for _, status := range []string{"firing", "resolved", "firing"} {
		input := fmt.Sprintf(`{"id":"a","status":"%s","title":"Synthetic"}`, status)
		accept("/hooks/", input, 1)
		accept("/hooks/", input, 0)
	}
	for _, prefix := range []string{"/hooks/", "/grafana/"} {
		for _, v := range []struct {
			status, start string
			want          int
		}{
			{"firing", "2026-02-01T04:00:00Z", 1}, {"resolved", "2026-02-01T04:00:00Z", 1},
			{"firing", "2026-02-02T04:00:00Z", 1}, {"firing", "2026-02-01T05:00:00+01:00", 0},
		} {
			payload := fmt.Sprintf(`{"id":"a","status":"%s","title":"Example","startsAt":"%s"}`, v.status, v.start)
			if prefix == "/grafana/" {
				payload = fmt.Sprintf(`{"alerts":[{"fingerprint":"a","status":"%s","labels":{"alertname":"Example"},"startsAt":"%s"}]}`, v.status, v.start)
			}
			accept(prefix, payload, v.want)
			accept(prefix, payload, 0)
		}
	}
}
