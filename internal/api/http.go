// Package api exposes a stateless JSON-RPC endpoint and authenticated inputs.
package api

import (
	"bytes"
	"crypto/hmac"
	"encoding/json"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode/utf8"

	"github.com/orangeboyChen/alert-mcp/internal/alert"
	"github.com/orangeboyChen/alert-mcp/internal/events"
	"github.com/orangeboyChen/alert-mcp/internal/grafana"
	"github.com/orangeboyChen/alert-mcp/internal/storage"
)

type server struct {
	db    *storage.Store
	hooks *events.Webhook
}

func Handler(db *storage.Store, hooks *events.Webhook, writeKey, readKey string) http.Handler {
	s := server{db, hooks}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /livez", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /healthz", s.ready)
	mux.HandleFunc("GET /readyz", s.ready)
	mux.HandleFunc("GET /delivery-stats", protect(readKey, s.stats))
	mux.HandleFunc("POST /mcp", protect(readKey, s.rpc))
	mux.HandleFunc("POST /hooks/{topic}", protect(writeKey, s.ingest))
	mux.HandleFunc("POST /grafana/{topic}", protect(writeKey, s.ingest))
	return mux
}

type endpoint func(http.ResponseWriter, *http.Request, []byte)

func protect(key string, next endpoint) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if r.Header.Get("Origin") != "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		if !hmac.Equal([]byte(r.Header.Get("Authorization")), []byte("Bearer "+key)) || key == "" {
			w.Header().Set("WWW-Authenticate", "Bearer")
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		if r.Method == http.MethodGet || r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			next(w, r, nil)
			return
		}
		typ, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
		if typ != "application/json" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 1<<20))
		if err != nil {
			w.WriteHeader(http.StatusRequestEntityTooLarge)
			return
		}
		if !utf8.Valid(body) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		next(w, r, body)
	}
}

func strict(body []byte, v any) bool {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	return dec.Decode(v) == nil && dec.Decode(new(any)) == io.EOF
}

func (s server) ingest(w http.ResponseWriter, r *http.Request, body []byte) {
	topic := r.PathValue("topic")
	var batch []alert.Alert
	var omitted uint64
	if strings.HasPrefix(r.Pattern, "POST /grafana/") {
		group, err := grafana.Decode(topic, body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		batch, omitted = group.Alerts, group.TruncatedAlerts
	} else {
		var v alert.Input
		if !strict(body, &v) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		batch = []alert.Alert{{Input: v, Topic: topic, Source: "webhook"}}
	}
	for _, a := range batch {
		if !a.Valid() {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
	}
	n, err := s.db.Publish(r.Context(), batch)
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	result := object{"accepted": n}
	if omitted > 0 {
		s.db.RecordTruncation(omitted)
		result["truncatedAlerts"] = omitted
	}
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(result)
}

func (s server) ready(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.db == nil || !s.db.Ready(r.Context()) {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s server) stats(w http.ResponseWriter, r *http.Request, _ []byte) {
	v, err := s.db.Stats(r.Context())
	if err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	_ = json.NewEncoder(w).Encode(v)
}
