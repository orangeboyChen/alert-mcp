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
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) })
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
	if strings.HasPrefix(r.Pattern, "POST /grafana/") {
		var err error
		batch, err = grafana.Decode(topic, body)
		if err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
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
	w.WriteHeader(http.StatusAccepted)
	_ = json.NewEncoder(w).Encode(object{"accepted": n})
}
