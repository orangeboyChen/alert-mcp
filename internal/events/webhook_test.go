package events

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	. "github.com/onsi/gomega"
)

func TestPolicy(t *testing.T) {
	g := NewWithT(t)
	for _, bad := range []string{"", "https://cb.example", "localhost", "192.0.2.1", "*.example", "bad..example"} {
		_, err := New(bad)
		g.Expect(err).To(HaveOccurred())
	}
	w, err := New("cb.example")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(w.client.CheckRedirect(nil, nil)).To(Equal(http.ErrUseLastResponse))
	g.Expect(w.Allowed("https://cb.example/path?q=1")).To(BeTrue())
	for _, bad := range []string{"https://cb.example", "https://cb.example/x#", "https://cb.example:443/x", "https://u@cb.example/x", "https://other.example/x", "http://cb.example/x", "%"} {
		g.Expect(w.Allowed(bad)).To(BeFalse())
		g.Expect(w.Send(t.Context(), "sub", Endpoint{URL: bad}, "id", nil)).To(Equal(403))
	}
	for _, ip := range []string{"127.0.0.1", "10.0.0.1", "100.64.0.1", "192.0.2.2", "169.254.1.2", "::1", "::ffff:127.0.0.1", "2001:db8::1", "64:ff9b::1", "fc00::1"} {
		g.Expect(public(netip.MustParseAddr(ip))).To(BeFalse(), ip)
	}
}

func TestSyntheticCallbackPolicy(t *testing.T) {
	g := NewWithT(t)
	for _, bad := range []string{"bad", "198.18.0.0/33", "198.18.0.0/15,", ",198.18.0.0/16", "198.18.0.0/14", "0.0.0.0/0", "::/0", "::ffff:198.18.0.0/80", "198.18.0.0/16,10.0.0.0/24", "127.0.0.1/32", "169.254.169.254/32", "fc00::/8"} {
		_, err := NewWithCIDRs("cb.example", bad)
		g.Expect(err).To(HaveOccurred(), bad)
		g.Expect(err.Error()).NotTo(ContainSubstring(bad))
	}
	for _, raw := range []string{"", "   ", "198.18.0.0/15", "::ffff:198.18.0.0/111"} {
		w, err := NewWithCIDRs("cb.example", raw)
		g.Expect(err).NotTo(HaveOccurred())
		for _, candidate := range []string{"198.18.0.0", "198.19.255.255", "::ffff:198.18.0.1"} {
			g.Expect(w.permits(netip.MustParseAddr(candidate))).To(Equal(strings.TrimSpace(raw) != ""), candidate)
		}
		g.Expect(w.permits(netip.AddrFrom4([4]byte{11, 1, 2, 3}))).To(BeTrue())
		for _, blocked := range []string{"127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1", "192.0.2.1"} {
			g.Expect(w.permits(netip.MustParseAddr(blocked))).To(BeFalse(), blocked)
		}
	}
}

func TestSyntheticPinnedDial(t *testing.T) {
	g := NewWithT(t)
	w, err := NewWithCIDRs("cb.example", " 198.18.8.9/24, 198.19.1.0/24 ")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(w.Allowed("https://cb.example/events")).To(BeTrue())
	g.Expect(w.Allowed("https://other.example/events")).To(BeFalse())
	g.Expect(w.Allowed("http://cb.example/events")).To(BeFalse())
	g.Expect(w.client.CheckRedirect(nil, nil)).To(Equal(http.ErrUseLastResponse))
	var targets []string
	var answers []netip.Addr
	dial := w.pinnedDial(func(_ context.Context, network, host string) ([]netip.Addr, error) {
		g.Expect(network).To(Equal("ip"))
		g.Expect(host).To(Equal("cb.example"))
		return answers, nil
	}, func(_ context.Context, _, address string) (net.Conn, error) {
		targets = append(targets, address)
		return nil, nil
	})
	for _, ip := range []string{"198.18.8.1", "::ffff:198.19.1.42"} {
		answers = []netip.Addr{netip.MustParseAddr(ip)}
		_, err = dial(t.Context(), "tcp", "cb.example:443")
		g.Expect(err).NotTo(HaveOccurred())
	}
	g.Expect(targets).To(Equal([]string{"198.18.8.1:443", "198.19.1.42:443"}))
	// A later lookup for the same hostname must independently pass the policy.
	targets = nil
	answers = []netip.Addr{netip.MustParseAddr("198.18.9.1"), netip.MustParseAddr("::ffff:127.0.0.1"), netip.MustParseAddr("169.254.169.254")}
	_, err = dial(t.Context(), "tcp", "cb.example:443")
	g.Expect(err).To(HaveOccurred())
	g.Expect(targets).To(BeEmpty())
}

func TestPinnedDial(t *testing.T) {
	g := NewWithT(t)
	failure := errors.New("unavailable")
	var ips []netip.Addr
	var lookupErr error
	var dialed []string
	w, _ := New("cb.example")
	dial := w.pinnedDial(func(context.Context, string, string) ([]netip.Addr, error) { return ips, lookupErr },
		func(_ context.Context, _, addr string) (net.Conn, error) {
			dialed = append(dialed, addr)
			if len(dialed) == 1 {
				return nil, failure
			}
			return nil, nil
		})
	ctx := t.Context()
	_, err := dial(ctx, "tcp", "bad")
	g.Expect(err).To(HaveOccurred())
	lookupErr = failure
	_, err = dial(ctx, "tcp", "cb.example:443")
	g.Expect(err).To(MatchError(failure))
	lookupErr = nil
	ips = []netip.Addr{netip.IPv4Unspecified()}
	_, err = dial(ctx, "tcp", "cb.example:443")
	g.Expect(err).To(HaveOccurred())
	ips = append(ips, netip.AddrFrom4([4]byte{11, 1, 2, 3}))
	_, err = dial(ctx, "tcp", "cb.example:443")
	g.Expect(err).To(MatchError(failure))
	_, err = dial(ctx, "tcp", "cb.example:443")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(dialed).To(Equal([]string{ips[1].String() + ":443", ips[1].String() + ":443"}))
}

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSignedCallbacks(t *testing.T) {
	g := NewWithT(t)
	w, err := NewWithCIDRs("cb.example", "198.18.0.0/15")
	g.Expect(err).NotTo(HaveOccurred())
	e := Endpoint{URL: "https://cb.example/inbox", Secret: []byte("synthetic-secret-for-tests-only")}
	received := make(chan http.Header, 8)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		id, stamp := r.Header.Get("Webhook-Id"), r.Header.Get("Webhook-Timestamp")
		mac := hmac.New(sha256.New, e.Secret)
		_, _ = mac.Write(append([]byte(id+"."+stamp+"."), body...))
		if r.Method != "POST" || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("X-MCP-Subscription-Id") != "sub" || stamp == "" || r.Header.Get("Webhook-Signature") != "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
			rw.WriteHeader(403)
			return
		}
		received <- r.Header
		var v struct{ Type, Challenge string }
		_ = json.Unmarshal(body, &v)
		switch r.URL.Path {
		case "/inbox":
			if v.Type == "verification" {
				_ = json.NewEncoder(rw).Encode(map[string]string{"challenge": v.Challenge})
				return
			}
			rw.WriteHeader(202)
		case "/retry":
			if len(received) == 1 {
				rw.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			rw.WriteHeader(http.StatusNoContent)
		case "/redirect":
			http.Redirect(rw, r, "/inbox", http.StatusTemporaryRedirect)
		case "/large":
			_, _ = io.WriteString(rw, strings.Repeat("x", 4097))
		default:
			_, _ = io.WriteString(rw, `{"challenge":"wrong"}`)
		}
	}))
	defer srv.Close()
	w.RouteForTest(srv)
	g.Expect(w.Verify(t.Context(), "sub", e)).To(BeEmpty())
	g.Expect((<-received).Get("Webhook-Id")).To(HavePrefix("msg_verification_"))
	g.Expect(w.Send(t.Context(), "sub", e, "msg_test", []byte(`{"eventId":"synthetic"}`))).To(Equal(202))
	g.Expect((<-received).Get("Webhook-Id")).To(Equal("msg_test"))
	// A queue retry keeps its ID and body but gets a fresh timestamp and HMAC.
	e.URL = "https://cb.example/retry"
	for _, chatGPT := range []bool{false, true} {
		w.ChatGPT = chatGPT
		body := []byte(`{"eventId":"evt_synthetic"}`)
		g.Expect(w.Send(t.Context(), "sub", e, "msg_retry", body)).To(Equal(503))
		time.Sleep(time.Until(time.Now().Truncate(time.Second).Add(time.Second)))
		g.Expect(w.Send(t.Context(), "sub", e, "msg_retry", body)).To(Equal(204))
		first, second := <-received, <-received
		g.Expect(first.Get("Webhook-Id")).To(Equal(second.Get("Webhook-Id")))
		g.Expect(second.Get("Webhook-Id")).To(Equal(map[bool]string{true: "evt_synthetic", false: "msg_retry"}[chatGPT]))
		g.Expect(first.Get("Webhook-Timestamp")).NotTo(Equal(second.Get("Webhook-Timestamp")))
		g.Expect(first.Get("Webhook-Signature")).NotTo(Equal(second.Get("Webhook-Signature")))
	}
	g.Expect(w.Send(t.Context(), "sub", e, "msg_invalid", nil)).To(BeZero())
	for _, path := range []string{"wrong", "redirect", "large"} {
		e.URL = "https://cb.example/" + path
		g.Expect(w.Verify(t.Context(), "sub", e)).To(Equal("challenge_failed"))
	}
	for cause, want := range map[error]string{context.DeadlineExceeded: "timeout", &tls.CertificateVerificationError{Err: errors.New("cert")}: "tls_error", errors.New("private information"): "connection_refused"} {
		w.client.Transport = roundTrip(func(*http.Request) (*http.Response, error) { return nil, cause })
		g.Expect(w.Verify(t.Context(), "sub", e)).To(Equal(want))
	}
	g.Expect(w.client.Timeout).To(BeNumerically("<=", 10*time.Second))
}

func (w *Webhook) RouteForTest(srv *httptest.Server) {
	// Route the allowlisted test origin to the in-process TLS receiver.
	tr := srv.Client().Transport
	w.client.Transport = roundTrip(func(r *http.Request) (*http.Response, error) {
		r.URL.Host = srv.Listener.Addr().String()
		return tr.RoundTrip(r)
	})
}
