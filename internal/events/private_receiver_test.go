package events

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	. "github.com/onsi/gomega"
)

func TestPrivateReceiverPolicy(t *testing.T) {
	g := NewWithT(t)
	w, err := NewConfigured("", "", "https://agent.example:54443=beta", "198.18.0.0/15")
	g.Expect(err).NotTo(HaveOccurred())
	legacy, err := NewWithCIDRs("agent.example", "198.18.0.0/15")
	g.Expect(err).NotTo(HaveOccurred())
	var answers []netip.Addr
	var dialed []string
	lookup := func(context.Context, string, string) ([]netip.Addr, error) { return answers, nil }
	dial := func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		return nil, nil
	}
	for _, ip := range []string{"10.23.45.67", "192.168.12.34", "172.16.1.1", "fd00::42", "::ffff:10.0.0.1"} {
		answers = []netip.Addr{netip.MustParseAddr(ip)}
		dialed = nil
		_, err = w.pinnedDial(lookup, dial)(t.Context(), "tcp", "agent.example:54443")
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(dialed).To(Equal([]string{net.JoinHostPort(answers[0].Unmap().String(), "54443")}))
		dialed = nil
		_, err = legacy.pinnedDial(lookup, dial)(t.Context(), "tcp", "agent.example:443")
		g.Expect(err).To(MatchError(errCallbackAddress))
		g.Expect(dialed).To(BeEmpty())
	}
	for _, ip := range []string{"127.0.0.1", "::1", "169.254.169.254", "fe80::1", "100.100.100.200", "192.0.2.1", "0.0.0.0", "::ffff:127.0.0.1", "2001:db8::1", "fd00::1%eth0"} {
		answers = []netip.Addr{netip.MustParseAddr(ip)}
		dialed = nil
		_, err = w.pinnedDial(lookup, dial)(t.Context(), "tcp", "agent.example:54443")
		g.Expect(err).To(MatchError(errCallbackAddress), ip)
		g.Expect(dialed).To(BeEmpty())
	}
	answers = []netip.Addr{netip.MustParseAddr("10.23.45.67")}
	for _, origin := range []string{"different.example:54443", "agent.example:443"} {
		_, err := w.pinnedDial(lookup, dial)(t.Context(), "tcp", origin)
		g.Expect(err).To(MatchError(errCallbackOrigin))
		g.Expect(dialed).To(BeEmpty())
	}
	for _, ip := range []string{"11.1.2.3", "198.18.1.2"} {
		answers = []netip.Addr{netip.MustParseAddr(ip)}
		_, err := w.pinnedDial(lookup, dial)(t.Context(), "tcp", "agent.example:54443")
		g.Expect(err).NotTo(HaveOccurred())
	}
}

func TestPrivateReceiverSignedChallenge(t *testing.T) {
	g := NewWithT(t)
	secret := []byte("synthetic-private-receiver-test-secret")
	received := make(chan string, 1)
	srv := httptest.NewTLSServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, secret)
		_, _ = io.WriteString(mac, r.Header.Get("Webhook-Id")+"."+r.Header.Get("Webhook-Timestamp")+".")
		_, _ = mac.Write(raw)
		if r.Header.Get("Webhook-Signature") != "v1,"+base64.StdEncoding.EncodeToString(mac.Sum(nil)) {
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		var body struct{ Challenge string }
		_ = json.Unmarshal(raw, &body)
		received <- r.TLS.ServerName
		_ = json.NewEncoder(rw).Encode(map[string]string{"challenge": body.Challenge})
	}))
	defer srv.Close()
	const host = "example.com" // httptest certificate includes this DNS name.
	w, err := NewConfigured("", "", "https://"+host+":54443=beta", "")
	g.Expect(err).NotTo(HaveOccurred())
	transport := w.client.Transport.(*http.Transport)
	transport.TLSClientConfig = srv.Client().Transport.(*http.Transport).TLSClientConfig.Clone()
	transport.DialContext = w.pinnedDial(
		func(_ context.Context, _, hostname string) ([]netip.Addr, error) {
			g.Expect(hostname).To(Equal(host))
			return []netip.Addr{netip.MustParseAddr("10.23.45.67")}, nil
		},
		func(ctx context.Context, network, address string) (net.Conn, error) {
			g.Expect(address).To(Equal("10.23.45.67:54443"))
			return new(net.Dialer).DialContext(ctx, network, srv.Listener.Addr().String())
		},
	)
	g.Expect(w.Verify(t.Context(), "synthetic-sub", Endpoint{URL: "https://" + host + ":54443/receive", Secret: secret})).To(BeEmpty())
	g.Expect(<-received).To(Equal(host))
	g.Expect(w.client.CheckRedirect(nil, nil)).To(Equal(http.ErrUseLastResponse))
}

func TestSanitizedCallbackDiagnostics(t *testing.T) {
	g := NewWithT(t)
	g.Expect(callbackFailureReason(errCallbackOrigin)).To(Equal("origin_policy"))
	g.Expect(callbackFailureReason(errCallbackAddress)).To(Equal("address_rejected"))
	g.Expect(callbackFailureReason(&net.DNSError{Err: "untrusted URL and token"})).To(Equal("dns_error"))
	g.Expect(callbackFailureReason(errors.New("untrusted URL and token"))).To(Equal("connection_error"))
}
