package events

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
)

func TestConfiguredReceivers(t *testing.T) {
	g := NewWithT(t)
	w, err := NewConfigured("", "chatgpt", "https://chat.example=chatgpt, https://selfhost.example:54443=beta", "")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(w.ChatGPT).To(BeTrue())
	for raw, want := range map[string]bool{
		"https://chat.example/inbound":           true,
		"https://chat.example:443/inbound":       true,
		"https://selfhost.example:54443/inbound": false,
	} {
		chatGPT, allowed := w.ReceiverProfile(raw)
		g.Expect(allowed).To(BeTrue(), raw)
		g.Expect(chatGPT).To(Equal(want), raw)
	}
	for _, raw := range []string{
		"https://selfhost.example/inbound", "https://selfhost.example:54444/inbound",
		"https://chat.example:54443/inbound", "https://other.example/inbound",
		"https://chat.example/inbound#", "https://chat.example", "https://chat.example/inbound?" + strings.Repeat("a", 2048),
	} {
		g.Expect(w.Allowed(raw)).To(BeFalse(), raw)
	}
	for _, invalid := range []string{
		" ", "https://selfhost.example:54443", "https://selfhost.example:54443=",
		"https://selfhost.example:54443=unknown", "http://selfhost.example=beta",
		"https://selfhost.example:0=beta", "https://selfhost.example:65536=beta",
		"https://selfhost.example:0443=beta", "https://127.0.0.1=beta",
		"https://selfhost.example/path=beta", "https://selfhost.example?=beta",
		"https://selfhost.example#=beta", "https://user@selfhost.example=beta",
		"https://selfhost.example=beta,https://selfhost.example:443=chatgpt",
		"https://*.example=beta", "https://selfhost.example=beta,", "https://bad.example:abc=beta",
	} {
		_, err := NewConfigured("", "", invalid, "")
		g.Expect(err).To(HaveOccurred(), invalid)
	}
	_, err = NewConfigured("chat.example", "", "https://selfhost.example=beta", "")
	g.Expect(err).To(MatchError(ContainSubstring("only one")))
	_, err = NewConfigured("", "", "https://selfhost.example=beta", "invalid")
	g.Expect(err).To(MatchError(ContainSubstring("MCP_EVENTS_ALLOWED_CIDRS")))
}

func TestConfiguredReceiversPreservePinnedDialPolicy(t *testing.T) {
	g := NewWithT(t)
	w, err := NewConfigured("", "", "https://selfhost.example:54443=beta", "")
	g.Expect(err).NotTo(HaveOccurred())
	lookups := 0
	targets := []string{}
	dial := w.pinnedDial(func(_ context.Context, _, host string) ([]netip.Addr, error) {
		lookups++
		g.Expect(host).To(Equal("selfhost.example"))
		return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("11.1.2.3")}, nil
	}, func(_ context.Context, _, address string) (net.Conn, error) {
		targets = append(targets, address)
		return nil, nil
	})
	_, err = dial(t.Context(), "tcp", "selfhost.example:443")
	g.Expect(err).To(HaveOccurred())
	g.Expect(lookups).To(Equal(0))
	_, err = dial(t.Context(), "tcp", "selfhost.example:54443")
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(targets).To(Equal([]string{"11.1.2.3:54443"}))
	g.Expect(w.client.CheckRedirect(nil, nil)).To(Equal(http.ErrUseLastResponse))
}
