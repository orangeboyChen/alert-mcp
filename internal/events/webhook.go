// Package events implements the webhook delivery mode of MCP Events.
package events

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

type Endpoint struct {
	URL           string
	Secret        []byte
	Previous      []byte
	PreviousUntil time.Time
}

type Webhook struct {
	ChatGPT   bool
	host      string
	receivers map[string]bool
	allowed   []netip.Prefix
	client    *http.Client
}

var (
	errCallbackOrigin  = errors.New("callback origin not permitted")
	errCallbackAddress = errors.New("callback address rejected")
)

// An operator-approved exact origin may resolve to ordinary RFC1918/ULA addresses.
// Every connection still uses the freshly validated address and the original TLS hostname.
func privateLAN(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.Zone() == "" && ip.IsPrivate() && ip.IsGlobalUnicast()
}

var dnsName = regexp.MustCompile(`^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$`)

func New(host string) (*Webhook, error) {
	return NewWithCIDRs(host, "")
}

// NewWithCIDRs limits optional transparent-proxy exceptions to the Fake-IP pool.
func NewWithCIDRs(host, raw string) (*Webhook, error) {
	if len(host) > 253 || !dnsName.MatchString(host) {
		return nil, errors.New("invalid callback host")
	}
	return newWebhook(host, nil, raw)
}

// NewConfigured loads mutually exclusive legacy hostname or explicit receiver
// origins. EVENTS_PROFILE remains the fallback for destinationless responses.
func NewConfigured(host, profile, rawReceivers, rawCIDRs string) (*Webhook, error) {
	chatGPT, ok := parseProfile(profile)
	if !ok {
		return nil, errors.New("EVENTS_PROFILE must be beta or chatgpt")
	}
	if rawReceivers == "" {
		w, err := NewWithCIDRs(host, rawCIDRs)
		if err != nil {
			return nil, err
		}
		w.ChatGPT = chatGPT
		return w, nil
	}
	if host != "" {
		return nil, errors.New("configure only one of CALLBACK_HOST or MCP_EVENTS_RECEIVERS")
	}
	receivers := make(map[string]bool)
	for item := range strings.SplitSeq(rawReceivers, ",") {
		rawOrigin, rawProfile, assigned := strings.Cut(strings.TrimSpace(item), "=")
		u, err := url.Parse(rawOrigin)
		p, validProfile := parseProfile(rawProfile)
		if !assigned || rawProfile == "" || !validProfile || err != nil ||
			u.String() != rawOrigin || u.Path != "" || u.Host == "" || u.RawQuery != "" ||
			u.ForceQuery || strings.ContainsAny(rawOrigin, "#\\") {
			return nil, errors.New("MCP_EVENTS_RECEIVERS entries must be HTTPS origin=profile pairs")
		}
		origin, valid := receiverOrigin(u)
		if !valid {
			return nil, errors.New("MCP_EVENTS_RECEIVERS contains an invalid HTTPS origin")
		}
		if _, exists := receivers[origin]; exists {
			return nil, errors.New("MCP_EVENTS_RECEIVERS contains a duplicate origin")
		}
		receivers[origin] = p
	}
	w, err := newWebhook("", receivers, rawCIDRs)
	if err != nil {
		return nil, err
	}
	w.ChatGPT = chatGPT
	return w, nil
}

func parseProfile(profile string) (chatGPT, valid bool) {
	switch profile {
	case "", "beta":
		return false, true
	case "chatgpt":
		return true, true
	default:
		return false, false
	}
}

func receiverOrigin(u *url.URL) (string, bool) {
	host := u.Hostname()
	if u.Scheme != "https" || u.User != nil || u.Opaque != "" || len(host) > 253 || !dnsName.MatchString(host) {
		return "", false
	}
	if u.Host == host {
		return net.JoinHostPort(host, "443"), true
	}
	port := u.Port()
	n, err := strconv.Atoi(port)
	if err != nil || n < 1 || n > 65535 || port != strconv.Itoa(n) || u.Host != net.JoinHostPort(host, port) {
		return "", false
	}
	return u.Host, true
}

func newWebhook(host string, receivers map[string]bool, raw string) (*Webhook, error) {
	allowed, err := parseCIDRs(raw)
	if err != nil {
		return nil, err
	}
	w := &Webhook{host: host, receivers: receivers, allowed: allowed}
	dial := &net.Dialer{Timeout: 3 * time.Second}
	w.client = &http.Client{
		Timeout:       6 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport:     &http.Transport{DialContext: w.pinnedDial(net.DefaultResolver.LookupNetIP, dial.DialContext), DisableKeepAlives: true},
	}
	return w, nil
}

// Only opt in to synthetic destinations within the benchmarking block.
var fakeIPPool = netip.MustParsePrefix("198.18.0.0/15")

func parseCIDRs(raw string) ([]netip.Prefix, error) {
	if strings.TrimSpace(raw) == "" {
		return nil, nil
	}
	var prefixes []netip.Prefix
	for item := range strings.SplitSeq(raw, ",") {
		p, err := netip.ParsePrefix(strings.TrimSpace(item))
		if err != nil {
			return nil, errors.New("MCP_EVENTS_ALLOWED_CIDRS contains an invalid CIDR")
		}
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		if p.Bits() < fakeIPPool.Bits() || !fakeIPPool.Contains(p.Addr()) {
			return nil, errors.New("MCP_EVENTS_ALLOWED_CIDRS must be within 198.18.0.0/15")
		}
		prefixes = append(prefixes, p.Masked())
	}
	return prefixes, nil
}

func (w *Webhook) permits(ip netip.Addr) bool {
	ip = ip.Unmap()
	return public(ip) || slices.ContainsFunc(w.allowed, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func (w *Webhook) Allowed(raw string) bool {
	_, ok := w.ReceiverProfile(raw)
	return ok
}

// ReceiverProfile classifies a callback only after its exact origin is allowed.
func (w *Webhook) ReceiverProfile(raw string) (chatGPT, allowed bool) {
	if len(raw) > 2048 || strings.ContainsAny(raw, "#\\") {
		return false, false
	}
	u, err := url.Parse(raw)
	if err != nil || u.Path == "" {
		return false, false
	}
	origin, valid := receiverOrigin(u)
	if !valid {
		return false, false
	}
	if w.receivers == nil {
		return w.ChatGPT, u.Host == w.host
	}
	chatGPT, allowed = w.receivers[origin]
	return
}

// Limit IPv6 to global unicast space and exclude special-purpose ranges.
var special = func() []netip.Prefix {
	var out []netip.Prefix
	for _, prefix := range strings.Fields(`
 0.0.0.0/8 100.64.0.0/10 192.0.0.0/24 192.0.2.0/24 192.31.196.0/24
 192.52.193.0/24 192.88.99.0/24 192.175.48.0/24 198.18.0.0/15
 198.51.100.0/24 203.0.113.0/24 240.0.0.0/4
 2001::/23 2001:db8::/32 2002::/16 2620:4f:8000::/48 3fff::/20`) {
		out = append(out, netip.MustParsePrefix(prefix))
	}
	return out
}()

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && ip.As16()[0]>>5 != 1) {
		return false
	}
	for _, p := range special {
		if p.Contains(ip) {
			return false
		}
	}
	return true
}

type dialer func(context.Context, string, string) (net.Conn, error)
type lookup func(context.Context, string, string) ([]netip.Addr, error)

// Dial the validated address directly. TLS still verifies the original hostname.
func (w *Webhook) pinnedDial(resolve lookup, dial dialer) dialer {
	return func(ctx context.Context, network, address string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(address)
		if err != nil {
			return nil, err
		}
		if w.receivers != nil {
			if _, permitted := w.receivers[address]; !permitted {
				return nil, errCallbackOrigin
			}
		} else if host != w.host || port != "443" {
			return nil, errCallbackOrigin
		}
		ips, err := resolve(ctx, "ip", host)
		if err != nil {
			return nil, err
		}
		for _, ip := range ips {
			if w.permits(ip) || (w.receivers != nil && privateLAN(ip)) {
				conn, e := dial(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
				if e == nil {
					return conn, nil
				}
				err = e
			}
		}
		if err == nil {
			err = errCallbackAddress
		}
		return nil, err
	}
}

func (w *Webhook) Verify(ctx context.Context, sub string, e Endpoint) string {
	challenge := rand.Text()
	body, _ := json.Marshal(map[string]string{"type": "verification", "challenge": challenge})
	_, reason := w.post(ctx, sub, e, "msg_verification_"+rand.Text(), body, challenge)
	return reason
}

func (w *Webhook) Send(ctx context.Context, sub string, e Endpoint, id string, body []byte) int {
	// ChatGPT signs the occurrence ID. Beta uses the independent queue ID.
	if chatGPT, _ := w.ReceiverProfile(e.URL); chatGPT {
		var occurrence struct{ EventID string }
		if json.Unmarshal(body, &occurrence) != nil || occurrence.EventID == "" {
			return 0
		}
		id = occurrence.EventID
	}
	code, _ := w.post(ctx, sub, e, id, body, "")
	return code
}

func (w *Webhook) post(ctx context.Context, sub string, e Endpoint, id string, body []byte, challenge string) (int, string) {
	if !w.Allowed(e.URL) {
		if challenge != "" {
			slog.Warn("callback verification failed", "reason", "origin_policy")
		}
		return 403, "challenge_failed"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.URL, bytes.NewReader(body))
	if err != nil {
		return 400, "challenge_failed"
	}
	stamp := strconv.FormatInt(time.Now().Unix(), 10)
	sign := func(key []byte) string {
		mac := hmac.New(sha256.New, key)
		_, _ = io.WriteString(mac, id+"."+stamp+".")
		_, _ = mac.Write(body)
		return "v1," + base64.StdEncoding.EncodeToString(mac.Sum(nil))
	}
	signature := sign(e.Secret)
	if challenge == "" && time.Now().Before(e.PreviousUntil) && len(e.Previous) > 0 {
		signature += " " + sign(e.Previous)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Webhook-Id", id)
	req.Header.Set("Webhook-Timestamp", stamp)
	req.Header.Set("Webhook-Signature", signature)
	req.Header.Set("X-MCP-Subscription-Id", sub)
	resp, err := w.client.Do(req)
	if err != nil {
		var cert *tls.CertificateVerificationError
		if challenge != "" {
			slog.Warn("callback verification failed", "reason", callbackFailureReason(err))
		}
		switch {
		case errors.Is(err, context.DeadlineExceeded):
			return 0, "timeout"
		case errors.As(err, &cert):
			return 0, "tls_error"
		default:
			return 0, "connection_refused"
		}
	}
	defer func() { _ = resp.Body.Close() }()
	code := resp.StatusCode
	if challenge != "" {
		var ack struct{ Challenge string }
		raw, err := io.ReadAll(io.LimitReader(resp.Body, 4097))
		if code < 200 || code >= 300 || err != nil || len(raw) > 4096 || json.Unmarshal(raw, &ack) != nil || !hmac.Equal([]byte(ack.Challenge), []byte(challenge)) {
			slog.Warn("callback verification failed", "reason", "challenge_response", "http_status", code)
			return code, "challenge_failed"
		}
	}
	return code, ""
}

// callbackFailureReason never returns an untrusted error string, URL, or address.
func callbackFailureReason(err error) string {
	var cert *tls.CertificateVerificationError
	var dns *net.DNSError
	switch {
	case errors.Is(err, errCallbackOrigin):
		return "origin_policy"
	case errors.Is(err, errCallbackAddress):
		return "address_rejected"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.As(err, &cert):
		return "tls_error"
	case errors.As(err, &dns):
		return "dns_error"
	default:
		return "connection_error"
	}
}
