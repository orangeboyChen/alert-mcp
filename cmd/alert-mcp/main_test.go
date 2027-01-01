package main

import (
	"context"
	"crypto/rand"
	"os"
	"testing"

	. "github.com/onsi/gomega"
)

func TestConfiguration(t *testing.T) {
	g := NewWithT(t)
	ctx := t.Context()
	t.Setenv("WEBHOOK_KEY", "")
	g.Expect(run(ctx)).To(HaveOccurred())
	t.Setenv("MCP_KEY", rand.Text()+rand.Text())
	t.Setenv("WEBHOOK_KEY", rand.Text()+rand.Text())
	t.Setenv("STORAGE_KEY", os.Getenv("MCP_KEY"))
	g.Expect(run(ctx)).To(HaveOccurred())
	t.Setenv("STORAGE_KEY", "synthetic-disposable-installation-key")
	t.Setenv("CALLBACK_HOST", "")
	g.Expect(run(ctx)).To(HaveOccurred())
	t.Setenv("CALLBACK_HOST", "cb.example")
	t.Setenv("MCP_EVENTS_ALLOWED_CIDRS", "invalid")
	g.Expect(run(ctx)).To(MatchError(ContainSubstring("MCP_EVENTS_ALLOWED_CIDRS")))
	t.Setenv("MCP_EVENTS_ALLOWED_CIDRS", "198.18.0.0/15")
	t.Setenv("EVENTS_PROFILE", "invalid")
	g.Expect(run(ctx)).To(HaveOccurred())
	t.Setenv("EVENTS_PROFILE", "chatgpt")
	t.Setenv("DATABASE_URL", "")
	g.Expect(run(ctx)).To(HaveOccurred())
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	t.Setenv("DATABASE_URL", dsn)
	t.Setenv("LISTEN_ADDR", "bad address")
	g.Expect(run(ctx)).To(HaveOccurred())
	ctx, cancel := context.WithCancel(ctx)
	cancel()
	t.Setenv("LISTEN_ADDR", "localhost:0")
	g.Expect(run(ctx)).To(Succeed())
}
