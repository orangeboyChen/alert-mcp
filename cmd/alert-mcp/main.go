package main

import (
	"context"
	"errors"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/orangeboyChen/alert-mcp/internal/api"
	"github.com/orangeboyChen/alert-mcp/internal/events"
	"github.com/orangeboyChen/alert-mcp/internal/storage"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	err := run(ctx)
	stop()
	if err != nil {
		log.Fatal(err)
	}
}

func run(ctx context.Context) error {
	read, write := os.Getenv("MCP_KEY"), os.Getenv("WEBHOOK_KEY")
	if len(read) < 32 || len(write) < 32 || read == write || strings.ContainsAny(read+write, " \n\r\t") {
		return errors.New("set distinct MCP_KEY and WEBHOOK_KEY of at least 32 characters")
	}
	storageKey := os.Getenv("STORAGE_KEY")
	if len(storageKey) < 32 || strings.ContainsAny(storageKey, " \n\r\t") || storageKey == read || storageKey == write {
		return errors.New("set an independent STORAGE_KEY of at least 32 characters")
	}
	hooks, err := events.NewWithCIDRs(os.Getenv("CALLBACK_HOST"), os.Getenv("MCP_EVENTS_ALLOWED_CIDRS"))
	if err != nil {
		return err
	}
	switch os.Getenv("EVENTS_PROFILE") {
	case "", "beta":
	case "chatgpt":
		hooks.ChatGPT = true
	default:
		return errors.New("EVENTS_PROFILE must be beta or chatgpt")
	}
	db, err := storage.Open(os.Getenv("DATABASE_URL"), storageKey, hooks)
	if err != nil {
		return errors.New("cannot initialize PostgreSQL; check database access and STORAGE_KEY")
	}
	defer db.Close()
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	srv := http.Server{Addr: addr, Handler: api.Handler(db, hooks, write, read), ReadTimeout: 10 * time.Second, ReadHeaderTimeout: 5 * time.Second, WriteTimeout: 20 * time.Second, IdleTimeout: time.Minute}
	worker, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { defer close(done); db.Run(worker) }()
	defer func() { cancel(); <-done }()
	stopped := make(chan error, 1)
	go func() { stopped <- srv.ListenAndServe() }()
	select {
	case <-ctx.Done():
		shutdown, finish := context.WithTimeout(context.Background(), 10*time.Second)
		defer finish()
		return srv.Shutdown(shutdown)
	case <-stopped:
		return errors.New("HTTP server stopped unexpectedly")
	}
}
