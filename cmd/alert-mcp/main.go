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
	hooks, err := events.New(os.Getenv("CALLBACK_HOST"))
	if err != nil {
		return err
	}
	db, err := storage.Open(os.Getenv("DATABASE_URL"), read, hooks)
	if err != nil {
		return errors.New("cannot initialize PostgreSQL")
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
