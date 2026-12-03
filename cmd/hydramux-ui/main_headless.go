//go:build !wails

package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"syscall"
)

// Standalone headless/HTTP API entrypoint when built without -tags wails.
func main() {
	app := NewApp()
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	app.Startup(ctx)
	defer app.Shutdown(ctx)

	mux := http.NewServeMux()
	mux.HandleFunc("/api/telemetry", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(app.GetTelemetry())
	})

	fmt.Println("HydraMux UI backend (headless API) listening on http://127.0.0.1:17900")
	srv := &http.Server{Addr: "127.0.0.1:17900", Handler: mux}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	_ = srv.ListenAndServe()
}
