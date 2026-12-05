// Command ssecs3proxy is an S3 reverse proxy that injects SSE-C headers.
package main

import (
	"context"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/binbashing/ssecs3proxy/internal/config"
	"github.com/binbashing/ssecs3proxy/internal/proxy"
)

func main() { os.Exit(run()) }

func run() int {
	cfg, err := config.Load()
	if err != nil {
		slog.Error("invalid configuration", "error", err.Error())
		return 1
	}
	opts := &slog.HandlerOptions{Level: cfg.LogLevel}
	var h slog.Handler = slog.NewJSONHandler(os.Stdout, opts)
	if cfg.LogFormat == "text" {
		h = slog.NewTextHandler(os.Stdout, opts)
	}
	log := slog.New(h)

	var tlsConfig *tls.Config
	if cfg.TLSCertFile != "" {
		certificate, certErr := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
		if certErr != nil {
			log.Error("TLS certificate load failed", "error", certErr)
			return 1
		}
		tlsConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{certificate},
		}
	}

	p := proxy.New(cfg, log, nil)
	ready := &proxy.Ready{}

	admin := http.NewServeMux()
	admin.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok\n")) })
	admin.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !ready.Get() {
			http.Error(w, "not ready", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ok\n"))
	})
	if cfg.EnableMetrics {
		admin.Handle("/metrics", p.Metrics)
	}

	servers := []*http.Server{
		{Addr: cfg.ListenAddr, Handler: p, ReadHeaderTimeout: 10 * time.Second},
		{Addr: cfg.AdminAddr, Handler: admin, ReadHeaderTimeout: 10 * time.Second},
	}

	listeners := make([]net.Listener, 0, len(servers))
	for _, s := range servers {
		ln, listenErr := newListener(s.Addr, tlsConfig)
		if listenErr != nil {
			log.Error("listener failed", "addr", s.Addr, "error", listenErr)
			for _, opened := range listeners {
				if closeErr := opened.Close(); closeErr != nil {
					log.Error("listener close failed", "addr", opened.Addr().String(), "error", closeErr)
				}
			}
			return 1
		}
		listeners = append(listeners, ln)
	}

	errc := make(chan error, len(servers))
	for i, s := range servers {
		ln := listeners[i]
		go func(s *http.Server, ln net.Listener) {
			log.Info("listening", "addr", ln.Addr().String())
			errc <- s.Serve(ln)
		}(s, ln)
	}
	ready.Set(true)

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	exitCode := 0
	select {
	case <-ctx.Done():
		log.Info("shutting down")
	case err := <-errc:
		if !errors.Is(err, http.ErrServerClosed) {
			log.Error("server failed", "error", err)
			exitCode = 1
		}
	}
	ready.Set(false)
	sctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, s := range servers {
		if err := s.Shutdown(sctx); err != nil {
			log.Error("server shutdown failed", "addr", s.Addr, "error", err)
			exitCode = 1
		}
	}
	return exitCode
}

func newListener(addr string, tlsConfig *tls.Config) (net.Listener, error) {
	listener, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, err
	}
	if tlsConfig == nil {
		return listener, nil
	}
	return tls.NewListener(listener, tlsConfig), nil
}
