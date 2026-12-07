// Command ssecs3proxy is an S3 reverse proxy that injects SSE-C headers.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/binbashing/ssecs3proxy/internal/config"
	"github.com/binbashing/ssecs3proxy/internal/managedconfig"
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
	switch {
	case cfg.TLSSelfSigned:
		certificate, certErr := newSelfSignedCertificate(time.Now())
		if certErr != nil {
			log.Error("TLS certificate generation failed", "error", certErr)
			return 1
		}
		tlsConfig = &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{certificate},
		}
	case cfg.TLSCertFile != "":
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

	configClient := s3.New(s3.Options{
		BaseEndpoint: aws.String(cfg.ManagedConfigEndpoint.String()),
		Region:       cfg.ManagedConfigRegion,
		Credentials: aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider(
			cfg.ManagedConfigAccessKeyID, cfg.ManagedConfigSecretAccessKey, "",
		)),
		UsePathStyle:               true,
		RequestChecksumCalculation: aws.RequestChecksumCalculationWhenRequired,
		ResponseChecksumValidation: aws.ResponseChecksumValidationWhenRequired,
	})
	store := managedconfig.NewS3ObjectStore(configClient, cfg.ManagedConfigBucket, cfg.ManagedConfigObject)
	manager, err := managedconfig.NewManager(store, cfg.ManagedConfigEncryptionKey, managedconfig.DefaultRefreshInterval)
	if err != nil {
		log.Error("managed configuration initialization failed", "error", err)
		return 1
	}
	startupCtx, startupCancel := context.WithTimeout(context.Background(), 30*time.Second)
	if err := manager.Load(startupCtx); err != nil {
		startupCancel()
		log.Error("managed configuration load failed", "error", err)
		return 1
	}
	startupCancel()
	managedAdmin, err := managedconfig.NewAdmin(manager, cfg.AdminToken)
	if err != nil {
		log.Error("managed admin initialization failed", "error", err)
		return 1
	}

	p := proxy.NewManaged(manager, cfg.VirtualHostDomains, log, nil)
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
	admin.Handle("/admin/", managedAdmin)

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

func newSelfSignedCertificate(now time.Time) (tls.Certificate, error) {
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate private key: %w", err)
	}
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("generate certificate serial: %w", err)
	}
	template := x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "ssecs3proxy self-signed"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", "ssecs3proxy"},
		IPAddresses:           []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback},
	}
	certificateDER, err := x509.CreateCertificate(rand.Reader, &template, &template, &privateKey.PublicKey, privateKey)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("create self-signed certificate: %w", err)
	}
	return tls.Certificate{Certificate: [][]byte{certificateDER}, PrivateKey: privateKey}, nil
}
