// Command authz is the API gateway's external authorization service. Envoy
// calls it over HTTP ext_authz for both listeners:
//
//	/authz/device  mTLS device route (client certificate or trusted XFCC)
//	/authz/admin   OIDC JWT admin route (RBAC + assertion minting)
//
// The service never trusts client-supplied identity headers; it verifies the
// certificate or JWT and returns a short-lived Ed25519 assertion that Envoy
// copies upstream.
package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/google/uuid"

	"control-plane/internal/gateway"
)

func main() {
	if err := run(); err != nil {
		log.Fatalf("authz: %v", err)
	}
}

func run() error {
	var (
		listen = flag.String("listen", ":9191", "HTTP listen address")

		assertionKeyFile   = flag.String("assertion-key-file", "", "PKCS#8 Ed25519 assertion signing key (required)")
		createAssertionKey = flag.Bool("create-assertion-key", false, "create the assertion key file if it does not exist (development only)")
		assertionIssuer    = flag.String("assertion-issuer", gateway.DefaultAssertionIssuer, "assertion issuer")
		assertionAudience  = flag.String("assertion-audience", gateway.DefaultAssertionAudience, "assertion audience")
		assertionTTL       = flag.Duration("assertion-ttl", gateway.DefaultAssertionTTL, "assertion lifetime")

		deviceCAFile = flag.String("device-ca-file", "", "PEM bundle of trusted device client certificate authorities (single-tenant fallback)")
		deviceCADir  = flag.String("device-ca-dir", "", "directory of <org-uuid>.pem per-organisation CA bundles")
		cellID       = flag.String("cell-id", "", "cell identifier recorded in assertions")

		jwtHS256SecretFile    = flag.String("jwt-hs256-secret-file", "", "file containing an HS256 shared secret (at least 32 bytes)")
		jwtRS256PublicKeyFile = flag.String("jwt-rs256-public-key-file", "", "PEM file containing an RS256 public key")
		jwtJWKSURL            = flag.String("jwt-jwks-url", "", "OIDC JWKS endpoint for RS256 key discovery and rotation")
		jwtIssuer             = flag.String("jwt-issuer", "", "required JWT issuer")
		jwtAudience           = flag.String("jwt-audience", "", "comma-separated accepted JWT audiences")

		trustXFCC       = flag.Bool("trust-xfcc", false, "trust Envoy's X-Forwarded-Client-Cert header")
		proxySecretFile = flag.String("proxy-secret-file", "", "shared secret Envoy sends in X-Gateway-Proxy-Secret (required with -trust-xfcc)")

		tlsCertFile = flag.String("tls-cert", "", "TLS certificate for the authz listener")
		tlsKeyFile  = flag.String("tls-key", "", "TLS private key for the authz listener")
		tlsCAFile   = flag.String("tls-ca", "", "PEM CA bundle for mutual TLS from Envoy")
	)
	flag.Parse()

	if strings.TrimSpace(*assertionKeyFile) == "" {
		return errors.New("-assertion-key-file is required")
	}

	signer, err := loadSigner(*assertionKeyFile, *createAssertionKey, gateway.SignerOptions{
		Issuer:   *assertionIssuer,
		Audience: *assertionAudience,
		TTL:      *assertionTTL,
	})
	if err != nil {
		return err
	}

	if *deviceCAFile != "" && *deviceCADir != "" {
		return errors.New("configure only one of -device-ca-file and -device-ca-dir")
	}
	var deviceCAs *x509.CertPool
	var deviceCAStore gateway.DeviceCAStore
	switch {
	case *deviceCAFile != "":
		deviceCAs, err = loadCAPool(*deviceCAFile)
		if err != nil {
			return fmt.Errorf("load device CA: %w", err)
		}
	case *deviceCADir != "":
		store, storeErr := loadDeviceCAStore(*deviceCADir)
		if storeErr != nil {
			return storeErr
		}
		deviceCAStore = store
		log.Printf("loaded %d per-organisation device CA bundle(s)", len(store))
	default:
		log.Print("warning: no device CA configured; the device route will deny every request")
	}

	jwtVerifier, err := loadJWTVerifier(*jwtHS256SecretFile, *jwtRS256PublicKeyFile, *jwtJWKSURL, *jwtIssuer, *jwtAudience)
	if err != nil {
		return err
	}
	if jwtVerifier == nil {
		log.Print("warning: no JWT verifier configured; the admin route will deny every request")
	}

	if *trustXFCC && strings.TrimSpace(*proxySecretFile) == "" {
		return errors.New("-trust-xfcc requires -proxy-secret-file")
	}
	var proxySecret string
	if *proxySecretFile != "" {
		secret, secretErr := readSecret(*proxySecretFile)
		if secretErr != nil {
			return fmt.Errorf("read proxy secret: %w", secretErr)
		}
		proxySecret = string(secret)
	}

	middleware, err := gateway.New(gateway.Config{
		Signer:                   signer,
		JWT:                      jwtVerifier,
		DeviceCAs:                deviceCAs,
		DeviceCAStore:            deviceCAStore,
		CellID:                   *cellID,
		TrustForwardedClientCert: *trustXFCC,
		ProxySecret:              proxySecret,
	})
	if err != nil {
		return err
	}

	handler := newHandler(middleware)
	server := &http.Server{
		Addr:              *listen,
		Handler:           handler,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			// Go does not expose the TLS 1.3 cipher-suite list; the edge
			// Envoy listener enforces the exact AES-256-GCM/ChaCha20 set.
			CipherSuites: []uint16{
				tls.TLS_AES_256_GCM_SHA384,
				tls.TLS_CHACHA20_POLY1305_SHA256,
			},
		},
	}

	tlsEnabled := *tlsCertFile != "" || *tlsKeyFile != ""
	if tlsEnabled && (*tlsCertFile == "" || *tlsKeyFile == "") {
		return errors.New("-tls-cert and -tls-key must be provided together")
	}
	if *tlsCAFile != "" {
		pool, poolErr := loadCAPool(*tlsCAFile)
		if poolErr != nil {
			return fmt.Errorf("load authz client CA: %w", poolErr)
		}
		server.TLSConfig.ClientCAs = pool
		server.TLSConfig.ClientAuth = tls.RequireAndVerifyClientCert
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	errCh := make(chan error, 1)
	go func() {
		if tlsEnabled {
			errCh <- server.ListenAndServeTLS(*tlsCertFile, *tlsKeyFile)
			return
		}
		errCh <- server.ListenAndServe()
	}()

	log.Printf("authz listening on %s (tls=%t, xfcc=%t, device_ca=%t, jwt=%t)",
		*listen, tlsEnabled, *trustXFCC, deviceCAs != nil || deviceCAStore != nil, jwtVerifier != nil)

	select {
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			return err
		}
	case <-ctx.Done():
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := server.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("shutdown: %w", err)
		}
	}
	return nil
}

func newHandler(middleware *gateway.Middleware) http.Handler {
	device := middleware.ExtAuthzDevice()
	admin := middleware.ExtAuthzAdmin()

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case strings.HasPrefix(r.URL.Path, "/authz/device"):
			device.ServeHTTP(w, r)
		case strings.HasPrefix(r.URL.Path, "/authz/admin"):
			admin.ServeHTTP(w, r)
		case r.URL.Path == "/healthz":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			_ = json.NewEncoder(w).Encode(map[string]string{"status": "ok"})
		default:
			http.NotFound(w, r)
		}
	})
}

func loadSigner(path string, create bool, opts gateway.SignerOptions) (*gateway.Signer, error) {
	if create {
		signer, err := gateway.LoadOrCreateSigner(path, opts)
		if err != nil {
			return nil, fmt.Errorf("load or create assertion key: %w", err)
		}
		return signer, nil
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read assertion key (use -create-assertion-key on first run): %w", err)
	}
	privateKey, err := gateway.ParsePrivateKeyPEM(data)
	if err != nil {
		return nil, err
	}
	return gateway.NewSigner(privateKey, opts)
}

func loadJWTVerifier(hs256File, rs256File, jwksURL, issuer, audiences string) (*gateway.JWTVerifier, error) {
	configured := 0
	for _, value := range []string{hs256File, rs256File, jwksURL} {
		if strings.TrimSpace(value) != "" {
			configured++
		}
	}
	if configured > 1 {
		return nil, errors.New("configure only one of -jwt-hs256-secret-file, -jwt-rs256-public-key-file and -jwt-jwks-url")
	}
	if configured == 0 {
		return nil, nil
	}

	opts := gateway.JWTOptions{
		Issuer:    strings.TrimSpace(issuer),
		Audiences: splitList(audiences),
	}
	if hs256File != "" {
		secret, err := readSecret(hs256File)
		if err != nil {
			return nil, fmt.Errorf("read HS256 secret: %w", err)
		}
		return gateway.NewHS256Verifier(secret, opts)
	}
	if jwksURL != "" {
		verifier, err := gateway.NewJWKSVerifier(jwksURL, opts, nil)
		if err != nil {
			return nil, err
		}
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := verifier.Warm(ctx); err != nil {
			return nil, fmt.Errorf("prime JWKS: %w", err)
		}
		return verifier, nil
	}

	data, err := os.ReadFile(rs256File)
	if err != nil {
		return nil, fmt.Errorf("read RS256 public key: %w", err)
	}
	publicKey, err := gateway.ParseRSAPublicKeyPEM(data)
	if err != nil {
		return nil, err
	}
	return gateway.NewRS256Verifier(publicKey, opts)
}

func readSecret(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	data = bytes.TrimRight(data, "\r\n")
	if len(data) == 0 {
		return nil, errors.New("secret file is empty")
	}
	return data, nil
}

func loadCAPool(path string) (*x509.CertPool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(data) {
		return nil, errors.New("CA file contains no PEM certificates")
	}
	return pool, nil
}

func loadDeviceCAStore(dir string) (gateway.StaticDeviceCAStore, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("read device CA directory: %w", err)
	}
	store := gateway.StaticDeviceCAStore{}
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		ext := filepath.Ext(name)
		if !strings.EqualFold(ext, ".pem") && !strings.EqualFold(ext, ".crt") {
			continue
		}
		orgID := strings.TrimSuffix(name, ext)
		if _, err := uuid.Parse(orgID); err != nil {
			return nil, fmt.Errorf("device CA file %q must be named <org-uuid>.pem", name)
		}
		pool, err := loadCAPool(filepath.Join(dir, name))
		if err != nil {
			return nil, fmt.Errorf("load device CA %q: %w", name, err)
		}
		store[orgID] = pool
	}
	if len(store) == 0 {
		return nil, errors.New("device CA directory contains no <org-uuid>.pem files")
	}
	return store, nil
}

func splitList(value string) []string {
	parts := strings.Split(value, ",")
	out := make([]string, 0, len(parts))
	for _, part := range parts {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}
