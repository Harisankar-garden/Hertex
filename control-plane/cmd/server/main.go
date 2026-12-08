package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/health"
	"google.golang.org/grpc/health/grpc_health_v1"
	"google.golang.org/grpc/reflection"

	device "contracts.proto"
	"control-plane.pki"
	"control-plane/internal/anchor"
	"control-plane/internal/audit"
	"control-plane/internal/auth"
	"control-plane/internal/connmgr"
	"control-plane/internal/db"
	"control-plane/internal/enrollment"
	"control-plane/internal/envelope"
	cpgrpc "control-plane/internal/grpc"
	"control-plane/internal/policy"
	"control-plane/internal/update"
)

// Config holds server configuration.
type Config struct {
	GRPCPort           int
	TLSCertFile        string
	TLSKeyFile         string
	TLSCAFile          string
	AllowInsecure      bool
	DBHost             string
	DBPort             int
	DBUser             string
	DBPassword         string
	DBName             string
	DBSSLMode          string
	MigrationsDir      string
	RunMigrations      bool
	MigrateOnly        bool
	AllowSuperuser     bool
	PKIBackend         string
	SoftwareHSMKeyDir  string
	KMSBackend         string
	KMSKeyID           string
	KMSRegion          string
	KMSEndpoint        string
	KMSAccessKey       string
	KMSSecretKey       string
	KMSSessionToken    string
	KMSTimeout         time.Duration
	DEKMasterKeyFile   string
	AllowEphemeralKMS  bool
	EnableReflection   bool
	UpdateManifestFile string

	// Anchor export.
	AnchorSink      string
	S3Bucket        string
	S3Region        string
	S3Endpoint      string
	S3Prefix        string
	S3AccessKey     string
	S3SecretKey     string
	S3PathStyle     bool
	S3RetentionDays int

	// SIEM export.
	SIEMURL     string
	SIEMToken   string
	SIEMFormat  string
	SIEMTimeout time.Duration
}

func main() {
	if err := run(); err != nil {
		log.Fatalf("fatal: %v", err)
	}
}

func run() error {
	cfg := parseFlags()

	dbConfig := &db.DBConfig{
		Host:     cfg.DBHost,
		Port:     cfg.DBPort,
		User:     cfg.DBUser,
		Password: cfg.DBPassword,
		DBName:   cfg.DBName,
		SSLMode:  cfg.DBSSLMode,
	}

	database, err := db.OpenDB(dbConfig)
	if err != nil {
		return fmt.Errorf("connect database: %w", err)
	}
	defer database.Close()

	if cfg.MigrateOnly {
		migrationsDir, err := resolveMigrationsDir(cfg.MigrationsDir)
		if err != nil {
			return err
		}
		if err := database.RunMigrations(migrationsDir); err != nil {
			return fmt.Errorf("run migrations: %w", err)
		}
		log.Printf("migrations applied from %s", migrationsDir)
		return nil
	}

	if err := cfg.validate(); err != nil {
		return err
	}

	if cfg.RunMigrations {
		migrationsDir, err := resolveMigrationsDir(cfg.MigrationsDir)
		if err != nil {
			return err
		}
		if err := database.RunMigrations(migrationsDir); err != nil {
			return fmt.Errorf("run migrations: %w", err)
		}
		log.Printf("migrations applied from %s", migrationsDir)
	}

	if err := checkRLS(cfg, database); err != nil {
		return err
	}

	// Initialize PKI. CHUNK-0.4 ships the software mock only; cloud KMS/HSM
	// adapters implement the same interface in the deployment chunk.
	pkiConfig := &pki.PKIConfig{
		Backend: cfg.PKIBackend,
		SoftwareHSM: &pki.SoftwareHSMConfig{
			KeyDir: cfg.SoftwareHSMKeyDir,
		},
		RootCA: &pki.RootCAConfig{
			Subject:       "Endpoint Security Platform Root CA",
			KeyAlgorithm:  pki.KeyAlgorithmECDSAP384,
			ValidityYears: 10,
		},
		IntermediateCA: &pki.IntermediateCAConfig{
			KeyAlgorithm:  pki.KeyAlgorithmECDSAP256,
			ValidityYears: 5,
		},
		PolicySigning: &pki.PolicySigningConfig{
			KeyIDTemplate: "policy-signing-{org_id}",
		},
	}

	pkiImpl := pki.NewMockSoftwareHSM(cfg.SoftwareHSMKeyDir)
	if err := pkiImpl.Initialize(context.Background(), pkiConfig); err != nil {
		return fmt.Errorf("initialize PKI: %w", err)
	}
	defer pkiImpl.Close()
	log.Printf("WARNING: using software mock HSM at %s (development/self-hosted only)", cfg.SoftwareHSMKeyDir)

	keyWrapper, err := loadKeyWrapper(cfg)
	if err != nil {
		return err
	}
	envelopeManager := envelope.NewManager(keyWrapper, database)

	enrollmentSvc := enrollment.NewService(database, pkiImpl)
	policySvc := policy.NewService(database, pkiImpl, envelopeManager)
	auditIngest := audit.NewService(database)

	anchorSink, err := buildAnchorSink(context.Background(), cfg)
	if err != nil {
		return err
	}
	anchorSvc := audit.NewAnchorService(auditIngest, database, pkiImpl, anchorSink)
	defer anchorSvc.Stop()
	connHub := connmgr.NewHub()

	if exporter, err := buildSIEMExporter(cfg); err != nil {
		return err
	} else if exporter != nil {
		auditIngest.SetSIEMExporter(exporter)
	}

	var updateSvc *update.Service
	if strings.TrimSpace(cfg.UpdateManifestFile) != "" {
		manifest, err := update.LoadFile(cfg.UpdateManifestFile)
		if err != nil {
			return fmt.Errorf("load update manifest: %w", err)
		}
		updateSvc = update.NewService(pkiImpl, manifest)
		log.Printf("update channel serving agent version %s from %s", manifest.Version, cfg.UpdateManifestFile)
	}

	server, err := createGRPCServer(cfg)
	if err != nil {
		return err
	}

	deviceServer := cpgrpc.NewDeviceServer(enrollmentSvc, policySvc, anchorSvc, connHub).
		WithPresence(database)
	if updateSvc != nil {
		deviceServer = deviceServer.WithUpdates(updateSvc)
	}
	device.RegisterDeviceServiceServer(server, deviceServer)

	healthServer := health.NewServer()
	grpc_health_v1.RegisterHealthServer(server, healthServer)
	healthServer.SetServingStatus("", grpc_health_v1.HealthCheckResponse_SERVING)
	if cfg.EnableReflection {
		reflection.Register(server)
	}

	listener, err := net.Listen("tcp", fmt.Sprintf(":%d", cfg.GRPCPort))
	if err != nil {
		return fmt.Errorf("listen on port %d: %w", cfg.GRPCPort, err)
	}

	errCh := make(chan error, 1)
	go func() {
		log.Printf("gRPC server listening on %s", listener.Addr())
		errCh <- server.Serve(listener)
	}()

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)

	select {
	case sig := <-sigCh:
		log.Printf("received %s; shutting down", sig)
		done := make(chan struct{})
		go func() {
			server.GracefulStop()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			log.Printf("graceful shutdown timed out; forcing stop")
			server.Stop()
		}
		return nil
	case serveErr := <-errCh:
		if serveErr != nil && !errors.Is(serveErr, grpc.ErrServerStopped) {
			return fmt.Errorf("serve: %w", serveErr)
		}
		return nil
	}
}

// buildAnchorSink creates the sink that signed Merkle roots are exported to.
//
// The default is no sink at all: the Merkle roots are still computed and
// still stored in the database, but nothing leaves the control plane, so the
// tamper-evident claim is only as good as the database. That is a
// development or single-site posture, and the server says so loudly.
func buildAnchorSink(ctx context.Context, cfg *Config) (audit.AnchorSink, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.AnchorSink)) {
	case "", "none":
		log.Printf("WARNING: anchor export is disabled (-anchor-sink=none); Merkle roots stay inside the control plane and are not externally verifiable")
		return audit.NoopSink{}, nil
	case "s3":
		// handled below
	default:
		return nil, fmt.Errorf("unknown -anchor-sink %q (use none or s3)", cfg.AnchorSink)
	}

	if strings.TrimSpace(cfg.S3Bucket) == "" {
		return nil, errors.New("-s3-bucket is required with -anchor-sink=s3")
	}
	if cfg.S3RetentionDays <= 0 {
		return nil, errors.New("-s3-retention-days must be positive")
	}

	worm, err := anchor.NewS3WORMSink(ctx, anchor.S3Config{
		Bucket:          cfg.S3Bucket,
		Prefix:          cfg.S3Prefix,
		Region:          cfg.S3Region,
		Endpoint:        cfg.S3Endpoint,
		AccessKeyID:     cfg.S3AccessKey,
		SecretAccessKey: cfg.S3SecretKey,
		ForcePathStyle:  cfg.S3PathStyle,
		Retention:       time.Duration(cfg.S3RetentionDays) * 24 * time.Hour,
	})
	if err != nil {
		return nil, fmt.Errorf("build S3 anchor sink: %w", err)
	}
	sink, err := anchor.NewSink(worm)
	if err != nil {
		return nil, fmt.Errorf("build anchor sink: %w", err)
	}
	log.Printf("audit anchors will be written to s3://%s/%s with a %d-day Object Lock retain",
		cfg.S3Bucket, cfg.S3Prefix, cfg.S3RetentionDays)
	return sink, nil
}

// buildSIEMExporter creates the exporter that mirrors audit events to a SIEM.
//
// It returns nil when no collector is configured: the audit table stays the
// source of truth and nothing is mirrored.
func buildSIEMExporter(cfg *Config) (audit.SIEMExporter, error) {
	if strings.TrimSpace(cfg.SIEMURL) == "" {
		return nil, nil
	}
	exporter, err := anchor.NewHTTPSIEMExporter(anchor.SIEMConfig{
		URL:     cfg.SIEMURL,
		Token:   cfg.SIEMToken,
		Format:  cfg.SIEMFormat,
		Timeout: cfg.SIEMTimeout,
	})
	if err != nil {
		return nil, fmt.Errorf("build SIEM exporter: %w", err)
	}
	log.Printf("audit events will be mirrored to the SIEM at %s (%s format)", cfg.SIEMURL, exporter.Format())
	return exporter, nil
}

// resolveMigrationsDir accepts a migrations path relative to either the current
// directory or the repository root, so the server can be started from both
// control-plane/ and the repository root.
func resolveMigrationsDir(dir string) (string, error) {
	candidates := []string{dir}
	if !filepath.IsAbs(dir) {
		candidates = append(candidates, filepath.Join("control-plane", dir))
	}
	for _, candidate := range candidates {
		if info, err := os.Stat(candidate); err == nil && info.IsDir() {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("migrations directory %q not found (run from the repository root or control-plane/)", dir)
}

func checkRLS(cfg *Config, database *db.DB) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := database.CheckRLSEnforcement(ctx)
	if err == nil {
		return nil
	}
	if !cfg.AllowSuperuser {
		return fmt.Errorf("%w\nUse a non-superuser connection role or pass -allow-superuser for local development only", err)
	}
	log.Printf("WARNING: %v", err)
	return nil
}

func (c *Config) validate() error {
	switch c.PKIBackend {
	case "software":
		// The only backend implemented in CHUNK-0.4.
	case "cloud-kms", "hsm":
		return fmt.Errorf("PKI backend %q is not implemented yet; use -pki-backend=software for now", c.PKIBackend)
	default:
		return fmt.Errorf("unknown PKI backend %q", c.PKIBackend)
	}

	switch c.KMSBackend {
	case "", "local", "aws":
	default:
		return fmt.Errorf("unknown DEK KMS backend %q (use local or aws)", c.KMSBackend)
	}

	tlsSet := c.TLSCertFile != "" || c.TLSKeyFile != ""
	if tlsSet && (c.TLSCertFile == "" || c.TLSKeyFile == "" || c.TLSCAFile == "") {
		return errors.New("-tls-cert, -tls-key, and -tls-ca must be provided together")
	}
	if !tlsSet && !c.AllowInsecure {
		return errors.New("device mTLS requires -tls-cert/-tls-key/-tls-ca; pass -allow-insecure only for local development")
	}
	return nil
}

func createGRPCServer(cfg *Config) (*grpc.Server, error) {
	opts := []grpc.ServerOption{
		grpc.UnaryInterceptor(auth.MTLSAuthInterceptorAllowInsecure(cfg.AllowInsecure, device.DeviceService_Enroll_FullMethodName)),
		grpc.StreamInterceptor(auth.MTLSStreamAuthInterceptorAllowInsecure(cfg.AllowInsecure)),
		grpc.MaxRecvMsgSize(4 << 20),
		grpc.MaxSendMsgSize(4 << 20),
	}

	if cfg.TLSCertFile == "" {
		log.Printf("WARNING: gRPC TLS is disabled; this must never be used outside local development")
		return grpc.NewServer(opts...), nil
	}

	cert, err := tls.LoadX509KeyPair(cfg.TLSCertFile, cfg.TLSKeyFile)
	if err != nil {
		return nil, fmt.Errorf("load TLS cert/key: %w", err)
	}

	if cfg.TLSCAFile == "" {
		return nil, errors.New("-tls-ca is required to verify device certificates")
	}
	caPEM, err := os.ReadFile(cfg.TLSCAFile)
	if err != nil {
		return nil, fmt.Errorf("read TLS CA: %w", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, errors.New("parse TLS CA certificate: no certificates found")
	}

	tlsConfig := &tls.Config{
		Certificates: []tls.Certificate{cert},
		// Enrollment has no device certificate yet, but any certificate that
		// is presented on any route must still verify against the org CA pool.
		ClientAuth: tls.VerifyClientCertIfGiven,
		ClientCAs:  caPool,
		MinVersion: tls.VersionTLS13,
	}

	opts = append(opts, grpc.Creds(credentials.NewTLS(tlsConfig)))
	return grpc.NewServer(opts...), nil
}

func loadKeyWrapper(cfg *Config) (envelope.KeyWrapper, error) {
	if cfg.KMSBackend == "aws" {
		wrapper, err := envelope.NewAWSKMS(context.Background(), envelope.AWSKMSConfig{
			KeyID:           cfg.KMSKeyID,
			Region:          cfg.KMSRegion,
			Endpoint:        cfg.KMSEndpoint,
			AccessKeyID:     cfg.KMSAccessKey,
			SecretAccessKey: cfg.KMSSecretKey,
			SessionToken:    cfg.KMSSessionToken,
			Timeout:         cfg.KMSTimeout,
		})
		if err != nil {
			return nil, fmt.Errorf("configure AWS KMS: %w", err)
		}
		log.Printf("using AWS KMS for DEK wrapping (key %s)", cfg.KMSKeyID)
		return wrapper, nil
	}

	if cfg.DEKMasterKeyFile != "" {
		data, err := os.ReadFile(cfg.DEKMasterKeyFile)
		if err != nil {
			return nil, fmt.Errorf("read DEK master key: %w", err)
		}
		key, err := decodeMasterKey(string(data))
		if err != nil {
			return nil, err
		}
		return envelope.NewLocalKMS(key)
	}

	if envKey := os.Getenv("DEK_MASTER_KEY"); envKey != "" {
		key, err := decodeMasterKey(envKey)
		if err != nil {
			return nil, err
		}
		return envelope.NewLocalKMS(key)
	}

	if !cfg.AllowEphemeralKMS {
		return nil, errors.New("no DEK master key configured: set DEK_MASTER_KEY, use -dek-master-key-file, or pass -allow-ephemeral-kms for local development")
	}

	log.Printf("WARNING: generating an ephemeral DEK master key; wrapped policies are unrecoverable after restart")
	return envelope.GenerateLocalKMS()
}

func decodeMasterKey(raw string) ([]byte, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, errors.New("DEK master key is empty")
	}

	candidates := [][]byte{}
	if decoded, err := base64.StdEncoding.DecodeString(raw); err == nil {
		candidates = append(candidates, decoded)
	}
	if decoded, err := base64.RawStdEncoding.DecodeString(raw); err == nil {
		candidates = append(candidates, decoded)
	}
	if decoded, err := hex.DecodeString(raw); err == nil {
		candidates = append(candidates, decoded)
	}
	if len(raw) == 32 {
		candidates = append(candidates, []byte(raw))
	}

	for _, candidate := range candidates {
		if len(candidate) == 32 {
			return candidate, nil
		}
	}
	return nil, errors.New("DEK master key must decode to exactly 32 bytes (base64, hex, or 32 raw bytes)")
}

func parseFlags() *Config {
	cfg := &Config{}

	flag.IntVar(&cfg.GRPCPort, "grpc-port", 50051, "gRPC server port")
	flag.StringVar(&cfg.TLSCertFile, "tls-cert", "", "TLS certificate file")
	flag.StringVar(&cfg.TLSKeyFile, "tls-key", "", "TLS key file")
	flag.StringVar(&cfg.TLSCAFile, "tls-ca", "", "CA bundle used to verify device client certificates")
	flag.BoolVar(&cfg.AllowInsecure, "allow-insecure", false, "allow starting without TLS and trust x-org-id/x-device-id metadata (local development only)")
	flag.StringVar(&cfg.DBHost, "db-host", "localhost", "Database host")
	flag.IntVar(&cfg.DBPort, "db-port", 5432, "Database port")
	flag.StringVar(&cfg.DBUser, "db-user", "postgres", "Database user")
	flag.StringVar(&cfg.DBPassword, "db-password", "postgres", "Database password")
	flag.StringVar(&cfg.DBName, "db-name", "endpoint_security", "Database name")
	flag.StringVar(&cfg.DBSSLMode, "db-sslmode", "disable", "Database SSL mode")
	flag.StringVar(&cfg.MigrationsDir, "migrations-dir", "./migrations", "Directory containing goose migrations")
	flag.BoolVar(&cfg.RunMigrations, "run-migrations", true, "Apply migrations before serving")
	flag.BoolVar(&cfg.MigrateOnly, "migrate", false, "Apply migrations and exit")
	flag.BoolVar(&cfg.AllowSuperuser, "allow-superuser", false, "Allow a superuser/BYPASSRLS database role (local development only)")
	flag.StringVar(&cfg.PKIBackend, "pki-backend", "software", "PKI backend (software only in CHUNK-0.4)")
	flag.StringVar(&cfg.SoftwareHSMKeyDir, "hsm-key-dir", "./keys", "Software HSM key directory")
	flag.StringVar(&cfg.KMSBackend, "kms-backend", "local", "DEK wrapping backend: local or aws")
	flag.StringVar(&cfg.KMSKeyID, "kms-key-id", "", "AWS KMS key id, ARN, or alias (required with -kms-backend=aws)")
	flag.StringVar(&cfg.KMSRegion, "kms-region", "", "AWS KMS region (defaults to AWS_REGION)")
	flag.StringVar(&cfg.KMSEndpoint, "kms-endpoint", "", "KMS endpoint override for a compatible server or local emulator")
	flag.StringVar(&cfg.KMSAccessKey, "kms-access-key", "", "AWS access key for KMS; empty uses the AWS default credential chain")
	flag.StringVar(&cfg.KMSSecretKey, "kms-secret-key", "", "AWS secret key for KMS; empty uses the AWS default credential chain")
	flag.StringVar(&cfg.KMSSessionToken, "kms-session-token", "", "AWS session token for KMS (optional)")
	flag.DurationVar(&cfg.KMSTimeout, "kms-timeout", 10*time.Second, "Timeout for one KMS wrap/unwrap call")
	flag.StringVar(&cfg.DEKMasterKeyFile, "dek-master-key-file", "", "File containing the 32-byte DEK master key (base64/hex/raw)")
	flag.BoolVar(&cfg.AllowEphemeralKMS, "allow-ephemeral-kms", false, "Generate an in-memory DEK master key (local development only)")
	flag.BoolVar(&cfg.EnableReflection, "enable-reflection", false, "Enable gRPC server reflection (development only)")
	flag.StringVar(&cfg.UpdateManifestFile, "update-manifest-file", "", "JSON agent-release manifest served (signed) by GetUpdateManifest; empty disables the update channel")

	flag.StringVar(&cfg.AnchorSink, "anchor-sink", "none", "Where signed Merkle roots are exported: none or s3")
	flag.StringVar(&cfg.S3Bucket, "s3-bucket", "", "S3 bucket that holds the audit anchors (required with -anchor-sink=s3)")
	flag.StringVar(&cfg.S3Region, "s3-region", "", "S3 bucket region (defaults to AWS_REGION or us-east-1)")
	flag.StringVar(&cfg.S3Endpoint, "s3-endpoint", "", "S3 endpoint override for S3-compatible storage (MinIO, Ceph)")
	flag.StringVar(&cfg.S3Prefix, "s3-prefix", "", "Prefix prepended to every anchor object key")
	flag.StringVar(&cfg.S3AccessKey, "s3-access-key", "", "S3 access key; empty uses the AWS default credential chain")
	flag.StringVar(&cfg.S3SecretKey, "s3-secret-key", "", "S3 secret key; empty uses the AWS default credential chain")
	flag.BoolVar(&cfg.S3PathStyle, "s3-path-style", false, "Address the bucket as a path instead of a subdomain (S3-compatible servers)")
	flag.IntVar(&cfg.S3RetentionDays, "s3-retention-days", 365, "How many days an anchor stays locked by S3 Object Lock")

	flag.StringVar(&cfg.SIEMURL, "siem-url", "", "SIEM collector URL; empty disables SIEM export")
	flag.StringVar(&cfg.SIEMToken, "siem-token", "", "Bearer token sent to the SIEM collector")
	flag.StringVar(&cfg.SIEMFormat, "siem-format", "cef", "SIEM wire format: cef or json")
	flag.DurationVar(&cfg.SIEMTimeout, "siem-timeout", 10*time.Second, "Timeout for one SIEM export request")

	flag.Parse()
	return cfg
}
