package anchor

// External SIEM export.
//
// Audit events are shipped to a SIEM over HTTP. Two wire formats are
// supported: CEF (Common Event Format, one line per event) for Splunk and
// ArcSight, and newline-delimited JSON for Microsoft Sentinel and anything
// else that ingests NDJSON.
//
// The exporter is deliberately strict: a non-2xx response is an error, so
// the caller can retry rather than quietly lose events.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"control-plane/internal/audit"
)

// SIEM formats.
const (
	// SIEMFormatCEF sends one CEF line per event.
	SIEMFormatCEF = "cef"

	// SIEMFormatJSON sends one JSON object per event, newline-delimited.
	SIEMFormatJSON = "json"

	// defaultSIEMTimeout bounds a single export request.
	defaultSIEMTimeout = 10 * time.Second

	// maxSIEMResponse caps how much of an error response is read back.
	maxSIEMResponse = 4 << 10
)

// SIEMConfig configures the HTTP SIEM exporter.
type SIEMConfig struct {
	// URL is the endpoint that receives the events.
	URL string

	// Token is sent as a bearer token. It is optional: some collectors
	// authenticate with mutual TLS or an IP allow-list instead.
	Token string

	// Format is "cef" or "json". It defaults to CEF.
	Format string

	// Timeout bounds a single request. It defaults to 10 seconds.
	Timeout time.Duration

	// Client overrides the HTTP client, mainly for tests.
	Client *http.Client
}

// HTTPSIEMExporter ships audit events to an HTTP SIEM collector.
type HTTPSIEMExporter struct {
	url    string
	token  string
	format string
	client *http.Client
}

// NewHTTPSIEMExporter builds an HTTP SIEM exporter.
func NewHTTPSIEMExporter(cfg SIEMConfig) (*HTTPSIEMExporter, error) {
	if strings.TrimSpace(cfg.URL) == "" {
		return nil, fmt.Errorf("anchor: SIEM URL is required")
	}
	format := strings.ToLower(strings.TrimSpace(cfg.Format))
	switch format {
	case "":
		format = SIEMFormatCEF
	case SIEMFormatCEF, SIEMFormatJSON:
	default:
		return nil, fmt.Errorf("anchor: unknown SIEM format %q (use %q or %q)", cfg.Format, SIEMFormatCEF, SIEMFormatJSON)
	}

	client := cfg.Client
	if client == nil {
		timeout := cfg.Timeout
		if timeout <= 0 {
			timeout = defaultSIEMTimeout
		}
		client = &http.Client{Timeout: timeout}
	}

	return &HTTPSIEMExporter{
		url:    cfg.URL,
		token:  cfg.Token,
		format: format,
		client: client,
	}, nil
}

// Format returns the wire format the exporter uses.
func (e *HTTPSIEMExporter) Format() string {
	return e.format
}

// Export sends the events to the SIEM.
//
// The whole batch is one request: a partial batch would leave the collector
// with a gap that cannot be distinguished from "nothing happened".
func (e *HTTPSIEMExporter) Export(ctx context.Context, events []audit.SIEMEvent) error {
	if len(events) == 0 {
		return nil
	}
	body, contentType, err := e.encode(events)
	if err != nil {
		return err
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, e.url, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("anchor: build SIEM request: %w", err)
	}
	request.Header.Set("Content-Type", contentType)
	request.Header.Set("User-Agent", "endpoint-security-platform/1.0")
	if e.token != "" {
		request.Header.Set("Authorization", "Bearer "+e.token)
	}

	response, err := e.client.Do(request)
	if err != nil {
		return fmt.Errorf("anchor: export to SIEM: %w", err)
	}
	defer response.Body.Close()

	if response.StatusCode < 200 || response.StatusCode >= 300 {
		detail, _ := io.ReadAll(io.LimitReader(response.Body, maxSIEMResponse))
		return fmt.Errorf("anchor: SIEM returned %s: %s", response.Status, strings.TrimSpace(string(detail)))
	}
	// Drain the body so the connection can be reused.
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, maxSIEMResponse))
	return nil
}

// encode renders the batch in the configured wire format.
func (e *HTTPSIEMExporter) encode(events []audit.SIEMEvent) ([]byte, string, error) {
	var buffer bytes.Buffer
	if e.format == SIEMFormatJSON {
		for _, event := range events {
			line, err := FormatJSON(event)
			if err != nil {
				return nil, "", fmt.Errorf("anchor: encode SIEM event: %w", err)
			}
			buffer.Write(line)
			buffer.WriteByte('\n')
		}
		return buffer.Bytes(), "application/x-ndjson", nil
	}

	for _, event := range events {
		buffer.WriteString(FormatCEF(event))
		buffer.WriteByte('\n')
	}
	return buffer.Bytes(), "text/plain; charset=utf-8", nil
}

// EncodeJSONBatch renders a batch as newline-delimited JSON. It is exported
// so the format can be asserted in tests without a collector.
func EncodeJSONBatch(events []audit.SIEMEvent) ([]byte, error) {
	var buffer bytes.Buffer
	for _, event := range events {
		line, err := json.Marshal(map[string]interface{}{
			"org_id":     event.OrgID,
			"device_id":  event.DeviceID,
			"event_type": event.EventType,
			"timestamp":  event.Timestamp.UTC().Format(time.RFC3339),
			"payload":    event.Payload,
			"severity":   event.Severity,
		})
		if err != nil {
			return nil, fmt.Errorf("anchor: encode SIEM event: %w", err)
		}
		buffer.Write(line)
		buffer.WriteByte('\n')
	}
	return buffer.Bytes(), nil
}
