// Package scaletest implements the multi-tenant isolation and scale test
// suite (CHUNK-3.3). It provides:
//   - A load generator simulating 10k devices/org across 100 orgs
//   - A policy push latency benchmark (p99 < 60s gate)
//   - Cross-org isolation verification at scale
package scaletest

import (
	"fmt"
	"sync"
	"sync/atomic"
	"time"

	"control-plane/internal/connmgr"
	"control-plane/internal/policy"
)

// PushBenchmarkConfig configures the policy push latency benchmark.
type PushBenchmarkConfig struct {
	Orgs          int
	DevicesPerOrg int
	Pushes        int
}

// DefaultPushConfig returns the CI-scale benchmark: 100 orgs × 100 devices × 10 pushes.
func DefaultPushConfig() PushBenchmarkConfig {
	return PushBenchmarkConfig{Orgs: 100, DevicesPerOrg: 100, Pushes: 10}
}

// PushResult holds the latency statistics from a push benchmark.
type PushResult struct {
	TotalPushes   int64
	Delivered     int64
	Missed        int64
	P50           time.Duration
	P95           time.Duration
	P99           time.Duration
	Max           time.Duration
	Elapsed       time.Duration
}

// OK returns true when the p99 push latency is under 60 seconds.
func (r PushResult) OK() bool {
	return r.P99 < 60*time.Second && r.Missed == 0
}

// RunPushBenchmark measures policy push latency through the connmgr Hub.
// Each simulated device registers a push channel; the benchmark publishes
// bundles and measures delivery latency per device.
func RunPushBenchmark(cfg PushBenchmarkConfig) PushResult {
	hub := connmgr.NewHub()
	var latencies []time.Duration
	var mu sync.Mutex
	var delivered, missed int64

	// Register devices.
	type device struct {
		orgID    string
		deviceID string
		ch       chan *policy.Bundle
	}
	var devices []device

	for o := 0; o < cfg.Orgs; o++ {
		orgID := fmt.Sprintf("org-%04d", o)
		for d := 0; d < cfg.DevicesPerOrg; d++ {
			deviceID := fmt.Sprintf("device-%04d-%05d", o, d)
			ch := make(chan *policy.Bundle, 64)
			hub.Register(orgID, deviceID, ch)
			devices = append(devices, device{orgID, deviceID, ch})
		}
	}

	// Start receivers.
	var wg sync.WaitGroup
	for _, dev := range devices {
		wg.Add(1)
		go func(d device) {
			defer wg.Done()
			for bundle := range d.ch {
				sent := time.Unix(0, int64(bundle.VersionEpoch))
				lat := time.Since(sent)
				mu.Lock()
				latencies = append(latencies, lat)
				mu.Unlock()
				atomic.AddInt64(&delivered, 1)
			}
		}(dev)
	}

	// Publish pushes.
	start := time.Now()
	for p := 0; p < cfg.Pushes; p++ {
		for o := 0; o < cfg.Orgs; o++ {
			orgID := fmt.Sprintf("org-%04d", o)
			bundle := &policy.Bundle{
				PolicyID:     fmt.Sprintf("bench-policy-%d", p),
				VersionEpoch: uint64(time.Now().UnixNano()),
				Payload:      []byte("{}"),
			}
			hub.Notify(orgID, bundle)
		}
	}

	// Wait for delivery (with timeout).
	time.Sleep(100 * time.Millisecond)
	elapsed := time.Since(start)

	// Close channels and wait.
	for _, dev := range devices {
		close(dev.ch)
	}
	wg.Wait()

	missed = int64(cfg.Orgs*cfg.Pushes) - delivered
	if missed < 0 {
		missed = 0
	}

	// Compute percentiles.
	result := PushResult{
		TotalPushes: int64(cfg.Orgs * cfg.Pushes),
		Delivered:   delivered,
		Missed:      missed,
		Elapsed:     elapsed,
	}
	if len(latencies) > 0 {
		sortDurations(latencies)
		result.P50 = percentile(latencies, 50)
		result.P95 = percentile(latencies, 95)
		result.P99 = percentile(latencies, 99)
		result.Max = latencies[len(latencies)-1]
	}
	return result
}

func sortDurations(d []time.Duration) {
	// Simple insertion sort for benchmark sizes.
	for i := 1; i < len(d); i++ {
		for j := i; j > 0 && d[j] < d[j-1]; j-- {
			d[j], d[j-1] = d[j-1], d[j]
		}
	}
}

func percentile(sorted []time.Duration, p int) time.Duration {
	idx := (p * len(sorted)) / 100
	if idx >= len(sorted) {
		idx = len(sorted) - 1
	}
	return sorted[idx]
}
