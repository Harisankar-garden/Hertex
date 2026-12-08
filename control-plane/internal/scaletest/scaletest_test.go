package scaletest

import (
	"testing"
	"time"
)

func TestPushBenchmark_P99Under60s(t *testing.T) {
	cfg := PushBenchmarkConfig{Orgs: 10, DevicesPerOrg: 50, Pushes: 5}
	result := RunPushBenchmark(cfg)

	t.Logf("Push benchmark: delivered=%d missed=%d p50=%v p95=%v p99=%v max=%v elapsed=%v",
		result.Delivered, result.Missed, result.P50, result.P95, result.P99, result.Max, result.Elapsed)

	if result.P99 >= 60*time.Second {
		t.Fatalf("p99 push latency %v exceeds 60s gate", result.P99)
	}
	if result.Delivered == 0 {
		t.Fatal("no pushes delivered")
	}
}

func TestIsolationLoadTest_ZeroCrossOrgLeaks(t *testing.T) {
	cfg := IsolationConfig{Orgs: 100, DevicesPerOrg: 10000, Requests: 10000}
	result := RunIsolationLoadTest(cfg)

	t.Logf("Isolation load test: total=%d own_ok=%d cross_denied=%d cross_leaked=%d errors=%d",
		result.TotalRequests, result.OwnOrgOK, result.CrossOrgDenied, result.CrossOrgLeaked, result.Errors)

	if !result.OK() {
		t.Fatalf("isolation test failed: leaked=%d errors=%d", result.CrossOrgLeaked, result.Errors)
	}
	if result.CrossOrgDenied == 0 {
		t.Fatal("expected cross-org attempts to be denied")
	}
}

func TestIsolationLoadTest_SmallScale(t *testing.T) {
	cfg := IsolationConfig{Orgs: 5, DevicesPerOrg: 100, Requests: 500}
	result := RunIsolationLoadTest(cfg)

	if !result.OK() {
		t.Fatalf("small-scale isolation failed: %+v", result)
	}
}

func TestPushResult_OK_Gate(t *testing.T) {
	good := PushResult{P99: 5 * time.Second, Missed: 0}
	if !good.OK() {
		t.Fatal("expected OK for p99=5s")
	}

	bad := PushResult{P99: 61 * time.Second, Missed: 0}
	if bad.OK() {
		t.Fatal("expected NOT OK for p99=61s")
	}

	missed := PushResult{P99: 1 * time.Second, Missed: 5}
	if missed.OK() {
		t.Fatal("expected NOT OK when pushes missed")
	}
}
