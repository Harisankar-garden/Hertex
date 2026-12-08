package chaos

import (
	"testing"
)

func TestFuzzEventBus_100kIterations_ZeroCrashes(t *testing.T) {
	result := FuzzEventBus(100000, 10)
	t.Logf("EventBus fuzz: iterations=%d crashes=%d errors=%d elapsed=%v",
		result.Iterations, result.Crashes, result.Errors, result.Elapsed)
	if !result.OK() {
		t.Fatalf("FUZZ GATE FAILED: %d crashes in %d iterations", result.Crashes, result.Iterations)
	}
}

func TestFuzzAlertDedup_100kIterations_ZeroCrashes(t *testing.T) {
	result := FuzzAlertDedup(100000)
	t.Logf("AlertDedup fuzz: iterations=%d crashes=%d elapsed=%v",
		result.Iterations, result.Crashes, result.Elapsed)
	if !result.OK() {
		t.Fatalf("FUZZ GATE FAILED: %d crashes", result.Crashes)
	}
}

func TestFuzzEventBus_SmallScale(t *testing.T) {
	result := FuzzEventBus(1000, 5)
	if !result.OK() {
		t.Fatalf("small-scale fuzz failed: %+v", result)
	}
}

func TestFuzzResult_OK(t *testing.T) {
	good := FuzzResult{Crashes: 0}
	if !good.OK() {
		t.Fatal("expected OK")
	}
	bad := FuzzResult{Crashes: 1}
	if bad.OK() {
		t.Fatal("expected NOT OK")
	}
}
