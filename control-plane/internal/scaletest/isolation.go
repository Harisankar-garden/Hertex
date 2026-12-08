package scaletest

import (
	"fmt"
	"sync"
	"sync/atomic"

	"control-plane/internal/eventbus"
)

// IsolationConfig configures the cross-org isolation load test.
type IsolationConfig struct {
	Orgs          int
	DevicesPerOrg int
	Requests      int
}

// DefaultIsolationConfig returns 100 orgs × 10k devices/org × 10k requests.
func DefaultIsolationConfig() IsolationConfig {
	return IsolationConfig{Orgs: 100, DevicesPerOrg: 10000, Requests: 10000}
}

// IsolationResult holds the outcome of the isolation load test.
type IsolationResult struct {
	TotalRequests  int64
	OwnOrgOK       int64
	CrossOrgDenied int64
	CrossOrgLeaked int64
	Errors         int64
}

// OK returns true when zero cross-org leaks occurred.
func (r IsolationResult) OK() bool {
	return r.CrossOrgLeaked == 0 && r.Errors == 0
}

// RunIsolationLoadTest simulates devices publishing events and attempting
// cross-org access. Verifies that the event bus ACL denies all cross-org
// operations even under concurrent load.
func RunIsolationLoadTest(cfg IsolationConfig) IsolationResult {
	bus := eventbus.NewBus()

	// Create topics for each org.
	for o := 0; o < cfg.Orgs; o++ {
		orgID := fmt.Sprintf("scale-org-%04d", o)
		_ = bus.CreateTopic(nil, orgID, fmt.Sprintf("alerts-%04d", o))
	}

	var ownOK, crossDenied, crossLeaked, errs int64
	var wg sync.WaitGroup
	workers := 16
	requestsPerWorker := cfg.Requests / workers

	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func(workerID int) {
			defer wg.Done()
			for i := 0; i < requestsPerWorker; i++ {
				// Pick a random org for this request.
				orgIdx := (workerID*requestsPerWorker + i) % cfg.Orgs
				orgID := fmt.Sprintf("scale-org-%04d", orgIdx)
				topic := fmt.Sprintf("alerts-%04d", orgIdx)

				// Own-org publish (should succeed).
				err := bus.Publish(nil, orgID, eventbus.Event{
					Topic:     topic,
					EventID:   fmt.Sprintf("evt-%d-%d", workerID, i),
					EventType: "compliance",
					Payload:   []byte("ok"),
				})
				if err == nil {
					atomic.AddInt64(&ownOK, 1)
				} else {
					atomic.AddInt64(&errs, 1)
				}

				// Cross-org publish attempt (should be denied).
				otherIdx := (orgIdx + 1) % cfg.Orgs
				otherTopic := fmt.Sprintf("alerts-%04d", otherIdx)
				err = bus.Publish(nil, orgID, eventbus.Event{
					Topic:     otherTopic,
					EventID:   fmt.Sprintf("cross-%d-%d", workerID, i),
					EventType: "tamper",
					Payload:   []byte("attack"),
				})
				if err != nil {
					atomic.AddInt64(&crossDenied, 1)
				} else {
					atomic.AddInt64(&crossLeaked, 1)
				}
			}
		}(w)
	}
	wg.Wait()

	return IsolationResult{
		TotalRequests:  int64(cfg.Requests * 2),
		OwnOrgOK:       ownOK,
		CrossOrgDenied: crossDenied,
		CrossOrgLeaked: crossLeaked,
		Errors:         errs,
	}
}
