package connmgr

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"control-plane/internal/policy"
)

type fakePushClient struct {
	mu     sync.Mutex
	sent   []*PushRequest
	recvCh chan *policy.Bundle
	done   chan struct{}
	err    error
	closed bool
	ctx    context.Context
}

func (f *fakePushClient) Send(req *PushRequest) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.sent = append(f.sent, req)
	return f.err
}

func (f *fakePushClient) Recv() (*policy.Bundle, error) {
	select {
	case <-f.done:
		return nil, errors.New("stream closed")
	case b, ok := <-f.recvCh:
		if !ok {
			return nil, errors.New("stream ended")
		}
		return b, nil
	}
}

func (f *fakePushClient) CloseSend() error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if !f.closed {
		f.closed = true
		close(f.done)
		close(f.recvCh)
	}
	return nil
}

func (f *fakePushClient) Context() context.Context {
	return f.ctx
}

func newFakeDial(client *fakePushClient) func(context.Context) (PolicyPushClient, error) {
	return func(context.Context) (PolicyPushClient, error) {
		return client, nil
	}
}

func TestConnectionManagerStartStop(t *testing.T) {
	client := &fakePushClient{ctx: context.Background(), recvCh: make(chan *policy.Bundle, 1), done: make(chan struct{})}
	dial := newFakeDial(client)
	cm := NewConnectionManager("org-1", "device-1", dial, nil)

	ctx, cancel := context.WithCancel(context.Background())
	go cm.Start(ctx)
	time.Sleep(50 * time.Millisecond)

	if cm.State() != Connected {
		t.Fatalf("state = %v, want Connected", cm.State())
	}

	cm.Stop()
	cancel()

	// After Stop, the manager is in a terminal state (not Connecting).
	if cm.State() == Connecting {
		t.Fatalf("state after stop = %v, should not be Connecting", cm.State())
	}
	if len(client.sent) == 0 {
		t.Fatal("no push request sent")
	}
	if client.sent[0].DeviceID != "device-1" || client.sent[0].OrgID != "org-1" {
		t.Fatalf("unexpected push request: %+v", client.sent[0])
	}
	if !client.closed {
		t.Fatal("stream was not closed on stop")
	}
}

func TestConnectionManagerJitterReconnect(t *testing.T) {
	attempts := 0
	var mu sync.Mutex
	dial := func(context.Context) (PolicyPushClient, error) {
		mu.Lock()
		attempts++
		a := attempts
		mu.Unlock()
		if a == 1 {
			return nil, errors.New("dial failed")
		}
		return &fakePushClient{ctx: context.Background(), recvCh: make(chan *policy.Bundle, 1), done: make(chan struct{})}, nil
	}

	cm := NewConnectionManager("org-1", "device-1", dial, nil)
	cm.SetReconnectMax(100 * time.Millisecond)

	ctx, cancel := context.WithCancel(context.Background())
	go cm.Start(ctx)
	time.Sleep(300 * time.Millisecond)

	mu.Lock()
	a := attempts
	mu.Unlock()
	if a < 2 {
		t.Fatalf("expected at least 2 dial attempts, got %d", a)
	}

	cm.Stop()
	cancel()
}

func TestConnectionManagerRateLimiter(t *testing.T) {
	// Rate limiter: 10 tokens/sec, capacity 1. Only 1 token available immediately.
	limiter := NewTokenBucket(10, 1)
	if !limiter.Allow() {
		t.Fatal("first token should be allowed")
	}
	if limiter.Allow() {
		t.Fatal("second token should be denied (bucket empty)")
	}
	// Wait for tokens to refill.
	time.Sleep(150 * time.Millisecond)
	if !limiter.Allow() {
		t.Fatal("token should be refilled after waiting")
	}
}

func TestHubRegisterNotify(t *testing.T) {
	hub := NewHub()
	orgID := "org-1"
	deviceID := "device-1"

	ch := make(chan *policy.Bundle, 10)
	hub.Register(orgID, deviceID, ch)
	defer hub.Unregister(orgID, deviceID)

	if !hub.Connected(orgID, deviceID) {
		t.Fatal("device should be connected after Register")
	}
	if hub.DeviceCount(orgID) != 1 {
		t.Fatalf("device count = %d, want 1", hub.DeviceCount(orgID))
	}

	bundle := &policy.Bundle{PolicyID: "p1", VersionEpoch: 1, Payload: []byte("data")}
	hub.Notify(orgID, bundle)

	select {
	case received := <-ch:
		if received.PolicyID != "p1" || received.VersionEpoch != 1 {
			t.Fatalf("unexpected bundle: %+v", received)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("bundle not received on channel")
	}
}

func TestHubNotifyUnregisteredDevice(t *testing.T) {
	hub := NewHub()
	// No device registered; Notify should not panic.
	hub.Notify("org-1", &policy.Bundle{PolicyID: "p1"})
	if hub.DeviceCount("org-1") != 0 {
		t.Fatalf("device count = %d, want 0", hub.DeviceCount("org-1"))
	}
}

func TestHubUnregister(t *testing.T) {
	hub := NewHub()
	ch := make(chan *policy.Bundle, 10)
	hub.Register("org-1", "device-1", ch)
	hub.Unregister("org-1", "device-1")

	if hub.Connected("org-1", "device-1") {
		t.Fatal("device should not be connected after Unregister")
	}
	if hub.DeviceCount("org-1") != 0 {
		t.Fatalf("device count = %d, want 0", hub.DeviceCount("org-1"))
	}
}

func TestJitterRange(t *testing.T) {
	max := 30 * time.Second
	for i := 0; i < 100; i++ {
		d := Jitter(max)
		if d < 0 || d >= max {
			t.Fatalf("jitter = %v, want [0, %v)", d, max)
		}
	}
}
