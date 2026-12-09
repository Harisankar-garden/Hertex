// Package connmgr implements the Connection Manager for persistent device
// connections (Project Core §4.1.A). It provides:
//
//   - A server-side Hub that tracks active gRPC policy streams and pushes
//     new bundles to devices in near real time (sub-60s).
//   - A client-side ConnectionManager that maintains a persistent stream with
//     jittered reconnect (0–30s) and token-bucket rate limiting per org_id.
package connmgr

import (
	"context"
	"errors"
	"math/rand"
	"sync"
	"time"

	"control-plane/internal/policy"
)

var (
	// ErrStreamClosed is returned when attempting to send on a closed stream.
	ErrStreamClosed = errors.New("connmgr: stream is closed")
	// ErrNotConnected is returned when no stream is active.
	ErrNotConnected = errors.New("connmgr: not connected")
)

// Hub tracks active policy push streams and fans out new bundles to the
// matching devices. Each org has a map of deviceID -> channel.
type Hub struct {
	mu      sync.RWMutex
	streams map[string]map[string]chan *policy.Bundle // orgID -> deviceID -> channel
}

// NewHub creates a connection hub.
func NewHub() *Hub {
	return &Hub{
		streams: make(map[string]map[string]chan *policy.Bundle),
	}
}

// Register adds a push channel for a device. Returns a channel that the caller
// should read from to receive pushed bundles. The channel is buffered so
// pushes never block the publisher.
func (h *Hub) Register(orgID, deviceID string, ch chan *policy.Bundle) {
	h.mu.Lock()
	defer h.mu.Unlock()
	orgStreams, ok := h.streams[orgID]
	if !ok {
		orgStreams = make(map[string]chan *policy.Bundle)
		h.streams[orgID] = orgStreams
	}
	orgStreams[deviceID] = ch
}

// Unregister removes the push channel for a device.
func (h *Hub) Unregister(orgID, deviceID string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.removeLocked(orgID, deviceID, nil)
}

// UnregisterChannel removes ch only when it is still the channel registered
// for the device. A reconnect that replaced an older channel must not let the
// old stream remove the new registration.
func (h *Hub) UnregisterChannel(orgID, deviceID string, ch chan *policy.Bundle) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.removeLocked(orgID, deviceID, ch)
}

func (h *Hub) removeLocked(orgID, deviceID string, expected chan *policy.Bundle) {
	orgStreams, ok := h.streams[orgID]
	if !ok {
		return
	}
	if expected != nil && orgStreams[deviceID] != expected {
		return
	}
	delete(orgStreams, deviceID)
	if len(orgStreams) == 0 {
		delete(h.streams, orgID)
	}
}

// Notify sends a bundle to all connected devices in an org. Devices that are
// not connected are silently skipped.
func (h *Hub) Notify(orgID string, bundle *policy.Bundle) {
	h.mu.RLock()
	channels := make([]chan *policy.Bundle, 0, len(h.streams[orgID]))
	for _, ch := range h.streams[orgID] {
		channels = append(channels, ch)
	}
	h.mu.RUnlock()

	for _, ch := range channels {
		select {
		case ch <- bundle:
		default:
			// Channel full: skip this push to avoid blocking.
		}
	}
}

// Connected returns true when a device has an active stream.
func (h *Hub) Connected(orgID, deviceID string) bool {
	h.mu.RLock()
	defer h.mu.RUnlock()
	orgStreams, ok := h.streams[orgID]
	if !ok {
		return false
	}
	_, ok = orgStreams[deviceID]
	return ok
}

// DeviceCount returns the number of connected devices in an org.
func (h *Hub) DeviceCount(orgID string) int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	orgStreams, ok := h.streams[orgID]
	if !ok {
		return 0
	}
	return len(orgStreams)
}

// Jitter returns a random duration in [0, max] for reconnect backoff.
func Jitter(max time.Duration) time.Duration {
	return time.Duration(rand.Int63n(int64(max)))
}

// TokenBucket implements a simple token-bucket rate limiter.
type TokenBucket struct {
	mu     sync.Mutex
	tokens float64
	rate   float64 // tokens per second
	cap    float64
	last   time.Time
	clock  func() time.Time
}

// NewTokenBucket creates a token bucket with the given rate (tokens/sec) and
// capacity. The bucket starts full.
func NewTokenBucket(rate, cap float64) *TokenBucket {
	return &TokenBucket{
		tokens: cap,
		rate:   rate,
		cap:    cap,
		last:   time.Now(),
		clock:  time.Now,
	}
}

// Allow returns true when a token is available (consumes one), false otherwise.
func (b *TokenBucket) Allow() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	now := b.clock()
	elapsed := now.Sub(b.last).Seconds()
	b.last = now
	b.tokens += elapsed * b.rate
	if b.tokens > b.cap {
		b.tokens = b.cap
	}
	if b.tokens < 1.0 {
		return false
	}
	b.tokens--
	return true
}

// ConnectionState describes the current state of a ConnectionManager.
type ConnectionState int

const (
	// Disconnected means no stream is active and reconnect is not scheduled.
	Disconnected ConnectionState = iota
	// Connecting means a connection attempt is in progress.
	Connecting
	// Connected means a stream is active.
	Connected
	// Reconnecting means the stream was lost and a reconnect is scheduled.
	Reconnecting
)

// ConnectionManager maintains a persistent gRPC stream to the control plane
// for policy push and revocation notifications. It runs on the device/agent
// side.
type ConnectionManager struct {
	mu            sync.Mutex
	state         ConnectionState
	orgID         string
	deviceID      string
	dial          func(context.Context) (PolicyPushClient, error)
	rateLimiter   *TokenBucket
	reconnectMax  time.Duration
	onStateChange func(ConnectionState)
	stopCh        chan struct{}
	done          chan struct{}
	cancel        context.CancelFunc
	stopOnce      sync.Once
}

// PolicyPushClient is the client-side stream interface for policy push.
type PolicyPushClient interface {
	Send(*PushRequest) error
	Recv() (*policy.Bundle, error)
	CloseSend() error
	Context() context.Context
}

// PushRequest is a client-to-server push request (heartbeat, revocation ack).
type PushRequest struct {
	DeviceID  string
	OrgID     string
	Timestamp int64
}

// NewConnectionManager creates a connection manager for the given org/device.
// The dial function establishes a new gRPC stream. rateLimiter may be nil for
// no rate limiting.
func NewConnectionManager(orgID, deviceID string, dial func(context.Context) (PolicyPushClient, error), rateLimiter *TokenBucket) *ConnectionManager {
	return &ConnectionManager{
		orgID:        orgID,
		deviceID:     deviceID,
		dial:         dial,
		rateLimiter:  rateLimiter,
		reconnectMax: 30 * time.Second,
		state:        Disconnected,
		stopCh:       make(chan struct{}),
		done:         make(chan struct{}),
	}
}

// OnStateChange sets a callback invoked when the connection state changes.
func (cm *ConnectionManager) OnStateChange(fn func(ConnectionState)) {
	cm.mu.Lock()
	cm.onStateChange = fn
	cm.mu.Unlock()
}

// SetReconnectMax sets the maximum reconnect jitter window.
func (cm *ConnectionManager) SetReconnectMax(d time.Duration) {
	cm.mu.Lock()
	cm.reconnectMax = d
	cm.mu.Unlock()
}

// State returns the current connection state.
func (cm *ConnectionManager) State() ConnectionState {
	cm.mu.Lock()
	defer cm.mu.Unlock()
	return cm.state
}

// Start runs the connection manager loop until Stop is called.
func (cm *ConnectionManager) Start(ctx context.Context) {
	defer close(cm.done)
	for {
		select {
		case <-cm.stopCh:
			return
		default:
		}

		cm.setState(Connecting)
		client, err := cm.dial(ctx)
		if err != nil {
			cm.setState(Reconnecting)
			cm.sleepWithJitter()
			continue
		}

		cm.setState(Connected)
		cm.runStream(ctx, client)
		// Stream ended. Reconnect with jitter.
		cm.setState(Reconnecting)
		cm.sleepWithJitter()
	}
}

// Stop halts the connection manager. It is safe to call more than once.
func (cm *ConnectionManager) Stop() {
	cm.stopOnce.Do(func() { close(cm.stopCh) })

	// runStream publishes its cancel function from another goroutine, so the
	// pointer is read under the same mutex it is written with. Without this the
	// race detector (and, in principle, a stale read) sees Stop calling a cancel
	// function the stream goroutine is still installing.
	cm.mu.Lock()
	cancel := cm.cancel
	cm.mu.Unlock()
	if cancel != nil {
		cancel()
	}

	<-cm.done
}

func (cm *ConnectionManager) runStream(ctx context.Context, client PolicyPushClient) {
	ctx, cancel := context.WithCancel(ctx)
	cm.mu.Lock()
	cm.cancel = cancel
	cm.mu.Unlock()
	defer func() {
		cancel()
		_ = client.CloseSend()
	}()

	// Send an initial heartbeat/push request.
	req := &PushRequest{DeviceID: cm.deviceID, OrgID: cm.orgID, Timestamp: time.Now().Unix()}
	if err := client.Send(req); err != nil {
		return
	}

	// recvResult channels the outcome of a blocking Recv() so it can be
	// selected alongside stopCh and ctx.Done(), allowing shutdown to interrupt
	// a blocked receive.
	type recvResult struct {
		bundle *policy.Bundle
		err    error
	}

	for {
		// Check for shutdown before blocking on Recv.
		select {
		case <-cm.stopCh:
			return
		case <-ctx.Done():
			return
		default:
		}

		recvDone := make(chan recvResult, 1)
		go func() {
			b, err := client.Recv()
			recvDone <- recvResult{bundle: b, err: err}
		}()

		select {
		case <-cm.stopCh:
			return
		case <-ctx.Done():
			return
		case res := <-recvDone:
			if res.err != nil {
				return
			}
			// Bundle received: in a real implementation this would be handed to
			// the policy validator and applied locally.
			_ = res.bundle
		}
	}
}

func (cm *ConnectionManager) setState(s ConnectionState) {
	cm.mu.Lock()
	old := cm.state
	cm.state = s
	fn := cm.onStateChange
	cm.mu.Unlock()
	if old != s && fn != nil {
		fn(s)
	}
}

func (cm *ConnectionManager) sleepWithJitter() {
	select {
	case <-cm.stopCh:
		return
	case <-time.After(Jitter(cm.reconnectMax)):
	}
}
