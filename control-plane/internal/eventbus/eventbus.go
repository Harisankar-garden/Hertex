// Package eventbus implements per-org topic isolation for the event bus.
// In production this is backed by Kafka/Pulsar with per-org ACLs; the
// in-memory implementation here enforces the same isolation contract for
// testing and self-hosted deployments.
package eventbus

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"
)

var (
	// ErrAccessDenied is returned when a caller attempts to access another org's topic.
	ErrAccessDenied = errors.New("eventbus: cross-org access denied")
	// ErrTopicNotFound is returned when a topic does not exist.
	ErrTopicNotFound = errors.New("eventbus: topic not found")
)

// Broker is the event-bus contract. Bus is the in-memory implementation used
// by tests and single-process deployments; KafkaBus is the production
// implementation. Both enforce the same per-org isolation rule: a caller can
// only reach a topic owned by its own organisation.
type Broker interface {
	// CreateTopic registers a topic owned by the given organisation.
	CreateTopic(ctx context.Context, orgID, topic string) error
	// Publish appends an event to a topic owned by callerOrgID.
	Publish(ctx context.Context, callerOrgID string, event Event) error
	// Subscribe returns a channel of events for a topic owned by callerOrgID.
	Subscribe(ctx context.Context, callerOrgID, topic string) (<-chan Event, error)
}

// Event is a single event published to an org-scoped topic.
type Event struct {
	OrgID     string
	Topic     string
	EventID   string
	EventType string
	Payload   []byte
	Timestamp time.Time
}

// TopicACL enforces per-org isolation. A caller authenticated as orgA
// cannot produce to or consume from orgB's topics.
type TopicACL struct {
	mu    sync.RWMutex
	owner map[string]string // topic -> orgID
}

// NewTopicACL creates an empty ACL registry.
func NewTopicACL() *TopicACL {
	return &TopicACL{owner: make(map[string]string)}
}

// Register binds a topic to an org. Only the owning org can access it.
func (a *TopicACL) Register(topic, orgID string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.owner[topic] = orgID
}

// Owner returns the organisation that registered the topic, if any.
func (a *TopicACL) Owner(topic string) (string, bool) {
	a.mu.RLock()
	defer a.mu.RUnlock()
	owner, ok := a.owner[topic]
	return owner, ok
}

// CheckAccess verifies that the caller's org owns the topic.
// Returns ErrAccessDenied if the org does not match.
func (a *TopicACL) CheckAccess(topic, callerOrgID string) error {
	a.mu.RLock()
	defer a.mu.RUnlock()
	owner, ok := a.owner[topic]
	if !ok {
		return fmt.Errorf("%w: %s", ErrTopicNotFound, topic)
	}
	if owner != callerOrgID {
		return fmt.Errorf("%w: org %s cannot access topic %s (owned by %s)",
			ErrAccessDenied, callerOrgID, topic, owner)
	}
	return nil
}

// Bus is the in-memory per-org event bus. All produce/consume operations are
// ACL-checked against the caller's authenticated org_id.
var _ Broker = (*Bus)(nil)

type Bus struct {
	mu     sync.RWMutex
	acl    *TopicACL
	topics map[string][]Event // topic -> events (in-memory log)
	subs   map[string][]chan Event
}

// NewBus creates an event bus with per-org ACL enforcement.
func NewBus() *Bus {
	return &Bus{
		acl:    NewTopicACL(),
		topics: make(map[string][]Event),
		subs:   make(map[string][]chan Event),
	}
}

// CreateTopic registers a topic owned by the given org.
func (b *Bus) CreateTopic(_ context.Context, orgID, topic string) error {
	b.acl.Register(topic, orgID)
	b.mu.Lock()
	defer b.mu.Unlock()
	if _, ok := b.topics[topic]; !ok {
		b.topics[topic] = nil
	}
	return nil
}

// Publish appends an event to a topic after ACL verification.
// The caller's orgID must match the topic owner.
func (b *Bus) Publish(ctx context.Context, callerOrgID string, event Event) error {
	if err := b.acl.CheckAccess(event.Topic, callerOrgID); err != nil {
		return err
	}
	// Force the event's OrgID to the authenticated caller (prevent spoofing).
	event.OrgID = callerOrgID
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}

	b.mu.Lock()
	b.topics[event.Topic] = append(b.topics[event.Topic], event)
	subs := b.subs[event.Topic]
	b.mu.Unlock()

	// Fan out to subscribers (non-blocking).
	for _, ch := range subs {
		select {
		case ch <- event:
		default:
		}
	}
	return nil
}

// Subscribe returns a channel of events for a topic after ACL verification.
func (b *Bus) Subscribe(ctx context.Context, callerOrgID, topic string) (<-chan Event, error) {
	if err := b.acl.CheckAccess(topic, callerOrgID); err != nil {
		return nil, err
	}

	ch := make(chan Event, 256)
	b.mu.Lock()
	b.subs[topic] = append(b.subs[topic], ch)
	b.mu.Unlock()

	// Unsubscribe when context is cancelled.
	go func() {
		<-ctx.Done()
		b.mu.Lock()
		defer b.mu.Unlock()
		subs := b.subs[topic]
		for i, s := range subs {
			if s == ch {
				b.subs[topic] = append(subs[:i], subs[i+1:]...)
				break
			}
		}
		close(ch)
	}()

	return ch, nil
}

// ReadLog returns all events in a topic after ACL verification (for DLQ/SIEM export).
func (b *Bus) ReadLog(callerOrgID, topic string) ([]Event, error) {
	if err := b.acl.CheckAccess(topic, callerOrgID); err != nil {
		return nil, err
	}
	b.mu.RLock()
	defer b.mu.RUnlock()
	events := b.topics[topic]
	out := make([]Event, len(events))
	copy(out, events)
	return out, nil
}
