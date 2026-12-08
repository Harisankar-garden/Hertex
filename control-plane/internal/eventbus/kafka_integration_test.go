package eventbus

// Integration coverage for the Kafka-backed event bus against a real broker.
//
// It is skipped unless TEST_KAFKA_BROKERS is set, exactly like the PostgreSQL
// and S3 integration suites:
//
//	TEST_KAFKA_BROKERS='127.0.0.1:9092' \
//	go test ./internal/eventbus -run Integration -v -count=1
//
// A single-node Redpanda broker is enough; see control-plane/README.md.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"
)

func kafkaBrokers(t *testing.T) []string {
	t.Helper()
	raw := os.Getenv("TEST_KAFKA_BROKERS")
	if strings.TrimSpace(raw) == "" {
		t.Skip("set TEST_KAFKA_BROKERS to run the Kafka integration tests")
	}
	var brokers []string
	for _, broker := range strings.Split(raw, ",") {
		if broker = strings.TrimSpace(broker); broker != "" {
			brokers = append(brokers, broker)
		}
	}
	if len(brokers) == 0 {
		t.Skip("TEST_KAFKA_BROKERS contains no broker addresses")
	}
	return brokers
}

// kafkaTestBus uses a per-run prefix so a leftover topic from a previous run
// can never make a test pass (or fail) accidentally.
func kafkaTestBus(t *testing.T) *KafkaBus {
	t.Helper()
	bus, err := NewKafkaBus(KafkaConfig{
		Brokers: kafkaBrokers(t),
		Prefix:  fmt.Sprintf("esptest%d", time.Now().UnixNano()),
	})
	if err != nil {
		t.Fatalf("new kafka bus: %v", err)
	}
	t.Cleanup(func() { _ = bus.Close() })
	return bus
}

// waitForEvent publishes until the subscription delivers an event. Kafka
// subscriptions become live asynchronously, so a single publish immediately
// after Subscribe could race the consumer's offset initialization.
func waitForEvent(t *testing.T, ctx context.Context, ch <-chan Event, publish func() error) Event {
	t.Helper()
	if err := publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case event, ok := <-ch:
			if !ok {
				t.Fatal("subscription closed before delivering an event")
			}
			return event
		case <-ticker.C:
			if err := publish(); err != nil {
				t.Fatalf("publish while waiting: %v", err)
			}
		case <-ctx.Done():
			t.Fatal("timed out waiting for a Kafka event")
		}
	}
}

func TestIntegrationKafkaPublishSubscribe(t *testing.T) {
	bus := kafkaTestBus(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	topic := "alerts"
	if err := bus.CreateTopic(ctx, orgA, topic); err != nil {
		t.Fatalf("create topic: %v", err)
	}
	// Creating it again for the same org is a no-op.
	if err := bus.CreateTopic(ctx, orgA, topic); err != nil {
		t.Fatalf("re-create topic: %v", err)
	}

	// Another org cannot claim, publish to, or subscribe from it.
	if err := bus.CreateTopic(ctx, orgB, topic); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("cross-org create: expected ErrAccessDenied, got %v", err)
	}
	if err := bus.Publish(ctx, orgB, Event{Topic: topic, EventID: "spoof"}); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("cross-org publish: expected ErrAccessDenied, got %v", err)
	}
	if _, err := bus.Subscribe(ctx, orgB, topic); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("cross-org subscribe: expected ErrAccessDenied, got %v", err)
	}

	ch, err := bus.Subscribe(ctx, orgA, topic)
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	wantTime := time.Now().UTC().Truncate(time.Millisecond)
	want := Event{
		OrgID:     orgB, // spoofed; must be overwritten with the caller
		Topic:     topic,
		EventID:   "evt-kafka-1",
		EventType: "tamper",
		Payload:   []byte("binary modified"),
		Timestamp: wantTime,
	}
	got := waitForEvent(t, ctx, ch, func() error {
		return bus.Publish(ctx, orgA, want)
	})

	if got.OrgID != orgA {
		t.Fatalf("OrgID = %q, want the caller %q", got.OrgID, orgA)
	}
	if got.EventID != want.EventID || got.EventType != want.EventType {
		t.Fatalf("unexpected event identity: %+v", got)
	}
	if !bytes.Equal(got.Payload, want.Payload) {
		t.Fatalf("payload = %q, want %q", got.Payload, want.Payload)
	}
	if !got.Timestamp.Equal(wantTime) {
		t.Fatalf("timestamp = %v, want %v", got.Timestamp, wantTime)
	}
}

func TestIntegrationKafkaFanOut(t *testing.T) {
	bus := kafkaTestBus(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	topic := "fanout"
	if err := bus.CreateTopic(ctx, orgA, topic); err != nil {
		t.Fatalf("create topic: %v", err)
	}
	first, err := bus.Subscribe(ctx, orgA, topic)
	if err != nil {
		t.Fatalf("subscribe first: %v", err)
	}
	second, err := bus.Subscribe(ctx, orgA, topic)
	if err != nil {
		t.Fatalf("subscribe second: %v", err)
	}

	// Both subscriptions must see the event: a shared consumer group would
	// load-balance it to only one of them.
	firstGot, secondGot := false, false
	publish := func() error {
		return bus.Publish(ctx, orgA, Event{
			Topic:     topic,
			EventID:   "evt-fanout",
			EventType: "compliance",
		})
	}
	if err := publish(); err != nil {
		t.Fatalf("publish: %v", err)
	}
	ticker := time.NewTicker(200 * time.Millisecond)
	defer ticker.Stop()
	for !firstGot || !secondGot {
		select {
		case _, ok := <-first:
			if !ok {
				t.Fatal("first subscription closed")
			}
			firstGot = true
		case _, ok := <-second:
			if !ok {
				t.Fatal("second subscription closed")
			}
			secondGot = true
		case <-ticker.C:
			if err := publish(); err != nil {
				t.Fatalf("publish while waiting: %v", err)
			}
		case <-ctx.Done():
			t.Fatalf("timed out: first=%v second=%v", firstGot, secondGot)
		}
	}
}
