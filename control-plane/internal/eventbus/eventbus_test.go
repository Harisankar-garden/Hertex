package eventbus

import (
	"context"
	"errors"
	"testing"
	"time"
)

const (
	orgA = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	orgB = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"
)

func TestCrossOrgPublish_Denied(t *testing.T) {
	bus := NewBus()
	_ = bus.CreateTopic(context.Background(), orgA, "org-a-alerts")

	// orgB tries to publish to orgA's topic — must fail closed.
	err := bus.Publish(context.Background(), orgB, Event{
		Topic:     "org-a-alerts",
		EventID:   "evt-1",
		EventType: "tamper",
		Payload:   []byte("malicious"),
	})
	if !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied, got %v", err)
	}
}

func TestCrossOrgSubscribe_Denied(t *testing.T) {
	bus := NewBus()
	_ = bus.CreateTopic(context.Background(), orgA, "org-a-alerts")

	_, err := bus.Subscribe(context.Background(), orgB, "org-a-alerts")
	if !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied, got %v", err)
	}
}

func TestCrossOrgReadLog_Denied(t *testing.T) {
	bus := NewBus()
	_ = bus.CreateTopic(context.Background(), orgA, "org-a-alerts")

	_, err := bus.ReadLog(orgB, "org-a-alerts")
	if !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied, got %v", err)
	}
}

func TestSameOrgPublish_Allowed(t *testing.T) {
	bus := NewBus()
	_ = bus.CreateTopic(context.Background(), orgA, "org-a-alerts")

	err := bus.Publish(context.Background(), orgA, Event{
		Topic:     "org-a-alerts",
		EventID:   "evt-1",
		EventType: "compliance",
		Payload:   []byte("ok"),
	})
	if err != nil {
		t.Fatalf("same-org publish failed: %v", err)
	}

	events, err := bus.ReadLog(orgA, "org-a-alerts")
	if err != nil {
		t.Fatalf("read log: %v", err)
	}
	if len(events) != 1 || events[0].EventID != "evt-1" {
		t.Fatalf("unexpected events: %+v", events)
	}
}

func TestPublishForcesOrgID(t *testing.T) {
	bus := NewBus()
	_ = bus.CreateTopic(context.Background(), orgA, "org-a-alerts")

	// Caller tries to spoof OrgID in the event — must be overridden.
	err := bus.Publish(context.Background(), orgA, Event{
		OrgID:     orgB, // spoofed
		Topic:     "org-a-alerts",
		EventID:   "evt-spoof",
		EventType: "tamper",
	})
	if err != nil {
		t.Fatalf("publish: %v", err)
	}

	events, _ := bus.ReadLog(orgA, "org-a-alerts")
	if events[0].OrgID != orgA {
		t.Fatalf("OrgID was not forced to caller: got %s", events[0].OrgID)
	}
}

func TestSubscribe_ReceivesEvents(t *testing.T) {
	bus := NewBus()
	_ = bus.CreateTopic(context.Background(), orgA, "org-a-alerts")

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ch, err := bus.Subscribe(ctx, orgA, "org-a-alerts")
	if err != nil {
		t.Fatalf("subscribe: %v", err)
	}

	if err := bus.Publish(ctx, orgA, Event{Topic: "org-a-alerts", EventID: "e1", EventType: "test"}); err != nil {
		t.Fatalf("publish: %v", err)
	}

	select {
	case evt := <-ch:
		if evt.EventID != "e1" {
			t.Fatalf("unexpected event: %+v", evt)
		}
	case <-time.After(time.Second):
		t.Fatal("timed out waiting for event")
	}
}

func TestUnknownTopic_Denied(t *testing.T) {
	bus := NewBus()
	err := bus.Publish(context.Background(), orgA, Event{Topic: "nonexistent", EventID: "x"})
	if !errors.Is(err, ErrTopicNotFound) {
		t.Fatalf("expected ErrTopicNotFound, got %v", err)
	}
}

func TestMultipleOrgs_Isolated(t *testing.T) {
	bus := NewBus()
	_ = bus.CreateTopic(context.Background(), orgA, "alerts-a")
	_ = bus.CreateTopic(context.Background(), orgB, "alerts-b")

	if err := bus.Publish(context.Background(), orgA, Event{Topic: "alerts-a", EventID: "a1"}); err != nil {
		t.Fatalf("publish a: %v", err)
	}
	if err := bus.Publish(context.Background(), orgB, Event{Topic: "alerts-b", EventID: "b1"}); err != nil {
		t.Fatalf("publish b: %v", err)
	}

	eventsA, _ := bus.ReadLog(orgA, "alerts-a")
	eventsB, _ := bus.ReadLog(orgB, "alerts-b")

	if len(eventsA) != 1 || eventsA[0].EventID != "a1" {
		t.Fatalf("orgA events wrong: %+v", eventsA)
	}
	if len(eventsB) != 1 || eventsB[0].EventID != "b1" {
		t.Fatalf("orgB events wrong: %+v", eventsB)
	}

	// Cross-read denied.
	if _, err := bus.ReadLog(orgA, "alerts-b"); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("cross-org read not denied: %v", err)
	}
}
