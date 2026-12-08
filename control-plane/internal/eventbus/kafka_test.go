package eventbus

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/segmentio/kafka-go"
)

func TestNewKafkaBus_RequiresBroker(t *testing.T) {
	if _, err := NewKafkaBus(KafkaConfig{}); err == nil {
		t.Fatal("expected an error with no brokers")
	}
	if _, err := NewKafkaBus(KafkaConfig{Brokers: []string{"  "}}); err == nil {
		t.Fatal("expected an error with only blank brokers")
	}
}

func TestNewKafkaBus_RejectsInvalidPrefix(t *testing.T) {
	if _, err := NewKafkaBus(KafkaConfig{
		Brokers: []string{"127.0.0.1:9092"},
		Prefix:  "bad prefix",
	}); !errors.Is(err, ErrInvalidTopic) {
		t.Fatalf("expected ErrInvalidTopic, got %v", err)
	}
}

func TestKafkaBus_PhysicalTopicEmbedsOrg(t *testing.T) {
	bus, err := NewKafkaBus(KafkaConfig{Brokers: []string{"127.0.0.1:9092"}, Prefix: "esp"})
	if err != nil {
		t.Fatal(err)
	}
	if got := bus.physicalTopic(orgA, "alerts"); got != "esp."+orgA+".alerts" {
		t.Fatalf("physical topic = %q", got)
	}
	// The two organisations can use the same logical name without colliding.
	if bus.physicalTopic(orgA, "alerts") == bus.physicalTopic(orgB, "alerts") {
		t.Fatal("the physical topic does not embed the organisation")
	}
}

func TestKafkaBus_RejectsInvalidTopicNames(t *testing.T) {
	bus, err := NewKafkaBus(KafkaConfig{Brokers: []string{"127.0.0.1:9092"}})
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]struct {
		orgID string
		topic string
	}{
		"empty org":      {"", "alerts"},
		"empty topic":    {orgA, ""},
		"space":          {orgA, "bad topic"},
		"slash":          {orgA, "bad/topic"},
		"newline":        {orgA, "bad\ntopic"},
		"bad org":        {"org A", "alerts"},
		"overlong topic": {orgA, strings.Repeat("a", kafkaTopicMaxLen)},
	}
	for name, tc := range cases {
		tc := tc
		t.Run(name, func(t *testing.T) {
			if err := bus.validateTopic(tc.orgID, tc.topic); !errors.Is(err, ErrInvalidTopic) {
				t.Fatalf("expected ErrInvalidTopic, got %v", err)
			}
		})
	}
}

func TestKafkaBus_ValidTopicNames(t *testing.T) {
	bus, err := NewKafkaBus(KafkaConfig{Brokers: []string{"127.0.0.1:9092"}})
	if err != nil {
		t.Fatal(err)
	}
	for _, topic := range []string{"alerts", "org-a-alerts", "fuzz_" + orgA, "v1.2"} {
		if err := bus.validateTopic(orgA, topic); err != nil {
			t.Fatalf("topic %q rejected: %v", topic, err)
		}
	}
}

func TestKafkaBus_UnregisteredTopicIsNotFound(t *testing.T) {
	bus, err := NewKafkaBus(KafkaConfig{Brokers: []string{"127.0.0.1:9092"}})
	if err != nil {
		t.Fatal(err)
	}
	if err := bus.Publish(context.Background(), orgA, Event{Topic: "missing"}); !errors.Is(err, ErrTopicNotFound) {
		t.Fatalf("expected ErrTopicNotFound, got %v", err)
	}
	if _, err := bus.Subscribe(context.Background(), orgA, "missing"); !errors.Is(err, ErrTopicNotFound) {
		t.Fatalf("expected ErrTopicNotFound, got %v", err)
	}
}

func TestKafkaBus_CreateTopicConflictIsDenied(t *testing.T) {
	bus, err := NewKafkaBus(KafkaConfig{Brokers: []string{"127.0.0.1:9092"}})
	if err != nil {
		t.Fatal(err)
	}
	// Seed the ACL without touching the network; CreateTopic's ownership
	// check runs before the broker connection.
	bus.acl.Register("alerts", orgA)
	if err := bus.CreateTopic(context.Background(), orgB, "alerts"); !errors.Is(err, ErrAccessDenied) {
		t.Fatalf("expected ErrAccessDenied, got %v", err)
	}
}

func TestMapKafkaError(t *testing.T) {
	if err := mapKafkaError(kafka.UnknownTopicOrPartition); !errors.Is(err, ErrTopicNotFound) {
		t.Fatalf("unknown topic: %v", err)
	}
	for _, code := range []kafka.Error{kafka.TopicAuthorizationFailed, kafka.GroupAuthorizationFailed} {
		if err := mapKafkaError(code); !errors.Is(err, ErrAccessDenied) {
			t.Fatalf("authorization error %v: %v", code, err)
		}
	}
	plain := errors.New("connection reset")
	if err := mapKafkaError(plain); !errors.Is(err, plain) {
		t.Fatalf("plain error was rewritten: %v", err)
	}
}

func TestKafkaBus_SubscriptionGroupIsUnique(t *testing.T) {
	bus, err := NewKafkaBus(KafkaConfig{Brokers: []string{"127.0.0.1:9092"}, Prefix: "esp"})
	if err != nil {
		t.Fatal(err)
	}
	first := bus.subscriptionGroup(orgA, "alerts")
	second := bus.subscriptionGroup(orgA, "alerts")
	if first == second {
		t.Fatal("two subscriptions share a consumer group, so they would load-balance instead of fan out")
	}
	if !strings.HasPrefix(first, "esp-sub-") {
		t.Fatalf("group id = %q", first)
	}
}
