package eventbus

// Kafka-backed event bus.
//
// The in-memory Bus is fine for a single process, but events have to survive a
// restart and be visible to every replica, which is what Kafka is for. This
// adapter keeps the same tenant contract as the in-memory implementation:
//
//   - every logical topic belongs to exactly one organisation;
//   - the caller's authenticated org is the only one that can publish to or
//     subscribe from it;
//   - the physical Kafka topic embeds the org id, so even a bug in the ACL
//     cannot make one organisation read another's records.
//
// Physical topics are named <prefix>.<org-id>.<logical-topic>. Topics are
// never auto-created: CreateTopic is the only way in, which mirrors the
// in-memory bus and prevents a typo from silently creating an unowned topic.

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/segmentio/kafka-go"
)

const (
	// defaultKafkaPrefix namespaces this platform's topics in a shared
	// cluster.
	defaultKafkaPrefix = "esp"

	// kafkaTopicMaxLen is the broker's limit on a topic name.
	kafkaTopicMaxLen = 249

	defaultKafkaWriteTimeout = 10 * time.Second
	defaultKafkaReadMaxBytes = 10 << 20 // 10 MiB
)

// ErrInvalidTopic means a topic or org id is not usable as a Kafka name.
var ErrInvalidTopic = errors.New("eventbus: invalid topic name")

// kafkaName allows the characters Kafka accepts in a topic name. Org ids are
// UUIDs and the existing topics are lowercase words with digits and dashes.
var kafkaName = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// KafkaConfig configures the Kafka broker.
type KafkaConfig struct {
	// Brokers is the bootstrap broker list. At least one address is required.
	Brokers []string

	// Prefix namespaces every physical topic. It defaults to "esp".
	Prefix string

	// ClientID is sent to the broker for diagnostics. It is optional.
	ClientID string

	// Partitions and ReplicationFactor are used when a topic is created.
	// They default to 1 and 1, which suits a single-broker deployment.
	Partitions        int
	ReplicationFactor int

	// WriteTimeout bounds one publish. It defaults to 10 seconds.
	WriteTimeout time.Duration

	// ReadMaxBytes bounds one fetched batch. It defaults to 10 MiB.
	ReadMaxBytes int
}

// KafkaBus is the Kafka-backed Broker.
var _ Broker = (*KafkaBus)(nil)

type KafkaBus struct {
	cfg KafkaConfig
	acl *TopicACL

	mu      sync.Mutex
	writers map[string]*kafka.Writer

	subSeq uint64
}

// NewKafkaBus validates the configuration and returns a Kafka-backed broker.
// No connection is opened until the first operation.
func NewKafkaBus(cfg KafkaConfig) (*KafkaBus, error) {
	brokers := make([]string, 0, len(cfg.Brokers))
	for _, broker := range cfg.Brokers {
		if broker = strings.TrimSpace(broker); broker != "" {
			brokers = append(brokers, broker)
		}
	}
	if len(brokers) == 0 {
		return nil, errors.New("eventbus: at least one Kafka broker is required")
	}
	cfg.Brokers = brokers

	if cfg.Prefix == "" {
		cfg.Prefix = defaultKafkaPrefix
	}
	if err := validateKafkaName(cfg.Prefix); err != nil {
		return nil, fmt.Errorf("eventbus: invalid Kafka prefix: %w", err)
	}
	if cfg.Partitions <= 0 {
		cfg.Partitions = 1
	}
	if cfg.ReplicationFactor <= 0 {
		cfg.ReplicationFactor = 1
	}
	if cfg.WriteTimeout <= 0 {
		cfg.WriteTimeout = defaultKafkaWriteTimeout
	}
	if cfg.ReadMaxBytes <= 0 {
		cfg.ReadMaxBytes = defaultKafkaReadMaxBytes
	}

	return &KafkaBus{
		cfg:     cfg,
		acl:     NewTopicACL(),
		writers: make(map[string]*kafka.Writer),
	}, nil
}

// CreateTopic registers the topic for the organisation and creates the
// physical Kafka topic. Creating an existing topic for the same organisation
// is a no-op; claiming another organisation's topic is refused.
func (b *KafkaBus) CreateTopic(ctx context.Context, orgID, topic string) error {
	if err := b.validateTopic(orgID, topic); err != nil {
		return err
	}
	if owner, ok := b.acl.Owner(topic); ok && owner != orgID {
		return fmt.Errorf("%w: org %s cannot own topic %s (owned by %s)",
			ErrAccessDenied, orgID, topic, owner)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if err := b.ensurePhysicalTopic(ctx, b.physicalTopic(orgID, topic)); err != nil {
		return err
	}
	b.acl.Register(topic, orgID)
	return nil
}

// Publish appends an event to the caller's topic.
func (b *KafkaBus) Publish(ctx context.Context, callerOrgID string, event Event) error {
	if err := b.acl.CheckAccess(event.Topic, callerOrgID); err != nil {
		return err
	}
	if err := b.validateTopic(callerOrgID, event.Topic); err != nil {
		return err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	// Never trust an OrgID supplied by the caller.
	event.OrgID = callerOrgID
	if event.Timestamp.IsZero() {
		event.Timestamp = time.Now().UTC()
	}
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("eventbus: encode event %s: %w", event.EventID, err)
	}

	writer := b.writerFor(b.physicalTopic(callerOrgID, event.Topic))
	return writeWithRetry(ctx, writer, kafka.Message{
		Key:   []byte(event.EventID),
		Value: body,
		Time:  event.Timestamp,
	})
}

// kafkaPublishRetryTimeout bounds how long Publish retries a transient broker
// error. Topic creation and leader election are eventually consistent even
// after the broker acknowledges them.
const kafkaPublishRetryTimeout = 5 * time.Second

// writeWithRetry writes one message, retrying the errors that mean "not ready
// yet". Kafka can deliver an event more than once (for example, when a write
// times out after the broker committed it), so consumers deduplicate on
// EventID.
func writeWithRetry(ctx context.Context, writer *kafka.Writer, message kafka.Message) error {
	deadline := time.Now().Add(kafkaPublishRetryTimeout)
	delay := 50 * time.Millisecond
	for {
		err := writer.WriteMessages(ctx, message)
		if err == nil {
			return nil
		}
		if !isRetryableKafkaError(err) || time.Now().After(deadline) {
			return mapKafkaError(err)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		if delay < time.Second {
			delay *= 2
		}
	}
}

// isRetryableKafkaError covers the metadata and leadership errors that a
// freshly created topic can produce for a short window.
func isRetryableKafkaError(err error) bool {
	var kafkaErr kafka.Error
	if errors.As(err, &kafkaErr) {
		switch kafkaErr {
		case kafka.UnknownTopicOrPartition,
			kafka.LeaderNotAvailable,
			kafka.NotLeaderForPartition,
			kafka.RequestTimedOut,
			kafka.NotEnoughReplicas,
			kafka.NotEnoughReplicasAfterAppend:
			return true
		}
	}
	// kafka.WriteErrors does not unwrap, so fall back to the rendered text.
	text := strings.ToLower(err.Error())
	return strings.Contains(text, "unknown topic or partition") ||
		strings.Contains(text, "leader not available") ||
		strings.Contains(text, "not leader for partition")
}

// Subscribe returns a channel of events published to the caller's topic after
// the subscription starts.
//
// Each subscription gets its own consumer group, so two subscribers both see
// every event (fan-out) instead of load-balancing between them. The group id
// is unique per subscription and the start offset is the latest one, which
// matches the in-memory bus: a subscriber sees new events, not history.
func (b *KafkaBus) Subscribe(ctx context.Context, callerOrgID, topic string) (<-chan Event, error) {
	if err := b.acl.CheckAccess(topic, callerOrgID); err != nil {
		return nil, err
	}
	if err := b.validateTopic(callerOrgID, topic); err != nil {
		return nil, err
	}
	if ctx == nil {
		ctx = context.Background()
	}

	reader := kafka.NewReader(kafka.ReaderConfig{
		Brokers:     b.cfg.Brokers,
		Topic:       b.physicalTopic(callerOrgID, topic),
		GroupID:     b.subscriptionGroup(callerOrgID, topic),
		StartOffset: kafka.LastOffset,
		MinBytes:    1,
		MaxBytes:    b.cfg.ReadMaxBytes,
		MaxWait:     time.Second,
	})

	ch := make(chan Event, 256)
	go func() {
		defer close(ch)
		defer reader.Close()
		for {
			message, err := reader.ReadMessage(ctx)
			if err != nil {
				if ctx.Err() == nil {
					log.Printf("eventbus: kafka subscription for topic %q stopped: %v", topic, err)
				}
				return
			}
			var event Event
			if err := json.Unmarshal(message.Value, &event); err != nil {
				log.Printf("eventbus: skipping malformed kafka event on topic %q: %v", topic, err)
				continue
			}
			select {
			case ch <- event:
			case <-ctx.Done():
				return
			}
		}
	}()

	return ch, nil
}

// Close closes the cached writers. Subscriptions are closed by cancelling
// their context.
func (b *KafkaBus) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var firstErr error
	for topic, writer := range b.writers {
		if err := writer.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
		delete(b.writers, topic)
	}
	return firstErr
}

// physicalTopic embeds the org in the Kafka topic name. This is the second
// isolation boundary: ACLs are checked first, and even a bypassed ACL cannot
// address another organisation's records.
func (b *KafkaBus) physicalTopic(orgID, topic string) string {
	return b.cfg.Prefix + "." + orgID + "." + topic
}

func (b *KafkaBus) writerFor(topic string) *kafka.Writer {
	b.mu.Lock()
	defer b.mu.Unlock()
	if writer, ok := b.writers[topic]; ok {
		return writer
	}
	writer := &kafka.Writer{
		Addr:                   kafka.TCP(b.cfg.Brokers...),
		Topic:                  topic,
		Balancer:               &kafka.Hash{},
		RequiredAcks:           kafka.RequireAll,
		AllowAutoTopicCreation: false,
		WriteTimeout:           b.cfg.WriteTimeout,
		ReadTimeout:            b.cfg.WriteTimeout,
	}
	b.writers[topic] = writer
	return writer
}

func (b *KafkaBus) subscriptionGroup(orgID, topic string) string {
	sequence := atomic.AddUint64(&b.subSeq, 1)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s|%s|%d|%d", orgID, topic, time.Now().UnixNano(), sequence)))
	return b.cfg.Prefix + "-sub-" + hex.EncodeToString(sum[:8])
}

// ensurePhysicalTopic creates the topic on the first reachable broker.
func (b *KafkaBus) ensurePhysicalTopic(ctx context.Context, name string) error {
	var lastErr error
	for _, broker := range b.cfg.Brokers {
		conn, err := kafka.DialContext(ctx, "tcp", broker)
		if err != nil {
			lastErr = err
			continue
		}
		err = conn.CreateTopics(kafka.TopicConfig{
			Topic:             name,
			NumPartitions:     b.cfg.Partitions,
			ReplicationFactor: b.cfg.ReplicationFactor,
		})
		if err == nil || isTopicAlreadyExists(err) {
			// Topic creation is acknowledged before the metadata is visible
			// on every broker, so wait for this broker to actually serve it.
			// Otherwise an immediate publish can fail with
			// UnknownTopicOrPartition even though CreateTopic succeeded.
			err = waitForTopic(ctx, conn, name)
			_ = conn.Close()
			if err == nil {
				return nil
			}
			lastErr = err
			continue
		}
		_ = conn.Close()
		lastErr = err
	}
	if lastErr == nil {
		lastErr = errors.New("no reachable broker")
	}
	return fmt.Errorf("eventbus: create kafka topic %q: %w", name, lastErr)
}

// topicVisibilityTimeout bounds how long CreateTopic waits for the broker to
// serve a topic it has already acknowledged.
const topicVisibilityTimeout = 5 * time.Second

// waitForTopic polls until the broker returns at least one partition for the
// topic. It is called immediately after a successful CreateTopics call.
func waitForTopic(ctx context.Context, conn *kafka.Conn, name string) error {
	deadline := time.Now().Add(topicVisibilityTimeout)
	var lastErr error
	for {
		partitions, err := conn.ReadPartitions(name)
		if err == nil {
			for _, partition := range partitions {
				// A known leader is what makes the topic produceable; the
				// metadata can list the partition a little before the
				// leader is elected.
				if partition.Leader.Host != "" && partition.Leader.Port != 0 {
					return nil
				}
			}
		}
		lastErr = err
		if time.Now().After(deadline) {
			if lastErr != nil {
				return fmt.Errorf("eventbus: topic %q did not become visible: %w", name, lastErr)
			}
			return fmt.Errorf("eventbus: topic %q has no elected leader", name)
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(100 * time.Millisecond):
		}
	}
}

func isTopicAlreadyExists(err error) bool {
	var kafkaErr kafka.Error
	return errors.As(err, &kafkaErr) && kafkaErr == kafka.TopicAlreadyExists
}

func (b *KafkaBus) validateTopic(orgID, topic string) error {
	if strings.TrimSpace(orgID) == "" {
		return fmt.Errorf("%w: organisation id is empty", ErrInvalidTopic)
	}
	if strings.TrimSpace(topic) == "" {
		return fmt.Errorf("%w: topic is empty", ErrInvalidTopic)
	}
	if err := validateKafkaName(orgID); err != nil {
		return err
	}
	if err := validateKafkaName(topic); err != nil {
		return err
	}
	if name := b.physicalTopic(orgID, topic); len(name) > kafkaTopicMaxLen {
		return fmt.Errorf("%w: %q is %d bytes, Kafka allows %d",
			ErrInvalidTopic, name, len(name), kafkaTopicMaxLen)
	}
	return nil
}

func validateKafkaName(name string) error {
	if !kafkaName.MatchString(name) {
		return fmt.Errorf("%w: %q may only contain letters, digits, '.', '_' and '-'", ErrInvalidTopic, name)
	}
	return nil
}

// mapKafkaError translates the broker errors that have a domain meaning.
func mapKafkaError(err error) error {
	var kafkaErr kafka.Error
	if errors.As(err, &kafkaErr) {
		switch kafkaErr {
		case kafka.UnknownTopicOrPartition:
			return fmt.Errorf("%w: %v", ErrTopicNotFound, err)
		case kafka.TopicAuthorizationFailed, kafka.GroupAuthorizationFailed:
			return fmt.Errorf("%w: %v", ErrAccessDenied, err)
		}
	}
	return err
}
