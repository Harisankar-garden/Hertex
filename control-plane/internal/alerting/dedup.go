// Package alerting implements deduplication and correlation of security
// alerts. Duplicate tamper alerts within a 60-second window are collapsed
// into a single alert with an occurrence count.
package alerting

import (
	"sync"
	"time"
)

// DefaultDedupWindow is the time window within which duplicate alerts collapse.
const DefaultDedupWindow = 60 * time.Second

// Alert represents a security alert from a device.
type Alert struct {
	OrgID     string
	DeviceID  string
	AlertType string
	Message   string
	Severity  string // "critical", "high", "medium", "low"
	Timestamp time.Time
}

// DedupKey returns the deduplication key for an alert.
// Alerts with the same (org, device, type) within the window collapse.
func (a Alert) DedupKey() string {
	return a.OrgID + "|" + a.DeviceID + "|" + a.AlertType
}

// CorrelatedAlert is the output after deduplication.
type CorrelatedAlert struct {
	Alert
	Count      int       // number of occurrences in the window
	FirstSeen  time.Time
	LastSeen   time.Time
}

// Deduplicator collapses duplicate alerts within a configurable window.
type Deduplicator struct {
	mu     sync.Mutex
	window time.Duration
	seen   map[string]*CorrelatedAlert
	now    func() time.Time
}

// NewDeduplicator creates a deduplicator with the given window.
func NewDeduplicator(window time.Duration) *Deduplicator {
	if window <= 0 {
		window = DefaultDedupWindow
	}
	return &Deduplicator{
		window: window,
		seen:   make(map[string]*CorrelatedAlert),
		now:    time.Now,
	}
}

// Submit processes an alert. Returns the correlated alert and whether this
// is a new alert (true) or a duplicate that was collapsed (false).
func (d *Deduplicator) Submit(alert Alert) (*CorrelatedAlert, bool) {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.now()
	key := alert.DedupKey()

	if existing, ok := d.seen[key]; ok {
		// Within window? Collapse.
		if now.Sub(existing.LastSeen) <= d.window {
			existing.Count++
			existing.LastSeen = now
			existing.Message = alert.Message // keep latest message
			return existing, false
		}
		// Window expired — start a new correlation.
		delete(d.seen, key)
	}

	correlated := &CorrelatedAlert{
		Alert:     alert,
		Count:     1,
		FirstSeen: now,
		LastSeen:  now,
	}
	d.seen[key] = correlated
	return correlated, true
}

// Flush removes expired entries and returns all active correlated alerts.
func (d *Deduplicator) Flush() []*CorrelatedAlert {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := d.now()
	var active []*CorrelatedAlert
	for key, ca := range d.seen {
		if now.Sub(ca.LastSeen) > d.window {
			delete(d.seen, key)
		} else {
			active = append(active, ca)
		}
	}
	return active
}

// PendingCount returns the number of active (non-expired) correlated alerts.
func (d *Deduplicator) PendingCount() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.seen)
}
