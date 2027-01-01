package storage

import (
	"context"
	"sync/atomic"
	"time"

	"gorm.io/gorm/clause"
)

// Fixed dimensions only. Identifiers, labels and callback details never enter telemetry.
type counters struct {
	partial   atomic.Uint64
	omitted   atomic.Uint64
	heartbeat atomic.Int64
	delivered atomic.Uint64
	retried   atomic.Uint64
	exhausted atomic.Uint64
	rejected  atomic.Uint64
	discarded atomic.Uint64
	aged      atomic.Uint64
}

type Snapshot struct {
	PartialBatches  uint64 `json:"partialBatches"`
	TruncatedAlerts uint64 `json:"truncatedAlerts"`
	WorkerOK        bool   `json:"workerOK"`
	Pending         int64  `json:"pending"`
	OldestSeconds   int64  `json:"oldestSeconds"`
	Delivered       uint64 `json:"delivered"`
	Retried         uint64 `json:"retried"`
	Exhausted       uint64 `json:"exhausted"`
	Rejected        uint64 `json:"rejected"`
	Discarded       uint64 `json:"discarded"`
	AgedOut         uint64 `json:"agedOut"`
}

func (s *Store) healthy() bool {
	last := s.stats.heartbeat.Load()
	return last != 0 && time.Since(time.Unix(0, last)) < 20*time.Second
}

// Ready requires a recent successful worker transaction and a fresh queue read.
func (s *Store) Ready(ctx context.Context) bool {
	if !s.healthy() {
		return false
	}
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var jobs []delivery
	return s.db.WithContext(probe).Select("id").Limit(1).Find(&jobs).Error == nil
}

func (s *Store) Stats(ctx context.Context) (Snapshot, error) {
	probe, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	var snapshot Snapshot
	db := s.db.WithContext(probe)
	if err := db.Model(&delivery{}).Count(&snapshot.Pending).Error; err != nil {
		return Snapshot{}, err
	}
	if snapshot.Pending > 0 {
		var first delivery
		if err := db.Select("created_at").Order(clause.OrderByColumn{Column: clause.Column{Name: "created_at"}}).Limit(1).Find(&first).Error; err != nil {
			return Snapshot{}, err
		}
		if !first.CreatedAt.IsZero() {
			snapshot.OldestSeconds = max(int64(0), int64(time.Since(first.CreatedAt).Seconds()))
		}
	}
	snapshot.PartialBatches = s.stats.partial.Load()
	snapshot.TruncatedAlerts = s.stats.omitted.Load()
	snapshot.WorkerOK = s.healthy()
	snapshot.Delivered = s.stats.delivered.Load()
	snapshot.Retried = s.stats.retried.Load()
	snapshot.Exhausted = s.stats.exhausted.Load()
	snapshot.Rejected = s.stats.rejected.Load()
	snapshot.Discarded = s.stats.discarded.Load()
	snapshot.AgedOut = s.stats.aged.Load()
	return snapshot, nil
}

// RecordTruncation counts sender-reported omissions on accepted HTTP requests.
func (s *Store) RecordTruncation(n uint64) {
	s.stats.partial.Add(1)
	s.stats.omitted.Add(n)
}
