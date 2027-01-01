// Package storage persists subscriptions and the transactional delivery queue.
package storage

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/orangeboyChen/alert-mcp/internal/alert"
	"github.com/orangeboyChen/alert-mcp/internal/events"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
	"gorm.io/gorm/logger"
)

//go:generate mockgen -source=store.go -destination=callback_mock_test.go -package=storage
type Callback interface {
	Verify(context.Context, string, events.Endpoint) string
	Send(context.Context, string, events.Endpoint, string, []byte) int
}

type subscription struct {
	ID          string `gorm:"primaryKey"`
	Owner       string `gorm:"index:audience"`
	Topic       string `gorm:"index:audience"`
	Generation  string
	VerifiedAt  time.Time
	Verified    string `gorm:"index"`
	Credentials []byte
	Expires     time.Time `gorm:"index"`
}

type receipt struct {
	Status    string
	ID        string    `gorm:"primaryKey"`
	CreatedAt time.Time `gorm:"index"`
}

type delivery struct {
	ID             string `gorm:"primaryKey"`
	SubscriptionID string
	Generation     string
	Body           []byte
	Attempts       int
	Due            time.Time `gorm:"index"`
	CreatedAt      time.Time
}

type Store struct {
	db        *gorm.DB
	owner     string
	box       cipher.AEAD
	callbacks Callback
	stats     counters
}

func Open(dsn, storageKey string, callbacks Callback) (*Store, error) {
	if len(storageKey) < 32 {
		return nil, errors.New("missing storage key")
	}
	if strings.TrimSpace(dsn) == "" {
		return nil, errors.New("missing database URL")
	}
	db, err := gorm.Open(postgres.Open(dsn), &gorm.Config{Logger: logger.Discard, TranslateError: true})
	if err != nil {
		return nil, err
	}
	pool, _ := db.DB()
	pool.SetMaxOpenConns(16)
	if err = db.AutoMigrate(&subscription{}, &receipt{}, &delivery{}); err != nil {
		_ = pool.Close()
		return nil, err
	}
	k := sha256.Sum256([]byte("alert-mcp credentials\x00" + storageKey))
	block, _ := aes.NewCipher(k[:])
	box, _ := cipher.NewGCMWithRandomNonce(block)
	// Keep the original derivation so an upgrade can retain the old key.
	owner := alert.Digest("principal", storageKey)
	var foreign []subscription
	probe, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	check := db.WithContext(probe).Select("id").Where(clause.Neq{Column: "owner", Value: owner}).Limit(1).Find(&foreign)
	if check.Error != nil || len(foreign) > 0 {
		_ = pool.Close()
		return nil, errors.New("cannot validate installation key against subscriptions")
	}
	return &Store{db: db, owner: owner, box: box, callbacks: callbacks}, nil
}

func (s *Store) Close() {
	pool, _ := s.db.DB()
	_ = pool.Close()
}

func (s *Store) identity(topic, url string) string {
	return "sub_" + alert.Digest(s.owner, url, alert.Event, topic)
}

type Grant struct {
	ID      string    `json:"id"`
	Expires time.Time `json:"refreshBefore"`
}

func (s *Store) Subscribe(ctx context.Context, topic string, e events.Endpoint, ttl time.Duration) (Grant, string, error) {
	db := s.db.WithContext(ctx)
	id := s.identity(topic, e.URL)
	verified := alert.Digest(s.owner, e.URL, hex.EncodeToString(e.Secret))
	var existing subscription
	now := time.Now().UTC()
	err := db.Where(&subscription{Verified: verified}).Where(clause.Gt{Column: "expires", Value: now}).Where(clause.Gt{Column: "verified_at", Value: now.Add(-10 * time.Minute)}).Take(&existing).Error
	verifiedAt := existing.VerifiedAt
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if reason := s.callbacks.Verify(ctx, id, e); reason != "" {
			return Grant{}, reason, nil
		}
		verifiedAt = time.Now().UTC()
	} else if err != nil {
		return Grant{}, "", err
	}

	row := subscription{ID: id, Owner: s.owner, Topic: topic, Generation: rand.Text(), Verified: verified, VerifiedAt: verifiedAt,
		Expires: time.Now().UTC().Add(ttl).Truncate(time.Microsecond)}
	// Serialize rotations on the subscription row, never across a network call.
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where(clause.Lte{Column: "expires", Value: time.Now()}).Delete(&subscription{ID: id}).Error; err != nil {
			return err
		}
		row.Credentials = s.seal(id, e)
		insert := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&row)
		if insert.Error != nil || insert.RowsAffected > 0 {
			return insert.Error
		}
		var current subscription
		if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&current, &subscription{ID: id}).Error; err != nil {
			return err
		}
		previous, err := s.openEndpoint(current)
		if err != nil {
			return err
		}
		if hmac.Equal(previous.Secret, e.Secret) {
			if time.Now().Before(previous.PreviousUntil) {
				e.Previous, e.PreviousUntil = previous.Previous, previous.PreviousUntil
			}
		} else {
			e.Previous = previous.Secret
			e.PreviousUntil = time.Now().UTC().Add(5 * time.Minute)
			if current.Expires.Before(e.PreviousUntil) {
				e.PreviousUntil = current.Expires
			}
		}
		row.Credentials = s.seal(id, e)
		return tx.Model(&current).Select("verified", "verified_at", "credentials", "expires").Updates(&row).Error
	})
	return Grant{id, row.Expires}, "", err
}

func (s *Store) seal(id string, e events.Endpoint) []byte {
	raw, _ := json.Marshal(e)
	return s.box.Seal(nil, nil, raw, []byte(id))
}

func (s *Store) openEndpoint(sub subscription) (events.Endpoint, error) {
	raw, err := s.box.Open(nil, nil, sub.Credentials, []byte(sub.ID))
	var e events.Endpoint
	if err == nil {
		err = json.Unmarshal(raw, &e)
	}
	return e, err
}

func (s *Store) Unsubscribe(ctx context.Context, topic, url string) (bool, error) {
	result := s.db.WithContext(ctx).Where(clause.Gt{Column: "expires", Value: time.Now()}).Delete(&subscription{ID: s.identity(topic, url)})
	return result.RowsAffected > 0, result.Error
}

// Explicit start times separate incidents even with out-of-order notifications.
// Without one, lock the latest transition to serialize retries across replicas.
func reserve(tx *gorm.DB, a alert.Alert) (string, error) {
	key := a.Key()
	if !a.StartsAt.IsZero() {
		res := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&receipt{ID: key})
		if res.Error != nil || res.RowsAffected == 0 {
			return "", res.Error
		}
		return key, nil
	}
	state := receipt{ID: alert.Digest("transitions", a.Source, a.Topic, a.ID)}
	if err := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&state).Error; err != nil {
		return "", err
	}
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).Take(&state).Error; err != nil {
		return "", err
	}
	if state.Status == a.Status {
		return "", nil
	}
	changed := time.Now().UTC().Truncate(time.Microsecond)
	if !changed.After(state.CreatedAt) {
		changed = state.CreatedAt.Add(time.Microsecond)
	}
	if err := tx.Model(&state).Updates(receipt{Status: a.Status, CreatedAt: changed}).Error; err != nil {
		return "", err
	}
	return alert.Digest(key, changed.Format(time.RFC3339Nano)), nil
}

// Publish atomically reserves each event and fans it out to the active audience.
func (s *Store) Publish(ctx context.Context, batch []alert.Alert) (int, error) {
	accepted := 0
	// Acquire unique keys in a consistent order for overlapping batches.
	slices.SortStableFunc(batch, func(a, b alert.Alert) int { return strings.Compare(a.Key(), b.Key()) })
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, a := range batch {
			key, err := reserve(tx, a)
			if err != nil {
				return err
			}
			if key == "" {
				continue
			}
			accepted++
			var subs []subscription
			now := time.Now().UTC()
			if err := tx.Select("id", "generation").Where(&subscription{Topic: a.Topic, Owner: s.owner}).Where(clause.Gt{Column: "expires", Value: now}).Find(&subs).Error; err != nil {
				return err
			}
			occurred := a.StartsAt
			if a.Status == "resolved" {
				occurred = a.EndsAt
			}
			if occurred.IsZero() {
				occurred = now
			}
			body, _ := json.Marshal(map[string]any{"eventId": "evt_" + key, "timestamp": occurred, "name": alert.Event, "data": a, "cursor": nil})
			for _, sub := range subs {
				job := delivery{ID: "msg_" + rand.Text(), SubscriptionID: sub.ID, Generation: sub.Generation, Due: now, Body: body}
				if err := tx.Create(&job).Error; err != nil {
					return err
				}
			}
		}
		return nil
	})
	return accepted, err
}

func (s *Store) prune(ctx context.Context) error {
	db := s.db.WithContext(ctx)
	now := time.Now()
	old := db.Where(clause.Lt{Column: "created_at", Value: now.Add(-24 * time.Hour)}).Delete(&delivery{})
	if old.Error == nil {
		s.stats.aged.Add(uint64(old.RowsAffected))
	}
	return errors.Join(old.Error, db.Where(clause.Lte{Column: "expires", Value: now}).Delete(&subscription{}).Error,
		db.Where(clause.Lt{Column: "created_at", Value: now.Add(-7 * 24 * time.Hour)}).Delete(&receipt{}).Error)
}

func (s *Store) Run(ctx context.Context) {
	defer s.stats.heartbeat.Store(0)
	nextSweep := time.Time{}
	nextWarning := time.Time{}
	for ctx.Err() == nil {
		if time.Now().After(nextSweep) {
			sweep, stop := context.WithTimeout(ctx, 10*time.Second)
			err := s.prune(sweep)
			stop()
			if err != nil && ctx.Err() == nil {
				log.Print("queue cleanup failed")
			}
			nextSweep = time.Now().Add(time.Minute)
		}
		attempt, cancel := context.WithTimeout(ctx, 12*time.Second)
		worked, err := s.deliver(attempt)
		cancel()
		if err != nil {
			s.stats.heartbeat.Store(0)
			if ctx.Err() == nil && time.Now().After(nextWarning) {
				log.Print("delivery queue unavailable")
				nextWarning = time.Now().Add(time.Minute)
			}
		} else {
			s.stats.heartbeat.Store(time.Now().UnixNano())
		}
		if worked && err == nil {
			continue
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// Hold only the selected job lock for the bounded HTTP attempt. A crash rolls
// back the claim, so receivers may see the same signed message ID again.
func (s *Store) deliver(ctx context.Context) (bool, error) {
	worked := false
	var result *atomic.Uint64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var job delivery
		now := time.Now()
		err := tx.Clauses(clause.Locking{Strength: "UPDATE", Options: "SKIP LOCKED"}).Where(clause.Lte{Column: "due", Value: now}).Order(clause.OrderByColumn{Column: clause.Column{Name: "due"}}).Take(&job).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		worked = true
		var sub subscription
		err = tx.Where(&subscription{ID: job.SubscriptionID, Generation: job.Generation}).Where(clause.Gt{Column: "expires", Value: now}).Take(&sub).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			result = &s.stats.discarded
			return tx.Delete(&job).Error
		}
		if err != nil {
			return err
		}
		if sub.Owner != s.owner {
			return errors.New("queue belongs to another installation")
		}
		endpoint, err := s.openEndpoint(sub)
		if err != nil {
			return errors.New("cannot decrypt queued endpoint")
		}
		code := s.callbacks.Send(ctx, sub.ID, endpoint, job.ID, job.Body)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		switch {
		case code >= 200 && code < 300:
			result = &s.stats.delivered
		case code == 410 || code == 413:
			result = &s.stats.rejected
		case job.Attempts >= 5:
			result = &s.stats.exhausted
		default:
			result = &s.stats.retried
			return tx.Model(&job).Updates(delivery{Attempts: job.Attempts + 1, Due: time.Now().Add(time.Minute << job.Attempts)}).Error
		}
		return tx.Delete(&job).Error
	})
	// Count committed outcomes only. Failed claims are eligible for replay.
	if err == nil && result != nil {
		result.Add(1)
	}
	return worked, err
}
