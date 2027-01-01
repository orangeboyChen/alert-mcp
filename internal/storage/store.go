// Package storage persists subscriptions and the transactional delivery queue.
package storage

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log"
	"slices"
	"strings"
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
	Verified    string `gorm:"index"`
	Credentials []byte
	Expires     time.Time `gorm:"index"`
}

type receipt struct {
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
}

func Open(dsn, key string, callbacks Callback) (*Store, error) {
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
	k := sha256.Sum256([]byte("alert-mcp credentials\x00" + key))
	block, _ := aes.NewCipher(k[:])
	box, _ := cipher.NewGCMWithRandomNonce(block)
	return &Store{db: db, owner: alert.Digest("principal", key), box: box, callbacks: callbacks}, nil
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
	err := db.Where(&subscription{Verified: verified}).Where(clause.Gt{Column: "expires", Value: time.Now()}).Take(&existing).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		if reason := s.callbacks.Verify(ctx, id, e); reason != "" {
			return Grant{}, reason, nil
		}
	} else if err != nil {
		return Grant{}, "", err
	}

	data, _ := json.Marshal(e)
	row := subscription{ID: id, Owner: s.owner, Topic: topic, Generation: rand.Text(), Verified: verified,
		Credentials: s.box.Seal(nil, nil, data, []byte(id)), Expires: time.Now().UTC().Add(ttl).Truncate(time.Microsecond)}
	// Renewals preserve queued deliveries. A new lifetime must never inherit them.
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where(clause.Lte{Column: "expires", Value: time.Now()}).Delete(&subscription{ID: id}).Error; err != nil {
			return err
		}
		return tx.Clauses(clause.OnConflict{Columns: []clause.Column{{Name: "id"}},
			DoUpdates: clause.AssignmentColumns([]string{"verified", "credentials", "expires"})}).Create(&row).Error
	})
	return Grant{id, row.Expires}, "", err
}

func (s *Store) Unsubscribe(ctx context.Context, topic, url string) (bool, error) {
	result := s.db.WithContext(ctx).Where(clause.Gt{Column: "expires", Value: time.Now()}).Delete(&subscription{ID: s.identity(topic, url)})
	return result.RowsAffected > 0, result.Error
}

// Publish atomically reserves each event and fans it out to the active audience.
func (s *Store) Publish(ctx context.Context, batch []alert.Alert) (int, error) {
	accepted := 0
	// Acquire unique keys in a consistent order for overlapping batches.
	slices.SortStableFunc(batch, func(a, b alert.Alert) int { return strings.Compare(a.Key(), b.Key()) })
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for _, a := range batch {
			key := a.Key()
			result := tx.Clauses(clause.OnConflict{DoNothing: true}).Create(&receipt{ID: key})
			if result.Error != nil {
				return result.Error
			}
			if result.RowsAffected == 0 {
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
	return errors.Join(db.Where(clause.Lte{Column: "expires", Value: now}).Delete(&subscription{}).Error,
		db.Where(clause.Lt{Column: "created_at", Value: now.Add(-7 * 24 * time.Hour)}).Delete(&receipt{}).Error,
		db.Where(clause.Lt{Column: "created_at", Value: now.Add(-24 * time.Hour)}).Delete(&delivery{}).Error)
}

func (s *Store) Run(ctx context.Context) {
	nextSweep := time.Time{}
	for ctx.Err() == nil {
		if time.Now().After(nextSweep) {
			if s.prune(ctx) != nil {
				log.Print("queue cleanup failed")
			}
			nextSweep = time.Now().Add(time.Minute)
		}
		worked, err := s.deliver(ctx)
		if err != nil {
			log.Print("queue unavailable")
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
		err = tx.Where(&subscription{ID: job.SubscriptionID, Generation: job.Generation, Owner: s.owner}).Where(clause.Gt{Column: "expires", Value: now}).Take(&sub).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return tx.Delete(&job).Error
		}
		if err != nil {
			return err
		}
		raw, err := s.box.Open(nil, nil, sub.Credentials, []byte(sub.ID))
		var endpoint events.Endpoint
		if err != nil || json.Unmarshal(raw, &endpoint) != nil {
			log.Print("discarding delivery with invalid credentials")
			return tx.Delete(&job).Error
		}
		code := s.callbacks.Send(ctx, sub.ID, endpoint, job.ID, job.Body)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if code == 410 {
			if err := tx.Where(&subscription{Generation: job.Generation}).Delete(&sub).Error; err != nil {
				return err
			}
		}
		if (code >= 200 && code < 300) || code == 410 || code == 413 || job.Attempts >= 5 {
			return tx.Delete(&job).Error
		}
		return tx.Model(&job).Updates(delivery{Attempts: job.Attempts + 1, Due: time.Now().Add(time.Minute << job.Attempts)}).Error
	})
	return worked, err
}
