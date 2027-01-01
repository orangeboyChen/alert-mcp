// Package alert defines the data shared by webhook adapters and subscribers.
package alert

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"time"
)

const Event = "alert.received"
const TopicPattern = "^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$"

var topicRE = regexp.MustCompile(TopicPattern)

func ValidTopic(topic string) bool { return topicRE.MatchString(topic) }

type Input struct {
	ID       string            `json:"id"`
	Status   string            `json:"status"`
	Title    string            `json:"title"`
	Message  string            `json:"message,omitempty"`
	Labels   map[string]string `json:"labels,omitempty"`
	StartsAt time.Time         `json:"startsAt,omitzero"`
	EndsAt   time.Time         `json:"endsAt,omitzero"`
}

type Alert struct {
	Input
	Topic  string `json:"topic"`
	Source string `json:"source"`
}

func (a Alert) Valid() bool {
	if !ValidTopic(a.Topic) || strings.TrimSpace(a.ID) == "" || len(a.ID) > 256 ||
		strings.TrimSpace(a.Title) == "" || (a.Status != "firing" && a.Status != "resolved") ||
		(!a.EndsAt.IsZero() && a.EndsAt.Before(a.StartsAt)) {
		return false
	}
	b, err := json.Marshal(a)
	return err == nil && len(b) <= 240*1024
}

// Key identifies a timestamped transition. Untimed webhooks also require
// the committed transition time assigned by the publisher.
func (a Alert) Key() string {
	return Digest(a.Source, a.Topic, a.ID, a.Status, a.StartsAt.UTC().Format(time.RFC3339Nano))
}

func Digest(parts ...string) string {
	data, _ := json.Marshal(parts)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}
