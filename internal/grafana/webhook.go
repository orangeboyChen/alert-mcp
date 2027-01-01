// Package grafana maps Grafana's default contact point payload to alerts.
package grafana

import (
	"encoding/json"
	"errors"
	"time"

	"github.com/orangeboyChen/alert-mcp/internal/alert"
)

type item struct {
	Status, Fingerprint string
	StartsAt, EndsAt    time.Time
	Labels, Annotations map[string]string
}

type Batch struct {
	Alerts          []alert.Alert
	TruncatedAlerts uint64
}

func Decode(topic string, body []byte) (Batch, error) {
	var group struct {
		TruncatedAlerts uint64
		Status          string
		Alerts          []item
	}
	if json.Unmarshal(body, &group) != nil || len(group.Alerts) == 0 || len(group.Alerts) > 256 {
		return Batch{}, errors.New("invalid alert batch")
	}
	batch := make([]alert.Alert, 0, len(group.Alerts))
	for _, v := range group.Alerts {
		if v.Status == "" {
			v.Status = group.Status
		}
		if v.Fingerprint == "" {
			labels, _ := json.Marshal(v.Labels)
			v.Fingerprint = alert.Digest(string(labels))
		}
		title := v.Labels["alertname"]
		if title == "" {
			title = v.Annotations["summary"]
		}
		message := v.Annotations["description"]
		if message == "" {
			message = v.Annotations["summary"]
		}
		if v.StartsAt.IsZero() {
			return Batch{}, errors.New("missing start time")
		}
		batch = append(batch, alert.Alert{Topic: topic, Source: "grafana", Input: alert.Input{
			ID: v.Fingerprint, Status: v.Status, Title: title, Message: message, Labels: v.Labels, StartsAt: v.StartsAt, EndsAt: v.EndsAt,
		}})
	}
	return Batch{Alerts: batch, TruncatedAlerts: group.TruncatedAlerts}, nil
}
