package storage

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"os"
	"sync"
	"testing"
	"time"

	. "github.com/onsi/gomega"
	"github.com/orangeboyChen/alert-mcp/internal/alert"
	"github.com/orangeboyChen/alert-mcp/internal/events"
	"go.uber.org/mock/gomock"
)

func fixture(t *testing.T) (*Store, *MockCallback, events.Endpoint) {
	t.Helper()
	dsn := os.Getenv("TEST_DATABASE_URL")
	if dsn == "" {
		t.Skip("requires disposable PostgreSQL")
	}
	cb := NewMockCallback(gomock.NewController(t))
	s, err := Open(dsn, t.Name(), cb)
	NewWithT(t).Expect(err).NotTo(HaveOccurred())
	t.Cleanup(s.Close)
	e := events.Endpoint{URL: "https://receiver.example/" + rand.Text(), Secret: []byte(rand.Text())}
	return s, cb, e
}

func sample(topic string) alert.Alert {
	return alert.Alert{Input: alert.Input{ID: rand.Text(), Title: "Example", Status: "firing"}, Topic: topic, Source: "webhook"}
}

func TestConcurrentOutboxAndRetry(t *testing.T) {
	s, cb, e := fixture(t)
	g := NewWithT(t)
	ctx := t.Context()
	topic := rand.Text()
	anyArg := gomock.Any()
	cb.EXPECT().Verify(anyArg, anyArg, e).Return("")
	first, reason, err := s.Subscribe(ctx, topic, e, time.Hour)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(reason).To(BeEmpty())
	next, _, err := s.Subscribe(ctx, topic, e, 2*time.Hour)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(first.ID).To(Equal(next.ID))
	g.Expect(next.Expires).To(BeTemporally(">", first.Expires))
	var saved subscription
	g.Expect(s.db.Take(&saved, &subscription{ID: first.ID}).Error).NotTo(HaveOccurred())
	g.Expect(saved.Credentials).NotTo(ContainSubstring(e.URL))
	g.Expect(saved.Credentials).NotTo(ContainSubstring(string(e.Secret)))
	a := sample(topic)
	const writers = 8
	var wg sync.WaitGroup
	var counts [writers]int
	var errs [writers]error
	for i := range writers {
		wg.Go(func() { counts[i], errs[i] = s.Publish(ctx, []alert.Alert{a}) })
	}
	wg.Wait()
	total := 0
	for i, n := range counts {
		g.Expect(errs[i]).NotTo(HaveOccurred())
		total += n
	}
	g.Expect(total).To(Equal(1))
	other := sample(rand.Text())
	g.Expect(s.Publish(ctx, []alert.Alert{other})).To(Equal(1))
	var id string
	cb.EXPECT().Send(anyArg, first.ID, e, anyArg, anyArg).DoAndReturn(func(_ context.Context, _ string, _ events.Endpoint, msg string, body []byte) int {
		id = msg
		var occurrence struct {
			EventID string
			Data    alert.Alert
		}
		g.Expect(json.Unmarshal(body, &occurrence)).To(Succeed())
		g.Expect(occurrence.EventID).To(Equal("evt_" + a.Key()))
		g.Expect(occurrence.Data.Topic).To(Equal(topic))
		return 503
	})
	g.Expect(s.deliver(ctx)).To(BeTrue())
	var job delivery
	g.Expect(s.db.Take(&job, &delivery{ID: id}).Error).NotTo(HaveOccurred())
	g.Expect(job.Attempts).To(Equal(1))
	g.Expect(job.Due).To(BeTemporally(">", time.Now()))
	g.Expect(s.deliver(ctx)).To(BeFalse())
	e.Secret = []byte(rand.Text())
	cb.EXPECT().Verify(anyArg, first.ID, e).Return("")
	refreshed, _, err := s.Subscribe(ctx, topic, e, time.Hour)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(refreshed.ID).To(Equal(first.ID))
	g.Expect(s.db.Model(&job).Update("due", time.Now()).Error).NotTo(HaveOccurred())
	// Simulate a worker restart and two simultaneous queue consumers.
	reopened, err := Open(os.Getenv("TEST_DATABASE_URL"), t.Name(), cb)
	g.Expect(err).NotTo(HaveOccurred())
	defer reopened.Close()

	cb.EXPECT().Send(anyArg, first.ID, e, id, job.Body).Return(200)
	var worked [2]bool
	for i, worker := range []*Store{s, reopened} {
		wg.Go(func() { worked[i], errs[i] = worker.deliver(ctx) })
	}
	wg.Wait()
	g.Expect(errs[0]).NotTo(HaveOccurred())
	g.Expect(errs[1]).NotTo(HaveOccurred())
	g.Expect(worked[:]).To(ConsistOf(true, false))
}

func TestLifetimeAndCleanup(t *testing.T) {
	s, cb, e := fixture(t)
	ctx := t.Context()
	g := NewWithT(t)
	topic := rand.Text()
	anyArg := gomock.Any()
	cb.EXPECT().Verify(anyArg, anyArg, e).Return("challenge_failed")
	_, reason, err := s.Subscribe(ctx, topic, e, time.Hour)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(reason).To(Equal("challenge_failed"))
	g.Expect(s.Unsubscribe(ctx, topic, e.URL)).To(BeFalse())
	cb.EXPECT().Verify(anyArg, anyArg, e).Return("").Times(3)
	sub, _, err := s.Subscribe(ctx, topic, e, time.Hour)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(s.Publish(ctx, []alert.Alert{sample(topic)})).To(Equal(1))
	g.Expect(s.Unsubscribe(ctx, topic, e.URL)).To(BeTrue())
	renewal, _, err := s.Subscribe(ctx, topic, e, time.Hour)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(renewal.ID).To(Equal(sub.ID))
	g.Expect(s.deliver(ctx)).To(BeTrue())
	// A rejected message must not cancel queued or future deliveries.
	g.Expect(s.Publish(ctx, []alert.Alert{sample(topic), sample(topic)})).To(Equal(2))
	deliver := func(code int) {
		t.Helper()
		cb.EXPECT().Send(anyArg, sub.ID, e, anyArg, anyArg).Return(code)
		g.Expect(s.deliver(ctx)).To(BeTrue())
	}
	deliver(410)
	deliver(204)
	g.Expect(s.deliver(ctx)).To(BeFalse())
	for _, code := range []int{413, 200} {
		g.Expect(s.Publish(ctx, []alert.Alert{sample(topic)})).To(Equal(1))
		deliver(code)
		g.Expect(s.deliver(ctx)).To(BeFalse())
	}
	g.Expect(s.Unsubscribe(ctx, topic, e.URL)).To(BeTrue())
	_, _, err = s.Subscribe(ctx, topic, e, -time.Hour)
	g.Expect(err).NotTo(HaveOccurred())
	g.Expect(s.prune(ctx)).To(Succeed())
	g.Expect(s.Unsubscribe(ctx, topic, e.URL)).To(BeFalse())
}

func TestStorageFailure(t *testing.T) {
	s, _, e := fixture(t)
	g := NewWithT(t)
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := s.Subscribe(ctx, "a", e, time.Minute)
	g.Expect(err).To(HaveOccurred())
	_, err = s.Publish(ctx, []alert.Alert{sample("a")})
	g.Expect(err).To(HaveOccurred())
	_, err = s.deliver(ctx)
	g.Expect(err).To(HaveOccurred())
}
