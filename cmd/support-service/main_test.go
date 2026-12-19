package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/thomasteoh/support-service/internal/config"
	"github.com/thomasteoh/support-service/internal/store"
)

// fakeSettingsStore drives the runtime snapshot without a live Postgres.
type fakeSettingsStore struct {
	st  store.Settings
	ok  bool
	err error

	updates []store.Settings
}

func (f *fakeSettingsStore) GetSettings(context.Context) (store.Settings, bool, error) {
	return f.st, f.ok, f.err
}

func (f *fakeSettingsStore) UpdateSettings(_ context.Context, st store.Settings) error {
	f.updates = append(f.updates, st)
	f.st = st
	f.ok = true
	return nil
}

func boolPtr(b bool) *bool { return &b }

// expireSnapshot backdates the cache stamp so the next accessor reloads.
func expireSnapshot(r *runtimeSettings) {
	r.mu.Lock()
	r.at = time.Now().Add(-time.Hour)
	r.mu.Unlock()
}

// TestSnapshotDropsCacheWhenRowAbsent pins the fix for a deleted settings row:
// the process must fall back to env defaults instead of serving the last
// persisted overrides forever.
func TestSnapshotDropsCacheWhenRowAbsent(t *testing.T) {
	off := boolPtr(false)
	f := &fakeSettingsStore{ok: true, st: store.Settings{
		AIEnabled:       true,
		Model:           "m1",
		Temperature:     0.7,
		MaxTokens:       900,
		TicketListLimit: 25,
		BridgeEnabled:   off,
	}}
	r := &runtimeSettings{cfg: &config.Config{
		AIEnabled:       false,
		AIModel:         "env-model",
		AITemperature:   0.2,
		AIMaxTokens:     300,
		TicketListLimit: 50,
		BridgeEnabled:   true,
		WebhookEnabled:  false,
	}, st: f}

	if got := r.ChannelOverride("bridge"); got == nil || *got {
		t.Fatalf("bridge override = %v, want false", got)
	}
	if got := r.Model(); got != "m1" {
		t.Fatalf("model = %q, want m1", got)
	}

	// Row deleted (e.g. a reset): ok flips to false.
	f.ok = false
	expireSnapshot(r)

	if got := r.ChannelOverride("bridge"); got != nil {
		t.Fatalf("bridge override after row delete = %v, want nil (follow env)", *got)
	}
	if got := r.Model(); got != "env-model" {
		t.Fatalf("model after row delete = %q, want env-model", got)
	}
	if got := r.Temperature(); got != 0.2 {
		t.Fatalf("temperature after row delete = %v, want 0.2", got)
	}
	if got := r.MaxTokens(); got != 300 {
		t.Fatalf("max tokens after row delete = %d, want 300", got)
	}
	if got := r.ListLimit(); got != 50 {
		t.Fatalf("list limit after row delete = %d, want 50", got)
	}
	if got := r.AIEnabled(); got {
		t.Fatalf("ai enabled after row delete = true, want false (env)")
	}
}

// TestSnapshotKeepsCacheOnStoreError pins that a transient DB error does not
// wipe the last good snapshot.
func TestSnapshotKeepsCacheOnStoreError(t *testing.T) {
	f := &fakeSettingsStore{ok: true, st: store.Settings{Model: "m1", TicketListLimit: 25}}
	r := &runtimeSettings{cfg: &config.Config{AIModel: "env", TicketListLimit: 50}, st: f}

	if got := r.Model(); got != "m1" {
		t.Fatalf("model = %q, want m1", got)
	}
	f.err = errors.New("db down")
	f.ok = false
	expireSnapshot(r)
	if got := r.Model(); got != "m1" {
		t.Fatalf("model after store error = %q, want m1 (stale snapshot kept)", got)
	}
}

// TestPersistSeedsSnapshotAndPushesKnobs pins that Persist invalidates and
// repopulates the cache with the saved values.
func TestPersistSeedsSnapshotAndPushesKnobs(t *testing.T) {
	f := &fakeSettingsStore{ok: true, st: store.Settings{TicketListLimit: 50}}
	r := &runtimeSettings{cfg: &config.Config{TicketListLimit: 50}, st: f}
	_ = r.ListLimit()

	want := store.Settings{
		AIEnabled:       true,
		Model:           "m2",
		Temperature:     0.05,
		MaxTokens:       1200,
		TicketListLimit: 75,
		BridgeEnabled:   boolPtr(false),
		WebhookEnabled:  boolPtr(true),
	}
	if err := r.Persist(context.Background(), want); err != nil {
		t.Fatalf("Persist: %v", err)
	}
	if len(f.updates) != 1 {
		t.Fatalf("updates = %d, want 1", len(f.updates))
	}
	if got := r.ListLimit(); got != 75 {
		t.Fatalf("list limit = %d, want 75", got)
	}
	if got := r.Temperature(); got != 0.05 {
		t.Fatalf("temperature = %v, want 0.05", got)
	}
	if got := r.MaxTokens(); got != 1200 {
		t.Fatalf("max tokens = %d, want 1200", got)
	}
	if got := r.Model(); got != "m2" {
		t.Fatalf("model = %q, want m2", got)
	}
	if got := r.ChannelOverride("webhook"); got == nil || !*got {
		t.Fatalf("webhook override = %v, want true", got)
	}
	if got := r.ChannelOverride("bridge"); got == nil || *got {
		t.Fatalf("bridge override = %v, want false", got)
	}
}
