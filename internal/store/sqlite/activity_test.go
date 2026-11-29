package sqlite

import (
	"context"
	"io/fs"
	"testing"
	"time"

	"github.com/mostlygeek/llama-swap/internal/store"
	"github.com/pressly/goose/v3"
)

// Every sort key the store package accepts must map to a SQL column here, and
// nothing outside that whitelist may be sortable.
func TestActivity_SortColumnsCoverStoreKeys(t *testing.T) {
	keys := store.ActivitySortKeys()
	for _, key := range keys {
		if _, ok := activitySortColumns[key]; !ok {
			t.Errorf("store sort key %q has no SQL column", key)
		}
	}
	if len(activitySortColumns) != len(keys) {
		t.Errorf("activitySortColumns has %d entries, store has %d keys", len(activitySortColumns), len(keys))
	}
	for key := range activitySortColumns {
		if !store.ValidActivitySortKey(key) {
			t.Errorf("SQL sort column key %q is not a store sort key", key)
		}
	}
}

func TestStore_ActivityTaskRouteRoundTrip(t *testing.T) {
	st, err := New("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	in := store.ActivityLogEntry{
		Timestamp: time.Unix(100, 0),
		Model:     "m",
		ReqPath:   "/v1/chat/completions",
		Task:      "chat",
		Route:     "peer",
		PeerID:    "cloud",
		Tokens:    store.TokenMetrics{InputTokens: 3, OutputTokens: 9, ReasoningTokens: 6},
	}
	if _, err := st.Activity().Insert(ctx, in); err != nil {
		t.Fatal(err)
	}
	page, err := st.Activity().List(ctx, store.ActivityQuery{Limit: 10, Page: 1})
	if err != nil || len(page.Data) != 1 {
		t.Fatalf("list = %+v, %v", page, err)
	}
	got := page.Data[0]
	if got.Task != "chat" || got.Route != "peer" || got.PeerID != "cloud" || got.Tokens.ReasoningTokens != 6 {
		t.Errorf("entry = %+v", got)
	}
}

// TestStore_ActivityTaskBackfill checks migration 00004 labels rows recorded
// before the task column existed, and leaves reasoning tokens unknown.
func TestStore_ActivityTaskBackfill(t *testing.T) {
	st, err := New("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	migrations, err := fs.Sub(migrationFS, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	provider, err := goose.NewProvider(goose.DialectSQLite3, st.db, migrations)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.DownTo(ctx, 3); err != nil {
		t.Fatalf("down to 3: %v", err)
	}
	for _, path := range []string{"/v1/chat/completions", "/v1/embeddings", "/v1/audio/speech", "/upstream/m/props"} {
		if _, err := st.db.ExecContext(ctx, `INSERT INTO activity (ts_created, model_id, req_path) VALUES (1, 'm', ?)`, path); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := provider.Up(ctx); err != nil {
		t.Fatalf("up: %v", err)
	}

	page, err := st.Activity().List(ctx, store.ActivityQuery{Limit: 10, Page: 1, Sort: "id", Order: "asc"})
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"/v1/chat/completions": "chat",
		"/v1/embeddings":       "embedding",
		"/v1/audio/speech":     "speech",
		"/upstream/m/props":    "",
	}
	if len(page.Data) != len(want) {
		t.Fatalf("got %d rows, want %d", len(page.Data), len(want))
	}
	for _, e := range page.Data {
		if e.Task != want[e.ReqPath] {
			t.Errorf("%s task = %q, want %q", e.ReqPath, e.Task, want[e.ReqPath])
		}
		if e.Tokens.ReasoningTokens != -1 {
			t.Errorf("%s reasoning = %d, want -1", e.ReqPath, e.Tokens.ReasoningTokens)
		}
	}
}

// TestStore_ActivityKeyFilter pins filtering activity by the name of the key
// that made each request, read from the row's metadata, and by capture, with
// rows that have no metadata at all mixed in.
func TestStore_ActivityKeyFilter(t *testing.T) {
	st, err := New("", "")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	ctx := context.Background()

	for i, row := range []struct {
		key, capture string
		tokens       int
	}{{"alice", "c1", 1}, {"bob", "c2", 10}, {"", "", 100}, {"alice", "", 1000}} {
		entry := store.ActivityLogEntry{Timestamp: time.Unix(int64(100+i), 0), Model: "m", ReqPath: "/v1/chat/completions",
			CaptureID: row.capture, Tokens: store.TokenMetrics{InputTokens: row.tokens}}
		if row.key != "" {
			entry.Metadata = map[string]string{"key": row.key}
		}
		if _, err := st.Activity().Insert(ctx, entry); err != nil {
			t.Fatal(err)
		}
	}

	page, err := st.Activity().List(ctx, store.ActivityQuery{ActivityFilter: store.ActivityFilter{Key: "alice"}, Limit: 10, Page: 1})
	if err != nil || len(page.Data) != 2 {
		t.Fatalf("alice's rows = %d, %v; want 2", len(page.Data), err)
	}
	stats, err := st.Activity().Stats(ctx, store.ActivityStatsQuery{Key: "alice"})
	if err != nil || stats.TotalInputTokens != 1001 || stats.TotalRequests != 2 {
		t.Errorf("alice's stats = %d requests, %d input tokens, %v; want 2 and 1001", stats.TotalRequests, stats.TotalInputTokens, err)
	}
	page, err = st.Activity().List(ctx, store.ActivityQuery{ActivityFilter: store.ActivityFilter{Key: "alice", CaptureID: "c2"}, Limit: 10, Page: 1})
	if err != nil || len(page.Data) != 0 {
		t.Errorf("bob's capture under alice = %d rows, %v; want none", len(page.Data), err)
	}
	page, err = st.Activity().List(ctx, store.ActivityQuery{Limit: 10, Page: 1})
	if err != nil || len(page.Data) != 4 {
		t.Errorf("unfiltered rows = %d, %v; want 4", len(page.Data), err)
	}
}
