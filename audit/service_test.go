package audit_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/google/uuid"
	"github.com/kaiizer777/go-auth/audit"
	"github.com/kaiizer777/go-auth/db"
)

type stubAuditStore struct {
	logs       []*db.AuditLog
	err        error
	listErr    error
	lastFilter db.AuditLogFilter
}

func (s *stubAuditStore) Create(_ context.Context, entry *db.AuditLog) error {
	if s.err != nil {
		return s.err
	}
	s.logs = append(s.logs, entry)
	return nil
}

func (s *stubAuditStore) List(_ context.Context, filter db.AuditLogFilter) ([]*db.AuditLog, error) {
	s.lastFilter = filter
	if s.listErr != nil {
		return nil, s.listErr
	}
	var matched []*db.AuditLog
	for _, l := range s.logs {
		if l.UserID != filter.UserID {
			continue
		}
		if filter.EventType != "" && l.EventType != filter.EventType {
			continue
		}
		matched = append(matched, l)
	}
	if filter.Offset >= len(matched) {
		return nil, nil
	}
	matched = matched[filter.Offset:]
	if filter.Limit > 0 && len(matched) > filter.Limit {
		matched = matched[:filter.Limit]
	}
	return matched, nil
}

type stubStore struct {
	db.Store
	audits *stubAuditStore
}

func (s *stubStore) AuditLogs() db.AuditLogStore { return s.audits }

func TestAuditService_RecordAndList(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	uid := uuid.New()
	err = svc.Record(ctx, &db.AuditLog{
		UserID:    uid,
		EventType: "audit.login_succeeded",
		IPAddress: "127.0.0.1",
		UserAgent: "test-agent",
	})
	if err != nil {
		t.Fatalf("Record: %v", err)
	}

	logs, err := svc.List(ctx, db.AuditLogFilter{UserID: uid})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(logs) != 1 || logs[0].EventType != "audit.login_succeeded" {
		t.Fatalf("unexpected logs: %+v", logs)
	}
}

func TestAuditService_ValidationAndBounds(t *testing.T) {
	t.Parallel()
	if _, err := audit.NewService(nil); err == nil {
		t.Fatal("expected error for nil store")
	}

	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	ctx := context.Background()
	uid := uuid.New()
	if err := svc.Record(ctx, nil); err == nil {
		t.Fatal("expected error for nil entry")
	}
	if err := svc.Record(ctx, &db.AuditLog{UserID: uid}); err == nil {
		t.Fatal("expected error for empty event_type")
	}
	if _, err := svc.List(ctx, db.AuditLogFilter{}); err == nil {
		t.Fatal("expected error for empty user_id")
	}
}

func TestAuditService_ListClampAndDefault(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	uid := uuid.New()

	for i := 0; i < audit.MaxLimit+50; i++ {
		if err := svc.Record(ctx, &db.AuditLog{UserID: uid, EventType: "audit.test"}); err != nil {
			t.Fatalf("Record %d: %v", i, err)
		}
	}

	logs, err := svc.List(ctx, db.AuditLogFilter{UserID: uid, Limit: 500})
	if err != nil {
		t.Fatalf("List with oversized limit: %v", err)
	}
	if len(logs) != audit.MaxLimit {
		t.Fatalf("expected clamped %d logs, got %d", audit.MaxLimit, len(logs))
	}
	if store.audits.lastFilter.Limit != audit.MaxLimit {
		t.Fatalf("expected forwarded clamped limit %d, got %d", audit.MaxLimit, store.audits.lastFilter.Limit)
	}

	logs, err = svc.List(ctx, db.AuditLogFilter{UserID: uid, Limit: audit.MaxLimit})
	if err != nil {
		t.Fatalf("List at exact max limit: %v", err)
	}
	if len(logs) != audit.MaxLimit {
		t.Fatalf("expected %d logs at exact max limit, got %d", audit.MaxLimit, len(logs))
	}

	logs, err = svc.List(ctx, db.AuditLogFilter{UserID: uid, Limit: 0})
	if err != nil {
		t.Fatalf("List with zero limit: %v", err)
	}
	if len(logs) != audit.DefaultLimit {
		t.Fatalf("expected default %d logs, got %d", audit.DefaultLimit, len(logs))
	}
	if store.audits.lastFilter.Limit != audit.DefaultLimit {
		t.Fatalf("expected forwarded default limit %d, got %d", audit.DefaultLimit, store.audits.lastFilter.Limit)
	}

	offsetCases := []struct {
		name string
		in   int
		want int
	}{
		{"negative", -1, 0},
		{"zero", 0, 0},
		{"at max", audit.MaxOffset, audit.MaxOffset},
		{"over max", audit.MaxOffset + 1, audit.MaxOffset},
		{"huge", 999999999, audit.MaxOffset},
	}
	for _, tc := range offsetCases {
		if _, err := svc.List(ctx, db.AuditLogFilter{UserID: uid, Offset: tc.in}); err != nil {
			t.Fatalf("%s: List: %v", tc.name, err)
		}
		if got := store.audits.lastFilter.Offset; got != tc.want {
			t.Fatalf("%s: forwarded offset = %d, want %d", tc.name, got, tc.want)
		}
	}
}

func TestAuditService_ListEventFilterForwarding(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	uid := uuid.New()
	other := uuid.New()

	for _, entry := range []*db.AuditLog{
		{UserID: uid, EventType: "audit.login_succeeded"},
		{UserID: uid, EventType: "audit.user_deleted"},
		{UserID: uid, EventType: "audit.login_succeeded"},
		{UserID: other, EventType: "audit.login_succeeded"},
	} {
		if err := svc.Record(ctx, entry); err != nil {
			t.Fatalf("Record: %v", err)
		}
	}

	logs, err := svc.List(ctx, db.AuditLogFilter{UserID: uid, EventType: "audit.login_succeeded", Limit: 500})
	if err != nil {
		t.Fatalf("List: %v", err)
	}
	if len(logs) != 2 {
		t.Fatalf("expected 2 matching logs, got %d", len(logs))
	}
	for _, l := range logs {
		if l.UserID != uid || l.EventType != "audit.login_succeeded" {
			t.Fatalf("unexpected log in filtered result: %+v", l)
		}
	}
	want := db.AuditLogFilter{UserID: uid, EventType: "audit.login_succeeded", Limit: audit.MaxLimit}
	if store.audits.lastFilter != want {
		t.Fatalf("forwarded filter = %+v, want %+v", store.audits.lastFilter, want)
	}
}

func TestAuditService_ListFailingStore(t *testing.T) {
	t.Parallel()
	wantErr := errors.New("list failed")
	store := &stubStore{audits: &stubAuditStore{listErr: wantErr}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	if _, err := svc.List(context.Background(), db.AuditLogFilter{UserID: uuid.New()}); !errors.Is(err, wantErr) {
		t.Fatalf("expected store error, got %v", err)
	}
}

func TestAuditService_RecordValidation(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	entry := &db.AuditLog{
		UserID:    uuid.New(),
		EventType: strings.Repeat("a", audit.MaxEventTypeBytes+1),
	}
	if err := svc.Record(context.Background(), entry); err == nil {
		t.Fatal("expected validation error for oversized event_type")
	}
	if len(store.audits.logs) != 0 {
		t.Fatalf("expected zero rows, got %d", len(store.audits.logs))
	}
}

func TestAuditService_RecordAnonymousActor(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	if err := svc.Record(context.Background(), &db.AuditLog{EventType: "magiclink.failed"}); err != nil {
		t.Fatalf("Record anonymous: %v", err)
	}
	if len(store.audits.logs) != 1 || store.audits.logs[0].UserID != uuid.Nil {
		t.Fatalf("anonymous entry not persisted: %+v", store.audits.logs)
	}
}

func TestAuditService_RecordTruncatesMetadata(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		ip     string
		ua     string
		wantIP string
		wantUA string
	}{
		{
			name:   "exact max",
			ip:     strings.Repeat("b", audit.MaxIPAddressBytes),
			ua:     strings.Repeat("c", audit.MaxUserAgentBytes),
			wantIP: strings.Repeat("b", audit.MaxIPAddressBytes),
			wantUA: strings.Repeat("c", audit.MaxUserAgentBytes),
		},
		{
			name:   "one over max",
			ip:     strings.Repeat("a", audit.MaxIPAddressBytes+1),
			ua:     strings.Repeat("a", audit.MaxUserAgentBytes+1),
			wantIP: strings.Repeat("a", audit.MaxIPAddressBytes),
			wantUA: strings.Repeat("a", audit.MaxUserAgentBytes),
		},
		{
			name:   "multibyte cut",
			ip:     strings.Repeat("é", 33),  // 66 bytes
			ua:     strings.Repeat("é", 257), // 514 bytes
			wantIP: strings.Repeat("é", 32),
			wantUA: strings.Repeat("é", 256),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := &stubStore{audits: &stubAuditStore{}}
			svc, err := audit.NewService(store)
			if err != nil {
				t.Fatalf("NewService: %v", err)
			}
			err = svc.Record(context.Background(), &db.AuditLog{
				UserID:    uuid.New(),
				EventType: "audit.test",
				IPAddress: tt.ip,
				UserAgent: tt.ua,
			})
			if err != nil {
				t.Fatalf("Record: %v", err)
			}
			if len(store.audits.logs) != 1 {
				t.Fatalf("expected 1 row, got %d", len(store.audits.logs))
			}
			got := store.audits.logs[0]
			if got.IPAddress != tt.wantIP || got.UserAgent != tt.wantUA {
				t.Fatalf("stored ip/ua = %q/%q, want %q/%q",
					got.IPAddress, got.UserAgent, tt.wantIP, tt.wantUA)
			}
			if !utf8.ValidString(got.IPAddress) || !utf8.ValidString(got.UserAgent) {
				t.Fatalf("stored metadata is not valid UTF-8: %q/%q",
					got.IPAddress, got.UserAgent)
			}
		})
	}
}

func TestAuditService_RecordExactLimits(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	entry := &db.AuditLog{
		UserID:    uuid.New(),
		EventType: strings.Repeat("a", 128),
		IPAddress: strings.Repeat("b", 64),
		UserAgent: strings.Repeat("c", 512),
	}
	if err := svc.Record(context.Background(), entry); err != nil {
		t.Fatalf("Record at exact limits: %v", err)
	}
	if len(store.audits.logs) != 1 {
		t.Fatalf("expected 1 row, got %d", len(store.audits.logs))
	}

	emptyActor := &db.AuditLog{UserID: uuid.New(), EventType: "audit.test"}
	if err := svc.Record(context.Background(), emptyActor); err != nil {
		t.Fatalf("Record with empty ip/user_agent: %v", err)
	}
}

func TestAuditService_RecordFailingStore(t *testing.T) {
	t.Parallel()
	wantErr := errors.New("create failed")
	store := &stubStore{audits: &stubAuditStore{err: wantErr}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}

	err = svc.Record(context.Background(), &db.AuditLog{
		UserID:    uuid.New(),
		EventType: "audit.test",
	})
	if !errors.Is(err, wantErr) {
		t.Fatalf("expected store error, got %v", err)
	}
	if len(store.audits.logs) != 0 {
		t.Fatalf("expected zero rows, got %d", len(store.audits.logs))
	}
}

func TestAuditService_RecordIdentity(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()

	presetID := uuid.New()
	presetAt := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	preset := &db.AuditLog{
		ID:        presetID,
		UserID:    uuid.New(),
		EventType: "audit.test",
		CreatedAt: presetAt,
	}
	if err := svc.Record(ctx, preset); err != nil {
		t.Fatalf("Record preset: %v", err)
	}
	if preset.ID != presetID || !preset.CreatedAt.Equal(presetAt) {
		t.Fatalf("preset identity changed: %+v", preset)
	}

	auto := &db.AuditLog{UserID: uuid.New(), EventType: "audit.test"}
	if err := svc.Record(ctx, auto); err != nil {
		t.Fatalf("Record auto: %v", err)
	}
	if auto.ID == uuid.Nil || auto.CreatedAt.IsZero() {
		t.Fatalf("expected auto-filled identity, got %+v", auto)
	}
}

func TestAuditService_RecordTx(t *testing.T) {
	t.Parallel()
	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	txStore := &stubAuditStore{}

	entry := &db.AuditLog{UserID: uuid.New(), EventType: "audit.test"}
	if err := svc.RecordTx(ctx, txStore, entry); err != nil {
		t.Fatalf("RecordTx: %v", err)
	}
	if len(txStore.logs) != 1 || len(store.audits.logs) != 0 {
		t.Fatalf("expected row only in tx store, tx=%d main=%d", len(txStore.logs), len(store.audits.logs))
	}
	if entry.ID == uuid.Nil || entry.CreatedAt.IsZero() {
		t.Fatalf("expected auto-filled identity, got %+v", entry)
	}

	bad := &db.AuditLog{UserID: uuid.New()}
	if err := svc.RecordTx(ctx, txStore, bad); err == nil {
		t.Fatal("expected validation error for empty event type in RecordTx")
	}
	if len(txStore.logs) != 1 {
		t.Fatalf("expected no new rows after rejection, got %d", len(txStore.logs))
	}

	if err := svc.RecordTx(ctx, nil, &db.AuditLog{UserID: uuid.New(), EventType: "audit.test"}); err == nil {
		t.Fatal("expected error for nil tx store")
	}
}

func TestAuditService_Logging(t *testing.T) {
	// Not parallel: swaps the default slog handler.
	var buf bytes.Buffer
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	defer slog.SetDefault(prev)

	store := &stubStore{audits: &stubAuditStore{}}
	svc, err := audit.NewService(store)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	ctx := context.Background()
	uid := uuid.New()

	if err := svc.Record(ctx, &db.AuditLog{UserID: uid, EventType: "audit.test"}); err != nil {
		t.Fatalf("Record: %v", err)
	}
	if got := strings.Count(buf.String(), "\n"); got != 1 {
		t.Fatalf("Record: expected 1 log line, got %d (%q)", got, buf.String())
	}

	buf.Reset()
	txStore := &stubAuditStore{}
	entry := &db.AuditLog{UserID: uid, EventType: "audit.test"}
	if err := svc.RecordTx(ctx, txStore, entry); err != nil {
		t.Fatalf("RecordTx: %v", err)
	}
	if buf.Len() != 0 {
		t.Fatalf("RecordTx must not log before commit, got %q", buf.String())
	}
	svc.LogRecorded(ctx, entry)
	if got := strings.Count(buf.String(), "\n"); got != 1 {
		t.Fatalf("LogRecorded: expected 1 log line, got %d (%q)", got, buf.String())
	}
}
