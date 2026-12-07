package managedconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"sync"
	"testing"
	"time"
)

type memoryStore struct {
	mu       sync.Mutex
	body     []byte
	etag     string
	getCalls int
	putCalls int
	putErr   error
}

func (s *memoryStore) Get(context.Context) ([]byte, string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.getCalls++
	if s.etag == "" {
		return nil, "", errors.New("object not found")
	}
	return append([]byte(nil), s.body...), s.etag, nil
}

func (s *memoryStore) ETag(context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.etag == "" {
		return "", ErrNotFound
	}
	return s.etag, nil
}

func (s *memoryStore) Put(_ context.Context, body []byte, expectedETag string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.putCalls++
	if s.putErr != nil {
		return "", s.putErr
	}
	if expectedETag != s.etag {
		return "", ErrConflict
	}
	s.etag += "x"
	s.body = append([]byte(nil), body...)
	return s.etag, nil
}

func seedStore(t *testing.T, store *memoryStore, document Document) string {
	t.Helper()
	stored, err := SealDocument(document, testEncryptionKey())
	if err != nil {
		t.Fatal(err)
	}
	body, err := json.Marshal(stored)
	if err != nil {
		t.Fatal(err)
	}
	store.body = body
	store.etag = "etag-1"
	return store.etag
}

func TestManagerLoadsMissingInitialDocumentAsEmpty(t *testing.T) {
	store := &memoryStore{}
	manager, err := NewManager(store, testEncryptionKey(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	document, etag := manager.Current()
	if document.Version != CurrentVersion || len(document.Buckets) != 0 || etag != "" {
		t.Fatalf("unexpected bootstrap snapshot: %+v etag=%q", document, etag)
	}
	if _, err := manager.Save(context.Background(), testDocument(), etag); err != nil {
		t.Fatal(err)
	}
}

func TestManagerLoadAndRefresh(t *testing.T) {
	store := &memoryStore{}
	first := testDocument()
	seedStore(t, store, first)
	manager, err := NewManager(store, testEncryptionKey(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	got, etag := manager.Current()
	if got.Buckets[0] != first.Buckets[0] || etag != "etag-1" {
		t.Fatalf("unexpected current snapshot: %+v etag=%q", got, etag)
	}
	if changed, err := manager.Refresh(context.Background()); err != nil || changed {
		t.Fatalf("unchanged refresh = %v, %v", changed, err)
	}
	if store.getCalls != 1 {
		t.Fatalf("Get called %d times, want 1", store.getCalls)
	}

	updated := first
	updated.Buckets = append([]Bucket(nil), first.Buckets...)
	updated.Buckets[0].Region = "new-region"
	seedStore(t, store, updated)
	store.etag = "etag-2"
	if changed, err := manager.Refresh(context.Background()); err != nil || !changed {
		t.Fatalf("changed refresh = %v, %v", changed, err)
	}
	got, _ = manager.Current()
	if got.Buckets[0].Region != "new-region" {
		t.Fatalf("region = %q, want new-region", got.Buckets[0].Region)
	}
}

func TestManagerSavePersistsCiphertextAndPublishesAfterSuccess(t *testing.T) {
	store := &memoryStore{}
	manager, err := NewManager(store, testEncryptionKey(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	document := testDocument()
	etag, err := manager.Save(context.Background(), document, "")
	if err != nil {
		t.Fatal(err)
	}
	if etag == "" || store.putCalls != 1 {
		t.Fatalf("etag=%q puts=%d", etag, store.putCalls)
	}
	if bytes.Contains(store.body, []byte(document.Buckets[0].SecretAccessKey)) {
		t.Fatal("persisted config contains plaintext secret access key")
	}
	if bytes.Contains(store.body, []byte(document.Buckets[0].SSECustomerKeyBase64)) {
		t.Fatal("persisted config contains plaintext SSE-C key")
	}
	current, currentETag := manager.Current()
	if current.Buckets[0] != document.Buckets[0] || currentETag != etag {
		t.Fatalf("snapshot mismatch: %+v etag=%q", current, currentETag)
	}
}

func TestManagerSaveConflictKeepsLastSnapshot(t *testing.T) {
	store := &memoryStore{}
	first := testDocument()
	seedStore(t, store, first)
	manager, err := NewManager(store, testEncryptionKey(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := manager.Load(context.Background()); err != nil {
		t.Fatal(err)
	}
	store.putErr = ErrConflict
	updated := first
	updated.Buckets = append([]Bucket(nil), first.Buckets...)
	updated.Buckets[0].Region = "changed"
	if _, err := manager.Save(context.Background(), updated, "old-etag"); !errors.Is(err, ErrConflict) {
		t.Fatalf("Save error = %v, want ErrConflict", err)
	}
	current, etag := manager.Current()
	if current.Buckets[0].Region != first.Buckets[0].Region || etag != "etag-1" {
		t.Fatalf("failed save changed snapshot: %+v etag=%q", current, etag)
	}
}

func TestManagerRejectsCorruptStoredDocument(t *testing.T) {
	tests := [][]byte{
		[]byte(`{"version":1,"unknown":true}`),
		[]byte(`{"version":1}{"version":1}`),
	}
	for _, body := range tests {
		store := &memoryStore{body: body, etag: "etag-1"}
		manager, err := NewManager(store, testEncryptionKey(), time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		if err := manager.Load(context.Background()); err == nil {
			t.Fatal("expected strict JSON decoding error")
		}
	}
}

func TestManagerPollReportsErrorsAndStops(t *testing.T) {
	store := &memoryStore{}
	manager, err := NewManager(store, testEncryptionKey(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	reported := make(chan error, 1)
	done := make(chan struct{})
	go func() {
		manager.poll(ctx, time.Millisecond, func(err error) { reported <- err })
		close(done)
	}()
	select {
	case <-reported:
	case <-time.After(time.Second):
		t.Fatal("poll did not report ETag error")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("poll did not stop after cancellation")
	}
}

func TestNewManagerValidation(t *testing.T) {
	if _, err := NewManager(nil, testEncryptionKey(), time.Minute); err == nil {
		t.Fatal("expected nil store error")
	}
	if _, err := NewManager(&memoryStore{}, []byte("short"), time.Minute); err == nil {
		t.Fatal("expected encryption key error")
	}
}
