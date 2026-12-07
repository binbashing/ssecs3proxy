package managedconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	smithyhttp "github.com/aws/smithy-go/transport/http"
)

const (
	// DefaultRefreshInterval controls how often replicas check the config object for changes.
	DefaultRefreshInterval = time.Minute
	maxDocumentSize        = 1 << 20
)

// ErrNotFound reports that the managed configuration object does not exist yet.
var ErrNotFound = errors.New("managed configuration not found")

// ErrConflict reports that the configuration changed after it was read.
var ErrConflict = errors.New("managed configuration changed")

// ObjectStore provides encrypted configuration object operations.
type ObjectStore interface {
	Get(context.Context) ([]byte, string, error)
	ETag(context.Context) (string, error)
	Put(context.Context, []byte, string) (string, error)
}

// S3ObjectStore persists one encrypted configuration document in S3-compatible storage.
type S3ObjectStore struct {
	client S3Client
	bucket string
	key    string
}

// S3Client is the subset of the AWS SDK S3 client used by S3ObjectStore.
type S3Client interface {
	GetObject(context.Context, *s3.GetObjectInput, ...func(*s3.Options)) (*s3.GetObjectOutput, error)
	HeadObject(context.Context, *s3.HeadObjectInput, ...func(*s3.Options)) (*s3.HeadObjectOutput, error)
	PutObject(context.Context, *s3.PutObjectInput, ...func(*s3.Options)) (*s3.PutObjectOutput, error)
}

// NewS3ObjectStore builds a store for one config object.
func NewS3ObjectStore(client S3Client, bucket, key string) *S3ObjectStore {
	return &S3ObjectStore{client: client, bucket: bucket, key: key}
}

// Get reads the encrypted document and its current ETag.
func (s *S3ObjectStore) Get(ctx context.Context) ([]byte, string, error) {
	output, err := s.client.GetObject(ctx, &s3.GetObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.key),
	})
	if err != nil {
		return nil, "", fmt.Errorf("get managed configuration: %w", err)
	}
	defer output.Body.Close()
	body, err := io.ReadAll(io.LimitReader(output.Body, maxDocumentSize+1))
	if err != nil {
		return nil, "", fmt.Errorf("read managed configuration: %w", err)
	}
	if len(body) > maxDocumentSize {
		return nil, "", fmt.Errorf("managed configuration exceeds %d bytes", maxDocumentSize)
	}
	return body, aws.ToString(output.ETag), nil
}

// ETag reads only the current object version identifier.
func (s *S3ObjectStore) ETag(ctx context.Context) (string, error) {
	output, err := s.client.HeadObject(ctx, &s3.HeadObjectInput{
		Bucket: aws.String(s.bucket),
		Key:    aws.String(s.key),
	})
	if err != nil {
		var responseErr *smithyhttp.ResponseError
		if errors.As(err, &responseErr) && responseErr.HTTPStatusCode() == 404 {
			return "", ErrNotFound
		}
		return "", fmt.Errorf("head managed configuration: %w", err)
	}
	return aws.ToString(output.ETag), nil
}

// Put conditionally writes the encrypted document. expectedETag is required
// for replacement; an empty value requires the object not to exist yet.
func (s *S3ObjectStore) Put(ctx context.Context, body []byte, expectedETag string) (string, error) {
	input := &s3.PutObjectInput{
		Bucket:      aws.String(s.bucket),
		Key:         aws.String(s.key),
		Body:        bytes.NewReader(body),
		ContentType: aws.String("application/json"),
	}
	if expectedETag == "" {
		input.IfNoneMatch = aws.String("*")
	} else {
		input.IfMatch = aws.String(expectedETag)
	}
	output, err := s.client.PutObject(ctx, input)
	if err != nil {
		var responseErr *smithyhttp.ResponseError
		if errors.As(err, &responseErr) {
			status := responseErr.HTTPStatusCode()
			if status == 409 || status == 412 {
				return "", fmt.Errorf("%w: %v", ErrConflict, err)
			}
		}
		return "", fmt.Errorf("put managed configuration: %w", err)
	}
	return aws.ToString(output.ETag), nil
}

// Manager owns the decrypted in-memory configuration snapshot.
type Manager struct {
	store         ObjectStore
	encryptionKey []byte
	refreshEvery  time.Duration

	opMu     sync.Mutex
	mu       sync.RWMutex
	document Document
	etag     string
}

// NewManager validates startup inputs without accessing object storage.
func NewManager(store ObjectStore, encryptionKey []byte, refreshEvery time.Duration) (*Manager, error) {
	if store == nil {
		return nil, errors.New("managed configuration store is required")
	}
	if _, err := newAEAD(encryptionKey); err != nil {
		return nil, err
	}
	if refreshEvery <= 0 {
		refreshEvery = DefaultRefreshInterval
	}
	return &Manager{
		store:         store,
		encryptionKey: append([]byte(nil), encryptionKey...),
		refreshEvery:  refreshEvery,
	}, nil
}

// Load fetches, authenticates, decrypts, and publishes the initial configuration.
func (m *Manager) Load(ctx context.Context) error {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	remoteETag, err := m.store.ETag(ctx)
	if errors.Is(err, ErrNotFound) {
		m.mu.Lock()
		m.document = Document{Version: CurrentVersion}
		m.etag = ""
		m.mu.Unlock()
		return nil
	}
	if err != nil {
		return err
	}
	body, etag, err := m.store.Get(ctx)
	if err != nil {
		return err
	}
	stored, err := decodeStoredDocument(body)
	if err != nil {
		return err
	}
	document, err := OpenDocument(stored, m.encryptionKey)
	if err != nil {
		return err
	}
	if etag != remoteETag {
		return ErrConflict
	}
	m.mu.Lock()
	m.document = document
	m.etag = etag
	m.mu.Unlock()
	return nil
}

// Current returns a copy of the active decrypted snapshot.
func (m *Manager) Current() (Document, string) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return cloneDocument(m.document), m.etag
}

// Refresh checks the config object ETag and loads it only when changed.
func (m *Manager) Refresh(ctx context.Context) (bool, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()

	_, currentETag := m.Current()
	remoteETag, err := m.store.ETag(ctx)
	if err != nil {
		return false, err
	}
	if currentETag != "" && remoteETag == currentETag {
		return false, nil
	}

	body, fetchedETag, err := m.store.Get(ctx)
	if err != nil {
		return false, err
	}
	stored, err := decodeStoredDocument(body)
	if err != nil {
		return false, err
	}
	document, err := OpenDocument(stored, m.encryptionKey)
	if err != nil {
		return false, err
	}
	m.mu.Lock()
	m.document = document
	m.etag = fetchedETag
	m.mu.Unlock()
	return true, nil
}

// Save seals and conditionally persists document. It publishes the new snapshot
// only after the object store confirms the write.
func (m *Manager) Save(ctx context.Context, document Document, expectedETag string) (string, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	return m.save(ctx, document, expectedETag)
}

// Mutate atomically updates and persists the current decrypted snapshot.
func (m *Manager) Mutate(ctx context.Context, mutate func(Document) (Document, error)) (string, error) {
	m.opMu.Lock()
	defer m.opMu.Unlock()
	document := cloneDocument(m.document)
	updated, err := mutate(document)
	if err != nil {
		return "", err
	}
	return m.save(ctx, updated, m.etag)
}

func (m *Manager) save(ctx context.Context, document Document, expectedETag string) (string, error) {
	stored, err := SealDocument(document, m.encryptionKey)
	if err != nil {
		return "", err
	}
	body, err := json.Marshal(stored)
	if err != nil {
		return "", fmt.Errorf("marshal managed configuration: %w", err)
	}
	if len(body) > maxDocumentSize {
		return "", fmt.Errorf("managed configuration exceeds %d bytes", maxDocumentSize)
	}
	etag, err := m.store.Put(ctx, body, expectedETag)
	if err != nil {
		return "", err
	}
	m.mu.Lock()
	m.document = cloneDocument(document)
	m.etag = etag
	m.mu.Unlock()
	return etag, nil
}

// Poll refreshes the active snapshot until ctx is canceled. Poll errors are
// reported to reportError and do not replace the last valid snapshot.
func (m *Manager) Poll(ctx context.Context, reportError func(error)) {
	m.poll(ctx, m.refreshEvery, reportError)
}

func (m *Manager) poll(ctx context.Context, interval time.Duration, reportError func(error)) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if _, err := m.Refresh(ctx); err != nil && reportError != nil {
				reportError(err)
			}
		}
	}
}

func decodeStoredDocument(body []byte) (StoredDocument, error) {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var document StoredDocument
	if err := decoder.Decode(&document); err != nil {
		return StoredDocument{}, fmt.Errorf("decode managed configuration: %w", err)
	}
	var trailing any
	if err := decoder.Decode(&trailing); err != io.EOF {
		if err == nil {
			err = errors.New("additional JSON value")
		}
		return StoredDocument{}, errors.New("decode managed configuration: trailing JSON data")
	}
	return document, nil
}

func cloneDocument(document Document) Document {
	clone := document
	clone.Buckets = append([]Bucket(nil), document.Buckets...)
	return clone
}
