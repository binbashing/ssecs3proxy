// Package managedconfig defines and protects persistent managed-bucket configuration.
package managedconfig

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net/url"
	"regexp"
	"strings"
)

const CurrentVersion = 1

var bucketNamePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$`)

// Bucket describes one bucket in plaintext before it is sealed for persistence.
type Bucket struct {
	Name                 string `json:"name"`
	UpstreamEndpoint     string `json:"upstream_endpoint"`
	UpstreamBucket       string `json:"upstream_bucket"`
	Region               string `json:"region"`
	AccessKeyID          string `json:"access_key_id"`
	SecretAccessKey      string `json:"secret_access_key"`
	SSECustomerKeyBase64 string `json:"ssec_key"`
}

// Document is the plaintext administrative representation accepted before sealing.
type Document struct {
	Version int      `json:"version"`
	Buckets []Bucket `json:"buckets"`
}

// SealedValue is an independently authenticated ciphertext value.
type SealedValue struct {
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// StoredBucket is the persistence representation of a managed bucket.
type StoredBucket struct {
	Name             string      `json:"name"`
	UpstreamEndpoint string      `json:"upstream_endpoint"`
	UpstreamBucket   string      `json:"upstream_bucket"`
	Region           string      `json:"region"`
	AccessKeyID      string      `json:"access_key_id"`
	SecretAccessKey  SealedValue `json:"secret_access_key"`
	SSECustomerKey   SealedValue `json:"ssec_key"`
}

// StoredDocument is the encrypted representation written to object storage.
type StoredDocument struct {
	Version int            `json:"version"`
	Buckets []StoredBucket `json:"buckets"`
}

// SealDocument validates and encrypts all secret fields in a document.
func SealDocument(document Document, encryptionKey []byte) (StoredDocument, error) {
	if err := validateDocument(document); err != nil {
		return StoredDocument{}, err
	}
	aead, err := newAEAD(encryptionKey)
	if err != nil {
		return StoredDocument{}, err
	}

	stored := StoredDocument{Version: document.Version, Buckets: make([]StoredBucket, len(document.Buckets))}
	for i, bucket := range document.Buckets {
		secret, err := seal(aead, []byte(bucket.SecretAccessKey), additionalData(bucket.Name, "secret_access_key"))
		if err != nil {
			return StoredDocument{}, fmt.Errorf("seal bucket %q secret access key: %w", bucket.Name, err)
		}
		ssecKey, err := base64.StdEncoding.DecodeString(bucket.SSECustomerKeyBase64)
		if err != nil {
			return StoredDocument{}, fmt.Errorf("bucket %q SSE-C key is not valid base64", bucket.Name)
		}
		sealedSSEC, err := seal(aead, ssecKey, additionalData(bucket.Name, "ssec_key"))
		if err != nil {
			return StoredDocument{}, fmt.Errorf("seal bucket %q SSE-C key: %w", bucket.Name, err)
		}
		stored.Buckets[i] = StoredBucket{
			Name:             bucket.Name,
			UpstreamEndpoint: bucket.UpstreamEndpoint,
			UpstreamBucket:   bucket.UpstreamBucket,
			Region:           bucket.Region,
			AccessKeyID:      bucket.AccessKeyID,
			SecretAccessKey:  secret,
			SSECustomerKey:   sealedSSEC,
		}
	}
	return stored, nil
}

// OpenDocument authenticates and decrypts a stored document.
func OpenDocument(document StoredDocument, encryptionKey []byte) (Document, error) {
	if document.Version != CurrentVersion {
		return Document{}, fmt.Errorf("unsupported managed configuration version %d", document.Version)
	}
	aead, err := newAEAD(encryptionKey)
	if err != nil {
		return Document{}, err
	}

	opened := Document{Version: document.Version, Buckets: make([]Bucket, len(document.Buckets))}
	seen := make(map[string]struct{}, len(document.Buckets))
	for i, bucket := range document.Buckets {
		if bucket.Name == "" {
			return Document{}, fmt.Errorf("bucket %d has an empty name", i)
		}
		if _, ok := seen[bucket.Name]; ok {
			return Document{}, fmt.Errorf("duplicate bucket %q", bucket.Name)
		}
		seen[bucket.Name] = struct{}{}
		secret, err := open(aead, bucket.SecretAccessKey, additionalData(bucket.Name, "secret_access_key"))
		if err != nil {
			return Document{}, fmt.Errorf("open bucket %q secret access key: %w", bucket.Name, err)
		}
		ssecKey, err := open(aead, bucket.SSECustomerKey, additionalData(bucket.Name, "ssec_key"))
		if err != nil {
			return Document{}, fmt.Errorf("open bucket %q SSE-C key: %w", bucket.Name, err)
		}
		opened.Buckets[i] = Bucket{
			Name:                 bucket.Name,
			UpstreamEndpoint:     bucket.UpstreamEndpoint,
			UpstreamBucket:       bucket.UpstreamBucket,
			Region:               bucket.Region,
			AccessKeyID:          bucket.AccessKeyID,
			SecretAccessKey:      string(secret),
			SSECustomerKeyBase64: base64.StdEncoding.EncodeToString(ssecKey),
		}
	}
	if err := validateDocument(opened); err != nil {
		return Document{}, err
	}
	return opened, nil
}

func validateDocument(document Document) error {
	if document.Version != CurrentVersion {
		return fmt.Errorf("unsupported managed configuration version %d", document.Version)
	}
	if len(document.Buckets) == 0 {
		return errors.New("managed configuration must contain at least one bucket")
	}
	seen := make(map[string]struct{}, len(document.Buckets))
	for i, bucket := range document.Buckets {
		if err := validateBucket(bucket); err != nil {
			return fmt.Errorf("bucket %d: %w", i, err)
		}
		if _, ok := seen[bucket.Name]; ok {
			return fmt.Errorf("duplicate bucket %q", bucket.Name)
		}
		seen[bucket.Name] = struct{}{}
	}
	return nil
}

func validateBucket(bucket Bucket) error {
	if !bucketNamePattern.MatchString(bucket.Name) {
		return errors.New("name must be a valid S3 bucket name")
	}
	if !bucketNamePattern.MatchString(bucket.UpstreamBucket) {
		return errors.New("upstream bucket must be a valid S3 bucket name")
	}
	endpoint, err := url.Parse(bucket.UpstreamEndpoint)
	if err != nil || endpoint.Host == "" || (endpoint.Scheme != "http" && endpoint.Scheme != "https") {
		return errors.New("upstream endpoint must be an http(s) URL")
	}
	for _, value := range []struct {
		name string
		text string
	}{
		{"region", bucket.Region},
		{"access key ID", bucket.AccessKeyID},
		{"secret access key", bucket.SecretAccessKey},
		{"SSE-C key", bucket.SSECustomerKeyBase64},
	} {
		if strings.TrimSpace(value.text) == "" {
			return fmt.Errorf("%s is required", value.name)
		}
	}
	ssecKey, err := base64.StdEncoding.DecodeString(bucket.SSECustomerKeyBase64)
	if err != nil || len(ssecKey) != 32 {
		return errors.New("SSE-C key must be base64-encoded and 32 bytes")
	}
	return nil
}

func newAEAD(key []byte) (cipher.AEAD, error) {
	if len(key) != 32 {
		return nil, fmt.Errorf("encryption key must be 32 bytes, got %d", len(key))
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create AES cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create GCM: %w", err)
	}
	return aead, nil
}

func seal(aead cipher.AEAD, plaintext, aad []byte) (SealedValue, error) {
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return SealedValue{}, fmt.Errorf("generate nonce: %w", err)
	}
	return SealedValue{
		Nonce:      nonce,
		Ciphertext: aead.Seal(nil, nonce, plaintext, aad),
	}, nil
}

func open(aead cipher.AEAD, sealed SealedValue, aad []byte) ([]byte, error) {
	if len(sealed.Nonce) != aead.NonceSize() {
		return nil, errors.New("invalid nonce length")
	}
	if len(sealed.Ciphertext) < aead.Overhead() {
		return nil, errors.New("invalid ciphertext length")
	}
	plaintext, err := aead.Open(nil, sealed.Nonce, sealed.Ciphertext, aad)
	if err != nil {
		return nil, errors.New("authentication failed")
	}
	return plaintext, nil
}

func additionalData(bucket, field string) []byte {
	return []byte(fmt.Sprintf("ssecs3proxy/managedconfig/v%d/%s/%s", CurrentVersion, bucket, field))
}
