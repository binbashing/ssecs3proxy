package managedconfig

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func testEncryptionKey() []byte { return bytes.Repeat([]byte{0x41}, 32) }

func testDocument() Document {
	return Document{
		Version: CurrentVersion,
		Buckets: []Bucket{{
			Name:                 "backups",
			UpstreamEndpoint:     "https://garage.example.test",
			UpstreamBucket:       "garage-backups",
			Region:               "garage",
			AccessKeyID:          "GK0123456789abcdef01234567",
			SecretAccessKey:      "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
			SSECustomerKeyBase64: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x23}, 32)),
		}},
	}
}

func TestSealOpenDocumentRoundTrip(t *testing.T) {
	document := testDocument()
	sealed, err := SealDocument(document, testEncryptionKey())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(sealed.Buckets[0].SecretAccessKey.Ciphertext, []byte(document.Buckets[0].SecretAccessKey)) {
		t.Fatal("secret access key leaked into ciphertext")
	}
	if bytes.Contains(sealed.Buckets[0].SSECustomerKey.Ciphertext, []byte(document.Buckets[0].SSECustomerKeyBase64)) {
		t.Fatal("SSE-C key leaked into ciphertext")
	}
	opened, err := OpenDocument(sealed, testEncryptionKey())
	if err != nil {
		t.Fatal(err)
	}
	if opened.Version != document.Version || len(opened.Buckets) != 1 {
		t.Fatalf("unexpected opened document: %+v", opened)
	}
	if opened.Buckets[0] != document.Buckets[0] {
		t.Fatalf("opened bucket mismatch: got %+v, want %+v", opened.Buckets[0], document.Buckets[0])
	}
}

func TestSealUsesFreshNonce(t *testing.T) {
	document := testDocument()
	first, err := SealDocument(document, testEncryptionKey())
	if err != nil {
		t.Fatal(err)
	}
	second, err := SealDocument(document, testEncryptionKey())
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(first.Buckets[0].SecretAccessKey.Nonce, second.Buckets[0].SecretAccessKey.Nonce) {
		t.Fatal("secret access key nonce was reused")
	}
	if bytes.Equal(first.Buckets[0].SSECustomerKey.Nonce, second.Buckets[0].SSECustomerKey.Nonce) {
		t.Fatal("SSE-C key nonce was reused")
	}
}

func TestOpenRejectsTamperingAndWrongKey(t *testing.T) {
	sealed, err := SealDocument(testDocument(), testEncryptionKey())
	if err != nil {
		t.Fatal(err)
	}

	mutated := sealed
	mutated.Buckets = append([]StoredBucket(nil), sealed.Buckets...)
	mutated.Buckets[0].SecretAccessKey.Ciphertext = append([]byte(nil), mutated.Buckets[0].SecretAccessKey.Ciphertext...)
	mutated.Buckets[0].SecretAccessKey.Ciphertext[0] ^= 1
	if _, err := OpenDocument(mutated, testEncryptionKey()); err == nil {
		t.Fatal("expected tampered ciphertext to fail authentication")
	}

	wrongKey := bytes.Repeat([]byte{0x42}, 32)
	if _, err := OpenDocument(sealed, wrongKey); err == nil {
		t.Fatal("expected wrong encryption key to fail")
	}
}

func TestOpenBindsCiphertextToBucketAndField(t *testing.T) {
	sealed, err := SealDocument(testDocument(), testEncryptionKey())
	if err != nil {
		t.Fatal(err)
	}

	wrongBucket := sealed
	wrongBucket.Buckets = append([]StoredBucket(nil), sealed.Buckets...)
	wrongBucket.Buckets[0].Name = "other-bucket"
	if _, err := OpenDocument(wrongBucket, testEncryptionKey()); err == nil {
		t.Fatal("expected ciphertext moved to another bucket to fail")
	}

	wrongField := sealed
	wrongField.Buckets = append([]StoredBucket(nil), sealed.Buckets...)
	wrongField.Buckets[0].SecretAccessKey = wrongField.Buckets[0].SSECustomerKey
	if _, err := OpenDocument(wrongField, testEncryptionKey()); err == nil {
		t.Fatal("expected ciphertext moved to another field to fail")
	}
}

func TestValidationErrors(t *testing.T) {
	tests := map[string]func(*Document){
		"version":        func(document *Document) { document.Version++ },
		"empty document": func(document *Document) { document.Buckets = nil },
		"invalid name":   func(document *Document) { document.Buckets[0].Name = "INVALID" },
		"invalid upstream bucket": func(document *Document) {
			document.Buckets[0].UpstreamBucket = "INVALID"
		},
		"invalid endpoint":   func(document *Document) { document.Buckets[0].UpstreamEndpoint = "garage" },
		"missing region":     func(document *Document) { document.Buckets[0].Region = "" },
		"missing access key": func(document *Document) { document.Buckets[0].AccessKeyID = "" },
		"missing secret":     func(document *Document) { document.Buckets[0].SecretAccessKey = "" },
		"short SSE-C key": func(document *Document) {
			document.Buckets[0].SSECustomerKeyBase64 = base64.StdEncoding.EncodeToString([]byte("short"))
		},
		"invalid SSE-C base64": func(document *Document) {
			document.Buckets[0].SSECustomerKeyBase64 = "!!!"
		},
		"duplicate bucket": func(document *Document) {
			document.Buckets = append(document.Buckets, document.Buckets[0])
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			document := testDocument()
			mutate(&document)
			if _, err := SealDocument(document, testEncryptionKey()); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
}

func TestEncryptionKeyLength(t *testing.T) {
	if _, err := SealDocument(testDocument(), make([]byte, 31)); err == nil {
		t.Fatal("expected invalid encryption key length")
	}
}
