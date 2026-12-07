package managedconfig

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

const adminToken = "admin-test-token"

func testAdmin(t *testing.T, store *memoryStore) (*Admin, *Manager) {
	t.Helper()
	manager, err := NewManager(store, testEncryptionKey(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if store.etag != "" {
		if err := manager.Load(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	admin, err := NewAdmin(manager, adminToken)
	if err != nil {
		t.Fatal(err)
	}
	return admin, manager
}

func adminRequest(t *testing.T, admin http.Handler, method, path, body string) *httptest.ResponseRecorder {
	t.Helper()
	req := httptest.NewRequest(method, path, strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+adminToken)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	response := httptest.NewRecorder()
	admin.ServeHTTP(response, req)
	return response
}

func TestAdminRequiresBearerToken(t *testing.T) {
	store := &memoryStore{}
	admin, _ := testAdmin(t, store)
	request := httptest.NewRequest(http.MethodGet, "/admin/v1/buckets", nil)
	response := httptest.NewRecorder()
	admin.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusUnauthorized)
	}
	if response.Header().Get("WWW-Authenticate") != "Bearer" {
		t.Fatal("missing bearer challenge")
	}

	request.Header.Set("Authorization", "Bearer wrong")
	response = httptest.NewRecorder()
	admin.ServeHTTP(response, request)
	if response.Code != http.StatusUnauthorized {
		t.Fatalf("wrong token status = %d", response.Code)
	}
}

func TestAdminListRedactsSecrets(t *testing.T) {
	store := &memoryStore{}
	seedStore(t, store, testDocument())
	admin, _ := testAdmin(t, store)
	response := adminRequest(t, admin, http.MethodGet, "/admin/v1/buckets", "")
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	body := response.Body.String()
	for _, secret := range []string{
		testDocument().Buckets[0].SecretAccessKey,
		testDocument().Buckets[0].SSECustomerKeyBase64,
		`"secret_access_key"`,
		`"ssec_key"`,
	} {
		if strings.Contains(body, secret) {
			t.Fatalf("response leaked %q: %s", secret, body)
		}
	}
	if !strings.Contains(body, `"etag":"etag-1"`) || !strings.Contains(body, `"name":"backups"`) {
		t.Fatalf("unexpected response: %s", body)
	}
}

func TestAdminCreateAndUpdateBucket(t *testing.T) {
	store := &memoryStore{}
	seedStore(t, store, testDocument())
	admin, manager := testAdmin(t, store)
	bucket := testDocument().Buckets[0]
	bucket.Name = "archive"
	bucket.UpstreamBucket = "garage-archive"
	body, err := json.Marshal(bucket)
	if err != nil {
		t.Fatal(err)
	}

	response := adminRequest(t, admin, http.MethodPut, "/admin/v1/buckets/archive", string(body))
	if response.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", response.Code, response.Body.String())
	}
	if strings.Contains(response.Body.String(), bucket.SecretAccessKey) || strings.Contains(response.Body.String(), bucket.SSECustomerKeyBase64) {
		t.Fatalf("create response leaked a secret: %s", response.Body.String())
	}

	bucket.Region = "archive-region"
	body, _ = json.Marshal(bucket)
	response = adminRequest(t, admin, http.MethodPut, "/admin/v1/buckets/archive", string(body))
	if response.Code != http.StatusOK {
		t.Fatalf("update status = %d, body = %s", response.Code, response.Body.String())
	}
	current, _ := manager.Current()
	if len(current.Buckets) != 2 || current.Buckets[1].Region != "archive-region" {
		t.Fatalf("unexpected snapshot: %+v", current)
	}
}

func TestAdminDeleteAndLastBucketProtection(t *testing.T) {
	store := &memoryStore{}
	document := testDocument()
	second := document.Buckets[0]
	second.Name = "archive"
	second.UpstreamBucket = "garage-archive"
	document.Buckets = append(document.Buckets, second)
	seedStore(t, store, document)
	admin, manager := testAdmin(t, store)

	response := adminRequest(t, admin, http.MethodDelete, "/admin/v1/buckets/archive", "")
	if response.Code != http.StatusNoContent {
		t.Fatalf("delete status = %d, body = %s", response.Code, response.Body.String())
	}
	response = adminRequest(t, admin, http.MethodDelete, "/admin/v1/buckets/backups", "")
	if response.Code != http.StatusConflict {
		t.Fatalf("last bucket status = %d, body = %s", response.Code, response.Body.String())
	}
	current, _ := manager.Current()
	if len(current.Buckets) != 1 || current.Buckets[0].Name != "backups" {
		t.Fatalf("last bucket snapshot changed: %+v", current)
	}
}

func TestAdminRejectsInvalidRequests(t *testing.T) {
	store := &memoryStore{}
	seedStore(t, store, testDocument())
	admin, _ := testAdmin(t, store)

	tests := []struct {
		name   string
		method string
		path   string
		body   string
		status int
	}{
		{"unknown field", http.MethodPut, "/admin/v1/buckets/backups", `{"unknown":true}`, http.StatusBadRequest},
		{"trailing value", http.MethodPut, "/admin/v1/buckets/backups", `{}` + `{}`, http.StatusBadRequest},
		{"wrong name", http.MethodPut, "/admin/v1/buckets/backups", `{"name":"archive"}`, http.StatusBadRequest},
		{"too large", http.MethodPut, "/admin/v1/buckets/backups", strings.Repeat("x", maxAdminRequestSize+1), http.StatusRequestEntityTooLarge},
		{"method", http.MethodPost, "/admin/v1/buckets", "", http.StatusMethodNotAllowed},
		{"missing bucket", http.MethodDelete, "/admin/v1/buckets/missing", "", http.StatusNotFound},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := adminRequest(t, admin, test.method, test.path, test.body)
			if response.Code != test.status {
				t.Fatalf("status = %d, want %d, body = %s", response.Code, test.status, response.Body.String())
			}
		})
	}
}

func TestAdminConflictIsReturned(t *testing.T) {
	store := &memoryStore{}
	seedStore(t, store, testDocument())
	admin, _ := testAdmin(t, store)
	store.putErr = ErrConflict
	bucket := testDocument().Buckets[0]
	body, _ := json.Marshal(bucket)
	response := adminRequest(t, admin, http.MethodPut, "/admin/v1/buckets/backups", string(body))
	if response.Code != http.StatusConflict {
		t.Fatalf("status = %d, want %d", response.Code, http.StatusConflict)
	}
}

func TestAdminReload(t *testing.T) {
	store := &memoryStore{}
	document := testDocument()
	seedStore(t, store, document)
	admin, manager := testAdmin(t, store)
	document.Buckets[0].Region = "reloaded-region"
	seedStore(t, store, document)
	store.etag = "etag-2"

	response := adminRequest(t, admin, http.MethodPost, "/admin/v1/config/reload", "")
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	current, _ := manager.Current()
	if current.Buckets[0].Region != "reloaded-region" {
		t.Fatalf("reload did not publish new snapshot: %+v", current)
	}
}

func TestNewAdminValidation(t *testing.T) {
	manager, err := NewManager(&memoryStore{}, testEncryptionKey(), time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewAdmin(nil, adminToken); err == nil {
		t.Fatal("expected nil manager error")
	}
	if _, err := NewAdmin(manager, ""); err == nil {
		t.Fatal("expected token error")
	}
}

func TestAdminInvalidConfigurationDoesNotPersist(t *testing.T) {
	store := &memoryStore{}
	seedStore(t, store, testDocument())
	admin, manager := testAdmin(t, store)
	bucket := testDocument().Buckets[0]
	bucket.SSECustomerKeyBase64 = "invalid"
	body, _ := json.Marshal(bucket)
	response := adminRequest(t, admin, http.MethodPut, "/admin/v1/buckets/backups", string(body))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, body = %s", response.Code, response.Body.String())
	}
	if store.putCalls != 0 {
		t.Fatal("invalid configuration reached persistence")
	}
	current, _ := manager.Current()
	if current.Buckets[0].SSECustomerKeyBase64 != testDocument().Buckets[0].SSECustomerKeyBase64 {
		t.Fatal("invalid configuration changed active snapshot")
	}
}

func TestAdminDoesNotExposeValidationErrorDetails(t *testing.T) {
	store := &memoryStore{}
	seedStore(t, store, testDocument())
	admin, _ := testAdmin(t, store)
	bucket := testDocument().Buckets[0]
	bucket.SecretAccessKey = ""
	body, _ := json.Marshal(bucket)
	response := adminRequest(t, admin, http.MethodPut, "/admin/v1/buckets/backups", string(body))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", response.Code)
	}
	if bytes.Contains(response.Body.Bytes(), []byte(bucket.SecretAccessKey)) && bucket.SecretAccessKey != "" {
		t.Fatal("response leaked invalid secret value")
	}
	if strings.Contains(response.Body.String(), "secret access key") {
		t.Fatal("response exposed internal validation detail")
	}
}

func TestAdminMutateSaveErrorPreservesSnapshot(t *testing.T) {
	store := &memoryStore{}
	seedStore(t, store, testDocument())
	admin, manager := testAdmin(t, store)
	store.putErr = errors.New("storage unavailable")
	bucket := testDocument().Buckets[0]
	bucket.Region = "changed"
	body, _ := json.Marshal(bucket)
	response := adminRequest(t, admin, http.MethodPut, "/admin/v1/buckets/backups", string(body))
	if response.Code != http.StatusBadRequest {
		t.Fatalf("status = %d", response.Code)
	}
	current, _ := manager.Current()
	if current.Buckets[0].Region == "changed" {
		t.Fatal("failed persistence changed active snapshot")
	}
}
