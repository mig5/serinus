package api

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestStatementHashTraversalRejected(t *testing.T) {
	root := t.TempDir()
	bundles := filepath.Join(root, "bundles")
	if err := os.MkdirAll(bundles, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "secret.json"), []byte(`{"secret":"leak"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	handler := (&Server{BundleDir: bundles}).Handler()
	srv := httptest.NewServer(handler)
	defer srv.Close()
	req := httptest.NewRequest("GET", srv.URL+"/v1/statements/%2e%2e%2fsecret", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != 404 {
		t.Fatalf("expected 404, got %d body=%q", rec.Code, rec.Body.String())
	}
}
