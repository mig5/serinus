package logstore

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/mig5/serinus/core/internal/hybrid"
)

func TestInclusionProofs(t *testing.T) {
	key, err := hybrid.Generate("log", 0, hybrid.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	l, err := Open(t.TempDir(), "test/log", key)
	if err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 9; i++ {
		h := fmt.Sprintf("sha256:%064x", i+1)
		r, err := l.Append(h, "sha256:"+fmt.Sprintf("%064x", i+100))
		if err != nil {
			t.Fatal(err)
		}
		if err := VerifyReceipt(key.Public(), r); err != nil {
			t.Fatalf("receipt %d: %v", i, err)
		}
	}
	var receipts []Receipt
	for i := 0; i < 9; i++ {
		h := fmt.Sprintf("sha256:%064x", i+1)
		e, ok := l.Get(h)
		if !ok {
			t.Fatal("missing")
		}
		_ = e
	}
	// Rebuild receipts from the current log to verify every index at the final size.
	for i := 0; i < 9; i++ {
		r, err := l.receiptLocked(uint64(i))
		if err != nil {
			t.Fatal(err)
		}
		receipts = append(receipts, r)
	}
	for i, r := range receipts {
		if err := VerifyReceipt(key.Public(), r); err != nil {
			t.Fatalf("final receipt %d: %v", i, err)
		}
	}
	r := receipts[3]
	r.Proof[0] = r.Proof[1]
	if err := VerifyReceipt(key.Public(), r); err == nil {
		t.Fatal("tampered proof accepted")
	}
}

func TestReceiptCheckpointBinding(t *testing.T) {
	key, err := hybrid.Generate("log", 0, hybrid.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	l, err := Open(t.TempDir(), "test/binding", key)
	if err != nil {
		t.Fatal(err)
	}
	r, err := l.Append("sha256:1111111111111111111111111111111111111111111111111111111111111111", "sha256:2222222222222222222222222222222222222222222222222222222222222222")
	if err != nil {
		t.Fatal(err)
	}
	r.Checkpoint.Size++
	if err := VerifyReceipt(key.Public(), r); err == nil {
		t.Fatal("receipt with mismatched checkpoint size accepted")
	}
}

func TestReferenceLogLockAndMissingReset(t *testing.T) {
	key, err := hybrid.Generate("log", 0, hybrid.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	l, err := Open(dir, "test/lock", key)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := l.Append("sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(dir, "test/lock", key); err == nil {
		t.Fatal("second writer accepted")
	}
	if err := os.Remove(filepath.Join(dir, "entries.jsonl")); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(t.TempDir(), "test/fresh", key); err != nil {
		t.Fatal(err)
	}
}
