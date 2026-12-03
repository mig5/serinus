package logstore

import (
	"context"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/mig5/serinus/core/internal/hybrid"
)

func TestTesseraReceipts(t *testing.T) {
	dir := t.TempDir()
	noteKey := filepath.Join(dir, "note.key")
	if _, err := GenerateNoteKey(noteKey, "test/tessera"); err != nil {
		t.Fatal(err)
	}
	key, err := hybrid.Generate("log", 0, hybrid.AlgMLDSA44)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	l, err := OpenTessera(ctx, filepath.Join(dir, "log"), filepath.Join(dir, "sidecar"), "test/tessera", noteKey, key)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close(ctx)
	for i := 0; i < 3; i++ {
		sth := fmt.Sprintf("sha256:%064x", i+1)
		r, err := l.Append(sth, "sha256:"+fmt.Sprintf("%064x", i+100))
		if err != nil {
			t.Fatal(err)
		}
		if r.Schema != "serinus/receipt/2" || r.Note == "" || len(r.NoteKeys) == 0 {
			t.Fatalf("unexpected receipt: %+v", r)
		}
		if err := VerifyReceipt(key.Public(), r); err != nil {
			t.Fatalf("receipt %d: %v", i, err)
		}
	}
	cp, err := l.Checkpoint()
	if err != nil {
		t.Fatal(err)
	}
	if cp.Size != 3 || cp.NoteHash == "" {
		t.Fatalf("unexpected checkpoint: %+v", cp)
	}
	// C2SP tile read path is available to the API.
	if _, err := l.ReadTile(ctx, 0, 0, 3); err != nil {
		t.Fatalf("read tile: %v", err)
	}
}
