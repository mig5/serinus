package logstore

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"

	formatslog "github.com/transparency-dev/formats/log"
	formatsnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/tessera"
	tesseraapi "github.com/transparency-dev/tessera/api"
	"github.com/transparency-dev/tessera/client"
	"github.com/transparency-dev/tessera/storage/posix"
	sumdbnote "golang.org/x/mod/sumdb/note"

	"github.com/mig5/serinus/core/internal/hybrid"
)

// TesseraLog is the production ledger: Tessera POSIX storage, C2SP
// tlog-tiles/checkpoints, and a Serinus hybrid-signed envelope over each
// published checkpoint.
type TesseraLog struct {
	mu       sync.RWMutex
	ctx      context.Context
	origin   string
	key      *hybrid.Key
	appender *tessera.Appender
	shutdown func(context.Context) error
	reader   tessera.LogReader
	awaiter  *tessera.PublicationAwaiter
	verifier sumdbnote.Verifier
	noteVKey string
	entries  []Entry
	sidecar  string
}

func GenerateNoteKey(path, origin string) (string, error) {
	skey, vkey, err := sumdbnote.GenerateKey(rand.Reader, origin)
	if err != nil {
		return "", err
	}
	if err := os.WriteFile(path, []byte(skey+"\n"), 0o600); err != nil {
		return "", err
	}
	if err := os.WriteFile(path+".vkey", []byte(vkey+"\n"), 0o644); err != nil {
		return "", err
	}
	return vkey, nil
}

func OpenTessera(ctx context.Context, dir, sidecarDir, origin, noteKeyPath string, key *hybrid.Key) (*TesseraLog, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(sidecarDir, 0o755); err != nil {
		return nil, err
	}
	skeyRaw, err := os.ReadFile(noteKeyPath)
	if err != nil {
		return nil, fmt.Errorf("read note key: %w", err)
	}
	vkeyRaw, err := os.ReadFile(noteKeyPath + ".vkey")
	if err != nil {
		return nil, fmt.Errorf("read note verifier key: %w", err)
	}
	skey := string(bytesTrimSpace(skeyRaw))
	vkey := string(bytesTrimSpace(vkeyRaw))
	signer, err := sumdbnote.NewSigner(skey)
	if err != nil {
		return nil, fmt.Errorf("note signer: %w", err)
	}
	verifier, err := formatsnote.NewVerifier(vkey)
	if err != nil {
		return nil, fmt.Errorf("note verifier: %w", err)
	}
	driver, err := posix.New(ctx, posix.Config{Path: dir})
	if err != nil {
		return nil, err
	}
	opts := tessera.NewAppendOptions().
		WithCheckpointSigner(signer).
		WithBatching(1, 100*time.Millisecond).
		WithCheckpointInterval(1 * time.Second).
		WithCheckpointRepublishInterval(time.Minute)
	appender, shutdown, reader, err := tessera.NewAppender(ctx, driver, opts)
	if err != nil {
		return nil, err
	}
	t := &TesseraLog{
		ctx: ctx, origin: origin, key: key, appender: appender, shutdown: shutdown,
		reader: reader, awaiter: tessera.NewPublicationAwaiter(ctx, reader.ReadCheckpoint, 100*time.Millisecond),
		verifier: verifier, noteVKey: vkey, sidecar: filepath.Join(sidecarDir, "entries.jsonl"),
	}
	if err := t.load(); err != nil {
		return nil, err
	}
	return t, nil
}

func bytesTrimSpace(b []byte) []byte {
	for len(b) > 0 && (b[0] == ' ' || b[0] == '\n' || b[0] == '\r' || b[0] == '\t') {
		b = b[1:]
	}
	for len(b) > 0 {
		c := b[len(b)-1]
		if c != ' ' && c != '\n' && c != '\r' && c != '\t' {
			break
		}
		b = b[:len(b)-1]
	}
	return b
}

func (t *TesseraLog) load() error {
	f, err := os.Open(t.sidecar)
	if err != nil {
		if !os.IsNotExist(err) {
			return err
		}
	} else {
		defer f.Close()
		sc := bufio.NewScanner(f)
		for sc.Scan() {
			var e Entry
			if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
				return err
			}
			if e.Index != uint64(len(t.entries)) {
				return fmt.Errorf("sidecar index %d out of order", e.Index)
			}
			t.entries = append(t.entries, e)
		}
		if err := sc.Err(); err != nil {
			return err
		}
	}
	noteBytes, err := t.reader.ReadCheckpoint(t.ctx)
	if err != nil {
		if len(t.entries) == 0 {
			return nil
		}
		return fmt.Errorf("read Tessera checkpoint: %w", err)
	}
	if cp, _, _, perr := formatslog.ParseCheckpoint(noteBytes, t.origin, t.verifier); perr == nil {
		if cp.Size < uint64(len(t.entries)) {
			return fmt.Errorf("sidecar has %d entries but Tessera log size is only %d", len(t.entries), cp.Size)
		}
		if cp.Size > uint64(len(t.entries)) {
			f, ferr := os.OpenFile(t.sidecar, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
			if ferr != nil {
				return ferr
			}
			defer f.Close()
			for i := uint64(len(t.entries)); i < cp.Size; i++ {
				bundleIndex := i / 256
				p := uint8(0)
				if bundleIndex == (cp.Size-1)/256 {
					p = uint8(cp.Size - bundleIndex*256)
				}
				raw, rerr := t.reader.ReadEntryBundle(t.ctx, bundleIndex, p)
				if rerr != nil {
					return fmt.Errorf("reconcile sidecar at %d: %w", i, rerr)
				}
				var eb tesseraapi.EntryBundle
				if uerr := eb.UnmarshalText(raw); uerr != nil {
					return fmt.Errorf("reconcile sidecar at %d: %w", i, uerr)
				}
				offset := i - bundleIndex*256
				if offset >= uint64(len(eb.Entries)) {
					return fmt.Errorf("reconcile sidecar at %d: entry missing from bundle", i)
				}
				e := Entry{Schema: Schema, Index: i, StatementHash: string(eb.Entries[offset]), ReceivedAt: time.Now().UTC().Format(time.RFC3339Nano)}
				line, _ := json.Marshal(e)
				if _, werr := f.Write(append(line, '\n')); werr != nil {
					return werr
				}
				t.entries = append(t.entries, e)
			}
			if serr := f.Sync(); serr != nil {
				return serr
			}
		}
	}
	return nil
}

func (t *TesseraLog) Close(ctx context.Context) error {
	if t.shutdown == nil {
		return nil
	}
	return t.shutdown(ctx)
}

func (t *TesseraLog) Append(statementHash, bundleHash string) (Receipt, error) {
	if statementHash == "" || bundleHash == "" {
		return Receipt{}, fmt.Errorf("statement and bundle hashes are required")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, e := range t.entries {
		if e.StatementHash == statementHash {
			return t.receiptLocked(e.Index)
		}
	}
	idx, noteBytes, err := t.awaiter.Await(t.ctx, t.appender.Add(t.ctx, tessera.NewEntry([]byte(statementHash))))
	if err != nil {
		return Receipt{}, err
	}
	cp, _, _, err := formatslog.ParseCheckpoint(noteBytes, t.origin, t.verifier)
	if err != nil {
		return Receipt{}, fmt.Errorf("parse Tessera checkpoint: %w", err)
	}
	e := Entry{Schema: Schema, Index: idx.Index, StatementHash: statementHash,
		BundleHash: bundleHash, ReceivedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	f, err := os.OpenFile(t.sidecar, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return Receipt{}, err
	}
	raw, _ := json.Marshal(e)
	if _, err := f.Write(append(raw, '\n')); err != nil {
		f.Close()
		return Receipt{}, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return Receipt{}, err
	}
	if err := f.Close(); err != nil {
		return Receipt{}, err
	}
	t.entries = append(t.entries, e)
	if idx.Index >= cp.Size {
		return Receipt{}, fmt.Errorf("Tessera index %d not committed by checkpoint size %d", idx.Index, cp.Size)
	}
	return t.receiptFor(idx.Index, cp, noteBytes)
}

func (t *TesseraLog) receiptLocked(index uint64) (Receipt, error) {
	noteBytes, err := t.reader.ReadCheckpoint(t.ctx)
	if err != nil {
		return Receipt{}, err
	}
	cp, _, _, err := formatslog.ParseCheckpoint(noteBytes, t.origin, t.verifier)
	if err != nil {
		return Receipt{}, err
	}
	return t.receiptFor(index, cp, noteBytes)
}

func (t *TesseraLog) receiptFor(index uint64, cp *formatslog.Checkpoint, noteBytes []byte) (Receipt, error) {
	pb, err := client.NewProofBuilder(t.ctx, cp.Size, t.reader.ReadTile)
	if err != nil {
		return Receipt{}, err
	}
	proofHashes, err := pb.InclusionProof(t.ctx, index)
	if err != nil {
		return Receipt{}, err
	}
	proofB64 := make([]string, len(proofHashes))
	for i := range proofHashes {
		proofB64[i] = hybrid.B64(proofHashes[i])
	}
	sum := sha256.Sum256(noteBytes)
	cpDoc, err := signCheckpoint(t.key, t.origin, cp.Hash, cp.Size, fmt.Sprintf("%x", sum), time.Now().UTC())
	if err != nil {
		return Receipt{}, err
	}
	return Receipt{
		Schema: "serinus/receipt/2", LogID: t.origin, Index: index, Size: cp.Size,
		StatementHash: t.entries[index].StatementHash, RootHash: hybrid.B64(cp.Hash),
		Proof: proofB64, Checkpoint: cpDoc, Note: string(noteBytes), NoteKeys: []string{t.noteVKey},
	}, nil
}

func (t *TesseraLog) Get(statementHash string) (Entry, bool) {
	t.mu.RLock()
	defer t.mu.RUnlock()
	for _, e := range t.entries {
		if e.StatementHash == statementHash {
			return e, true
		}
	}
	return Entry{}, false
}

func (t *TesseraLog) Entries() []Entry {
	t.mu.RLock()
	defer t.mu.RUnlock()
	out := make([]Entry, len(t.entries))
	copy(out, t.entries)
	return out
}

func (t *TesseraLog) Checkpoint() (CheckpointDoc, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	noteBytes, err := t.reader.ReadCheckpoint(t.ctx)
	if err != nil {
		return CheckpointDoc{}, err
	}
	cp, _, _, err := formatslog.ParseCheckpoint(noteBytes, t.origin, t.verifier)
	if err != nil {
		return CheckpointDoc{}, err
	}
	sum := sha256.Sum256(noteBytes)
	return signCheckpoint(t.key, t.origin, cp.Hash, cp.Size, fmt.Sprintf("%x", sum), time.Now().UTC())
}

func (t *TesseraLog) ReadCheckpoint(ctx context.Context) ([]byte, error) {
	return t.reader.ReadCheckpoint(ctx)
}

func (t *TesseraLog) ReadTile(ctx context.Context, level, index uint64, p uint8) ([]byte, error) {
	return t.reader.ReadTile(ctx, level, index, p)
}

func (t *TesseraLog) ReadEntryBundle(ctx context.Context, index uint64, p uint8) ([]byte, error) {
	return t.reader.ReadEntryBundle(ctx, index, p)
}
