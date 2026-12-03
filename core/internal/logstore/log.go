// Package logstore implements the compact append-only reference log used by
// Serinus v0. The Merkle hashing follows RFC 6962; checkpoints are Serinus
// hybrid-signed JSON objects. A Tessera/C2SP adapter is the next milestone.
package logstore

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	formatslog "github.com/transparency-dev/formats/log"
	formatsnote "github.com/transparency-dev/formats/note"
	"github.com/transparency-dev/merkle/proof"
	"github.com/transparency-dev/merkle/rfc6962"

	"github.com/mig5/serinus/core/internal/hybrid"
	"github.com/mig5/serinus/core/internal/jcs"
)

const (
	Schema     = "serinus/log-entry/1"
	Checkpoint = "serinus/checkpoint/1"
)

type Entry struct {
	Schema        string `json:"schema"`
	Index         uint64 `json:"index"`
	StatementHash string `json:"statement_hash"`
	BundleHash    string `json:"bundle_hash"`
	ReceivedAt    string `json:"received_at"`
}

type CheckpointDoc struct {
	Schema     string             `json:"schema"`
	Origin     string             `json:"origin"`
	Size       uint64             `json:"size"`
	RootHash   string             `json:"root_hash"`
	Timestamp  string             `json:"timestamp"`
	NoteHash   string             `json:"note_hash,omitempty"`
	Signatures []hybrid.Signature `json:"signatures,omitempty"`
}

type Receipt struct {
	Schema        string        `json:"schema"`
	LogID         string        `json:"log_id"`
	Index         uint64        `json:"index"`
	Size          uint64        `json:"size"`
	StatementHash string        `json:"statement_hash"`
	RootHash      string        `json:"root_hash"`
	Proof         []string      `json:"proof"`
	Checkpoint    CheckpointDoc `json:"checkpoint"`
	Note          string        `json:"note,omitempty"`      // C2SP tlog checkpoint note
	NoteKeys      []string      `json:"note_keys,omitempty"` // C2SP verifier keys
}

// Log is the append-only interface implemented by the reference log and the
// Tessera-backed production log.
type Log interface {
	Append(statementHash, bundleHash string) (Receipt, error)
	Get(statementHash string) (Entry, bool)
	Entries() []Entry
	Checkpoint() (CheckpointDoc, error)
}

// TileReader is implemented by logs that expose C2SP tlog-tiles resources.
type TileReader interface {
	ReadTile(ctx context.Context, level, index uint64, p uint8) ([]byte, error)
	ReadEntryBundle(ctx context.Context, index uint64, p uint8) ([]byte, error)
	ReadCheckpoint(ctx context.Context) ([]byte, error)
}

type ReferenceLog struct {
	mu      sync.RWMutex
	dir     string
	lock    *os.File
	origin  string
	key     *hybrid.Key
	entries []Entry
	levels  [][][]byte
	hasher  *rfc6962.Hasher
}

func Open(dir, origin string, key *hybrid.Key) (*ReferenceLog, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	lockPath := filepath.Join(dir, "entries.lock")
	lock, err := os.OpenFile(lockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		lock.Close()
		return nil, fmt.Errorf("log directory already in use: %w", err)
	}
	marker := filepath.Join(dir, ".initialized")
	if _, err := os.Stat(filepath.Join(dir, "entries.jsonl")); os.IsNotExist(err) {
		if _, merr := os.Stat(marker); merr == nil {
			lock.Close()
			return nil, fmt.Errorf("log entries are missing but the log was already initialized")
		}
	}
	l := &ReferenceLog{dir: dir, origin: origin, key: key, lock: lock, hasher: rfc6962.DefaultHasher}
	if err := l.load(); err != nil {
		lock.Close()
		return nil, err
	}
	_ = os.WriteFile(marker, []byte("1\n"), 0o600)
	return l, nil
}

func (l *ReferenceLog) load() error {
	l.entries = nil
	f, err := os.Open(filepath.Join(l.dir, "entries.jsonl"))
	if err != nil {
		if os.IsNotExist(err) {
			l.rebuild()
			return nil
		}
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var e Entry
		if err := json.Unmarshal(sc.Bytes(), &e); err != nil {
			return fmt.Errorf("read log entry: %w", err)
		}
		if e.Index != uint64(len(l.entries)) {
			return fmt.Errorf("log entry index %d out of order", e.Index)
		}
		l.entries = append(l.entries, e)
	}
	if err := sc.Err(); err != nil {
		return err
	}
	l.rebuild()
	return nil
}

func (l *ReferenceLog) rebuild() {
	l.levels = nil
	if len(l.entries) == 0 {
		return
	}
	level := make([][]byte, len(l.entries))
	for i, e := range l.entries {
		level[i] = l.hasher.HashLeaf([]byte(e.StatementHash))
	}
	l.levels = append(l.levels, level)
	for len(level) > 1 {
		next := make([][]byte, 0, (len(level)+1)/2)
		for i := 0; i < len(level); i += 2 {
			if i+1 >= len(level) {
				next = append(next, level[i])
			} else {
				next = append(next, l.hasher.HashChildren(level[i], level[i+1]))
			}
		}
		l.levels = append(l.levels, next)
		level = next
	}
}

func (l *ReferenceLog) Root() []byte {
	if len(l.levels) == 0 {
		return l.hasher.EmptyRoot()
	}
	return l.levels[len(l.levels)-1][0]
}

func (l *ReferenceLog) Size() uint64 { return uint64(len(l.entries)) }

func (l *ReferenceLog) Append(statementHash, bundleHash string) (Receipt, error) {
	if statementHash == "" || bundleHash == "" {
		return Receipt{}, fmt.Errorf("statement and bundle hashes are required")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	for _, e := range l.entries {
		if e.StatementHash == statementHash {
			return l.receiptLocked(e.Index)
		}
	}
	e := Entry{Schema: Schema, Index: uint64(len(l.entries)), StatementHash: statementHash,
		BundleHash: bundleHash, ReceivedAt: time.Now().UTC().Format(time.RFC3339Nano)}
	f, err := os.OpenFile(filepath.Join(l.dir, "entries.jsonl"), os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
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
	l.entries = append(l.entries, e)
	l.rebuild()
	return l.receiptLocked(e.Index)
}

func (l *ReferenceLog) Get(statementHash string) (Entry, bool) {
	l.mu.RLock()
	defer l.mu.RUnlock()
	for _, e := range l.entries {
		if e.StatementHash == statementHash {
			return e, true
		}
	}
	return Entry{}, false
}

func (l *ReferenceLog) Entries() []Entry {
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]Entry, len(l.entries))
	copy(out, l.entries)
	return out
}

func (l *ReferenceLog) inclusion(index uint64) ([][]byte, error) {
	size := l.Size()
	if index >= size {
		return nil, fmt.Errorf("index %d outside log size %d", index, size)
	}
	nodes, err := proof.Inclusion(index, size)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(nodes.IDs))
	for _, id := range nodes.IDs {
		if int(id.Level) >= len(l.levels) || id.Index >= uint64(len(l.levels[id.Level])) {
			return nil, fmt.Errorf("missing node %v", id)
		}
		out = append(out, l.levels[id.Level][id.Index])
	}
	return out, nil
}

func (l *ReferenceLog) receiptLocked(index uint64) (Receipt, error) {
	p, err := l.inclusion(index)
	if err != nil {
		return Receipt{}, err
	}
	root := l.Root()
	cp, err := l.checkpointLocked(root, l.Size())
	if err != nil {
		return Receipt{}, err
	}
	proofB64 := make([]string, len(p))
	for i := range p {
		proofB64[i] = hybrid.B64(p[i])
	}
	return Receipt{
		Schema: "serinus/receipt/1", LogID: l.origin, Index: index, Size: l.Size(),
		StatementHash: l.entries[index].StatementHash,
		RootHash:      hybrid.B64(root), Proof: proofB64, Checkpoint: cp,
	}, nil
}

func (l *ReferenceLog) checkpointLocked(root []byte, size uint64) (CheckpointDoc, error) {
	return signCheckpoint(l.key, l.origin, root, size, "", time.Now().UTC())
}

func signCheckpoint(key *hybrid.Key, origin string, root []byte, size uint64, noteHash string, ts time.Time) (CheckpointDoc, error) {
	cp := CheckpointDoc{Schema: Checkpoint, Origin: origin, Size: size,
		RootHash: hybrid.B64(root), Timestamp: ts.Format(time.RFC3339Nano), NoteHash: noteHash}
	payload := map[string]any{
		"schema": cp.Schema, "origin": cp.Origin, "size": cp.Size,
		"root_hash": cp.RootHash, "timestamp": cp.Timestamp,
	}
	if noteHash != "" {
		payload["note_hash"] = noteHash
	}
	raw, err := jcs.Marshal(payload)
	if err != nil {
		return CheckpointDoc{}, err
	}
	cp.Signatures, err = hybrid.Sign(key, hybrid.LogDomain, raw)
	return cp, err
}

func (l *ReferenceLog) Checkpoint() (CheckpointDoc, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.checkpointLocked(l.Root(), l.Size())
}

func VerifyReceipt(logPub hybrid.Public, r Receipt) error {
	hasher := rfc6962.DefaultHasher
	proofHashes := make([][]byte, len(r.Proof))
	for i := range r.Proof {
		b, err := hybrid.UnB64(r.Proof[i])
		if err != nil {
			return fmt.Errorf("proof hash: %w", err)
		}
		proofHashes[i] = b
	}
	root, err := hybrid.UnB64(r.RootHash)
	if err != nil {
		return err
	}
	leafHash := hasher.HashLeaf([]byte(r.StatementHash))
	if err := proof.VerifyInclusion(hasher, r.Index, r.Size, leafHash, proofHashes, root); err != nil {
		return fmt.Errorf("inclusion proof: %w", err)
	}
	if r.Index >= r.Size {
		return fmt.Errorf("receipt index %d outside size %d", r.Index, r.Size)
	}
	cpRoot, err := hybrid.UnB64(r.Checkpoint.RootHash)
	if err != nil {
		return err
	}
	if r.Checkpoint.Size != r.Size || !bytes.Equal(cpRoot, root) {
		return fmt.Errorf("receipt inclusion tree does not match signed checkpoint")
	}
	if r.Checkpoint.Origin != r.LogID {
		return fmt.Errorf("checkpoint origin %q does not match receipt log %q", r.Checkpoint.Origin, r.LogID)
	}
	if r.Note != "" {
		if err := verifyC2SPNote(r); err != nil {
			return err
		}
		sum := sha256.Sum256([]byte(r.Note))
		if r.Checkpoint.NoteHash != fmt.Sprintf("%x", sum) {
			return fmt.Errorf("checkpoint does not bind the C2SP note")
		}
	}
	return verifyHybridCheckpoint(logPub, r.Checkpoint)
}

func verifyHybridCheckpoint(logPub hybrid.Public, cp CheckpointDoc) error {
	payload := map[string]any{
		"schema": cp.Schema, "origin": cp.Origin, "size": cp.Size,
		"root_hash": cp.RootHash, "timestamp": cp.Timestamp,
	}
	if cp.NoteHash != "" {
		payload["note_hash"] = cp.NoteHash
	}
	raw, err := jcs.Marshal(payload)
	if err != nil {
		return err
	}
	return hybrid.Verify(logPub, hybrid.LogDomain, raw, cp.Signatures)
}

func verifyC2SPNote(r Receipt) error {
	if len(r.NoteKeys) == 0 {
		return fmt.Errorf("receipt has a C2SP note but no verifier keys")
	}
	for _, vk := range r.NoteKeys {
		v, err := formatsnote.NewVerifier(vk)
		if err != nil {
			return fmt.Errorf("note verifier: %w", err)
		}
		cp, _, _, err := formatslog.ParseCheckpoint([]byte(r.Note), r.LogID, v)
		if err != nil {
			return fmt.Errorf("C2SP checkpoint: %w", err)
		}
		if cp.Size != r.Size {
			return fmt.Errorf("C2SP checkpoint size %d does not match receipt size %d", cp.Size, r.Size)
		}
		root, err := hybrid.UnB64(r.RootHash)
		if err != nil {
			return err
		}
		if !bytes.Equal(cp.Hash, root) {
			return fmt.Errorf("C2SP checkpoint root does not match receipt root")
		}
	}
	return nil
}

func BundleHash(bundle any) (string, error) {
	raw, err := jcs.Marshal(bundle)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("sha256:%x", sum), nil
}
