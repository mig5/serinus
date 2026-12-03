package bundle

import (
	"testing"
	"time"

	"github.com/mig5/serinus/core/internal/hybrid"
	"github.com/mig5/serinus/core/internal/statement"
)

func fixture(t *testing.T) (Bundle, hybrid.Public) {
	t.Helper()
	root, err := hybrid.Generate("root", 0, hybrid.AlgMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := hybrid.Generate("epoch", 1, hybrid.AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := hybrid.SignKeyCert(root, epoch.Public(), "2026-01-01T00:00:00Z", "2030-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	random := "abcd"
	s := statement.Statement{
		Schema: statement.Schema, HashAlgorithm: statement.HashAlgorithm,
		Org:      statement.Org{ID: "example", Name: "Example", Domain: "example.org", RootFP: mustID(t, root.Public())},
		Key:      statement.KeyRef{ID: mustID(t, epoch.Public()), Role: "epoch", Epoch: 1},
		Sequence: 1, IssuedAt: now.Format(time.RFC3339Nano),
		Cadence: statement.Cadence{PeriodSeconds: 2592000, Deadline: now.Add(30 * 24 * time.Hour).Format(time.RFC3339Nano), GraceSeconds: 259200},
		State:   "normal", Assertions: map[string]any{"no_secret_order": true},
		Freshness: statement.Freshness{Drand: statement.Drand{Chain: "x", Round: 1, Randomness: random, Signature: "sig"},
			Bitcoin:   []statement.BitcoinAnchor{{Height: 1, Hash: "h", Source: "a"}, {Height: 1, Hash: "h", Source: "b"}},
			Challenge: statement.ComputeChallenge(nil, random, "h", now.Format(time.RFC3339Nano))},
	}
	sigs, err := s.Sign(epoch)
	if err != nil {
		t.Fatal(err)
	}
	return Bundle{Schema: Schema, Statement: s, Root: ptr(root.Public()), KeyChain: []hybrid.KeyCert{cert}, Signatures: sigs}, root.Public()
}

func ptr[T any](v T) *T { return &v }

func mustID(t *testing.T, p hybrid.Public) string {
	t.Helper()
	id, err := p.KeyID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestVerifyAndTamper(t *testing.T) {
	b, root := fixture(t)
	if err := b.Verify(root, nil); err != nil {
		t.Fatal(err)
	}
	if err := b.VerifyEpoch(); err != nil {
		t.Fatal(err)
	}
	b.Statement.Sequence = 2
	if err := b.Verify(root, nil); err == nil {
		t.Fatal("tampered statement accepted")
	}
}

func TestSingleSignatureRejected(t *testing.T) {
	b, root := fixture(t)
	b.Signatures = b.Signatures[:1]
	if err := b.Verify(root, nil); err == nil {
		t.Fatal("single signature accepted")
	}
}

func TestWrongRootRejected(t *testing.T) {
	b, _ := fixture(t)
	otherRoot, _ := hybrid.Generate("root", 0, hybrid.AlgMLDSA87)
	if err := b.Verify(otherRoot.Public(), nil); err == nil {
		t.Fatal("wrong root accepted")
	}
}

func TestVerifyEpochRequiresRoot(t *testing.T) {
	b, _ := fixture(t)
	b.Root = nil
	if err := b.VerifyEpoch(); err == nil {
		t.Fatal("rootless bundle accepted")
	}
}
