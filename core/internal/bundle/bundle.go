// Package bundle defines the transport object for a signed Serinus statement.
package bundle

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/mig5/serinus/core/internal/hybrid"
	"github.com/mig5/serinus/core/internal/jcs"
	"github.com/mig5/serinus/core/internal/logstore"
	"github.com/mig5/serinus/core/internal/pow"
	"github.com/mig5/serinus/core/internal/statement"
)

const Schema = "serinus/bundle/1"

type Bundle struct {
	Schema     string              `json:"schema"`
	Statement  statement.Statement `json:"statement"`
	Root       *hybrid.Public      `json:"root,omitempty"`
	KeyChain   []hybrid.KeyCert    `json:"key_chain"`
	Signatures []hybrid.Signature  `json:"signatures"`
	Receipt    *logstore.Receipt   `json:"receipt,omitempty"`
	Log        *hybrid.Public      `json:"log,omitempty"`
	Pow        *pow.Proof          `json:"pow,omitempty"`
}

func Decode(data []byte) (Bundle, error) {
	if _, err := jcs.Parse(data); err != nil {
		return Bundle{}, err
	}
	var b Bundle
	if err := json.Unmarshal(data, &b); err != nil {
		return Bundle{}, err
	}
	if err := b.Validate(); err != nil {
		return Bundle{}, err
	}
	return b, nil
}

func (b Bundle) Validate() error {
	if b.Schema != Schema {
		return fmt.Errorf("bundle schema must be %q", Schema)
	}
	if err := b.Statement.Validate(); err != nil {
		return err
	}
	if len(b.KeyChain) == 0 {
		return fmt.Errorf("key_chain is required")
	}
	last := b.KeyChain[len(b.KeyChain)-1]
	if last.KeyID != b.Statement.Key.ID {
		return fmt.Errorf("key_chain does not end at statement key")
	}
	if last.RootFP != b.Statement.Org.RootFP {
		return fmt.Errorf("key_chain root does not match statement root")
	}
	if len(b.Signatures) < 2 {
		return fmt.Errorf("both Ed25519 and ML-DSA signatures are required")
	}
	return nil
}

func (b Bundle) Canonical() ([]byte, error) { return jcs.Marshal(b) }

func (b Bundle) Hash() (string, error) {
	raw, err := b.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("sha256:%x", sum), nil
}

// Verify checks the statement signature, key chain and optional log receipt.
// root is the pinned root public key. logPub is the pinned log public key.
func (b Bundle) Verify(root hybrid.Public, logPub *hybrid.Public) error {
	if err := b.Validate(); err != nil {
		return err
	}
	rootFP, err := root.KeyID()
	if err != nil {
		return err
	}
	if rootFP != b.Statement.Org.RootFP {
		return fmt.Errorf("root fingerprint does not match statement")
	}
	if err := hybrid.VerifyKeyCert(rootFP, root, b.KeyChain[len(b.KeyChain)-1]); err != nil {
		return fmt.Errorf("key certificate: %w", err)
	}
	epoch, err := hybrid.PublicFromCert(b.KeyChain[len(b.KeyChain)-1])
	if err != nil {
		return err
	}
	if err := statement.VerifySignature(epoch, b.Statement, b.Signatures); err != nil {
		return fmt.Errorf("statement signature: %w", err)
	}
	if b.Receipt == nil {
		if logPub != nil {
			return fmt.Errorf("bundle has no log receipt")
		}
	} else {
		if logPub == nil {
			return fmt.Errorf("receipt present but no log key pinned")
		}
		if b.Receipt.StatementHash != mustHash(b.Statement) {
			return fmt.Errorf("receipt statement hash mismatch")
		}
		if err := logstore.VerifyReceipt(*logPub, *b.Receipt); err != nil {
			return fmt.Errorf("log receipt: %w", err)
		}
	}
	return nil
}

func mustHash(s statement.Statement) string {
	h, _ := s.Hash()
	return h
}

// VerifyEpoch verifies the statement signature and certificate consistency
// without requiring a pinned root. A log uses this to reject malformed
// submissions; an indexer must still pin root_fp via DNS/.well-known.
func (b Bundle) VerifyEpoch() error {
	if err := b.Validate(); err != nil {
		return err
	}
	last := b.KeyChain[len(b.KeyChain)-1]
	epoch, err := hybrid.PublicFromCert(last)
	if err != nil {
		return err
	}
	epochID, err := epoch.KeyID()
	if err != nil {
		return err
	}
	if epochID != b.Statement.Key.ID {
		return fmt.Errorf("epoch key id mismatch")
	}
	if b.Root == nil {
		return fmt.Errorf("bundle root is required to verify the key certificate")
	}
	rootID, err := b.Root.KeyID()
	if err != nil {
		return err
	}
	if rootID != b.Statement.Org.RootFP {
		return fmt.Errorf("bundle root does not match statement root")
	}
	if err := hybrid.VerifyKeyCert(rootID, *b.Root, last); err != nil {
		return fmt.Errorf("key certificate: %w", err)
	}
	return statement.VerifySignature(epoch, b.Statement, b.Signatures)
}
