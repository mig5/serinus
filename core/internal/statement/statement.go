// Package statement defines the Serinus canary statement and its verification.
package statement

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/mig5/serinus/core/internal/hybrid"
	"github.com/mig5/serinus/core/internal/jcs"
)

const (
	Schema        = "serinus/statement/1"
	HashAlgorithm = "sha-256"
)

var hashPattern = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)

type Org struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Domain       string `json:"domain"`
	Jurisdiction string `json:"jurisdiction,omitempty"`
	RootFP       string `json:"root_fp"`
}

type KeyRef struct {
	ID    string `json:"id"`
	Role  string `json:"role"`
	Epoch uint64 `json:"epoch"`
	Prev  string `json:"prev,omitempty"`
}

type Cadence struct {
	PeriodSeconds int64  `json:"period_seconds"`
	Deadline      string `json:"deadline"`
	GraceSeconds  int64  `json:"grace_seconds"`
}

type Drand struct {
	Chain      string `json:"chain"`
	Round      uint64 `json:"round"`
	Randomness string `json:"randomness"`
	Signature  string `json:"signature"`
}

type BitcoinAnchor struct {
	Height int64  `json:"height"`
	Hash   string `json:"hash"`
	Source string `json:"source"`
}

type News struct {
	Source    string `json:"source"`
	URL       string `json:"url"`
	Headline  string `json:"headline"`
	Hash      string `json:"hash"`
	FetchedAt string `json:"fetched_at"`
}

type Freshness struct {
	Drand     Drand           `json:"drand"`
	Bitcoin   []BitcoinAnchor `json:"bitcoin,omitempty"`
	News      []News          `json:"news,omitempty"`
	Challenge string          `json:"challenge"`
}

type SOS struct {
	Trustee    string `json:"trustee"`
	Ciphertext string `json:"ciphertext"`
}

type Coercion struct {
	PolicyHash string              `json:"policy_hash"`
	DuressKey  string              `json:"duress_key,omitempty"`
	Trustees   []hybrid.TrusteeKey `json:"trustees,omitempty"`
	SOS        []SOS               `json:"sos,omitempty"`
}

type UI struct {
	WebcatManifestHash   string `json:"webcat_manifest_hash,omitempty"`
	WebcatVersion        string `json:"webcat_version,omitempty"`
	WebcatEnrollmentHash string `json:"webcat_enrollment_hash,omitempty"`
	DistHash             string `json:"dist_hash,omitempty"`
	DistCID              string `json:"dist_cid,omitempty"`
}

type Statement struct {
	Schema        string         `json:"schema"`
	HashAlgorithm string         `json:"hash_algorithm"`
	Org           Org            `json:"org"`
	Key           KeyRef         `json:"key"`
	Sequence      uint64         `json:"sequence"`
	Previous      *string        `json:"previous"`
	IssuedAt      string         `json:"issued_at"`
	Cadence       Cadence        `json:"cadence"`
	State         string         `json:"state"`
	Assertions    map[string]any `json:"assertions"`
	Notes         string         `json:"notes,omitempty"`
	Freshness     Freshness      `json:"freshness"`
	Coercion      Coercion       `json:"coercion"`
	UI            *UI            `json:"ui,omitempty"`
}

func Decode(data []byte) (Statement, error) {
	if _, err := jcs.Parse(data); err != nil {
		return Statement{}, err
	}
	var s Statement
	if err := json.Unmarshal(data, &s); err != nil {
		return Statement{}, err
	}
	if err := s.Validate(); err != nil {
		return Statement{}, err
	}
	return s, nil
}

func (s Statement) Canonical() ([]byte, error) { return jcs.Marshal(s) }

func (s Statement) Hash() (string, error) {
	raw, err := s.Canonical()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return fmt.Sprintf("sha256:%x", sum), nil
}

func (s Statement) Sign(k *hybrid.Key) ([]hybrid.Signature, error) {
	raw, err := s.Canonical()
	if err != nil {
		return nil, err
	}
	return hybrid.Sign(k, hybrid.StatementDomain, raw)
}

func (s Statement) Validate() error {
	if s.Schema != Schema {
		return fmt.Errorf("schema must be %q", Schema)
	}
	if s.HashAlgorithm != HashAlgorithm {
		return fmt.Errorf("hash_algorithm must be %q", HashAlgorithm)
	}
	if s.Org.ID == "" || s.Org.Name == "" || s.Org.Domain == "" {
		return fmt.Errorf("org id, name and domain are required")
	}
	if !hashPattern.MatchString(s.Org.RootFP) {
		return fmt.Errorf("org.root_fp must be sha256:<64 hex>")
	}
	if !hashPattern.MatchString(s.Key.ID) {
		return fmt.Errorf("key.id must be sha256:<64 hex>")
	}
	if s.Key.Role != "epoch" {
		return fmt.Errorf("key.role must be epoch")
	}
	if s.Sequence == 0 {
		return fmt.Errorf("sequence must be at least 1")
	}
	if s.Sequence == 1 && s.Previous != nil {
		return fmt.Errorf("sequence 1 must have a null previous")
	}
	if s.Sequence > 1 && (s.Previous == nil || !hashPattern.MatchString(*s.Previous)) {
		return fmt.Errorf("sequence > 1 requires a previous statement hash")
	}
	issued, err := time.Parse(time.RFC3339Nano, s.IssuedAt)
	if err != nil {
		return fmt.Errorf("issued_at: %w", err)
	}
	if s.Cadence.PeriodSeconds <= 0 || s.Cadence.GraceSeconds < 0 {
		return fmt.Errorf("cadence period must be positive and grace non-negative")
	}
	deadline, err := time.Parse(time.RFC3339Nano, s.Cadence.Deadline)
	if err != nil {
		return fmt.Errorf("cadence.deadline: %w", err)
	}
	if !deadline.After(issued) {
		return fmt.Errorf("cadence.deadline must be after issued_at")
	}
	switch s.State {
	case "normal", "degraded", "duress", "retired":
	default:
		return fmt.Errorf("unknown state %q", s.State)
	}
	if len(s.Assertions) == 0 {
		return fmt.Errorf("assertions are required")
	}
	for k, v := range s.Assertions {
		if isCoreAssertion(k) {
			if _, ok := v.(bool); !ok {
				return fmt.Errorf("assertion %s must be boolean", k)
			}
		} else if !strings.ContainsAny(k, ".:") {
			return fmt.Errorf("assertion %q must be a core or namespaced key", k)
		}
	}
	if s.Freshness.Drand.Chain == "" || s.Freshness.Drand.Round == 0 ||
		s.Freshness.Drand.Randomness == "" || s.Freshness.Drand.Signature == "" {
		return fmt.Errorf("freshness.drand is required")
	}
	if len(s.Freshness.Bitcoin) > 0 && len(s.Freshness.Bitcoin) < 2 {
		return fmt.Errorf("bitcoin anchor requires at least two independent sources")
	}
	wantChallenge := ComputeChallenge(s.Previous, s.Freshness.Drand.Randomness, firstBitcoinHash(s.Freshness.Bitcoin), s.IssuedAt)
	if s.Freshness.Challenge != wantChallenge {
		return fmt.Errorf("freshness.challenge mismatch")
	}
	if s.Coercion.PolicyHash != "" && !hashPattern.MatchString(s.Coercion.PolicyHash) {
		return fmt.Errorf("coercion.policy_hash must be sha256:<64 hex>")
	}
	if s.Coercion.DuressKey != "" && !hashPattern.MatchString(s.Coercion.DuressKey) {
		return fmt.Errorf("coercion.duress_key must be sha256:<64 hex>")
	}
	if s.State == "duress" && s.Coercion.DuressKey == "" {
		return fmt.Errorf("duress state requires a duress key")
	}
	if s.UI != nil {
		for name, v := range map[string]string{
			"ui.webcat_manifest_hash":   s.UI.WebcatManifestHash,
			"ui.webcat_enrollment_hash": s.UI.WebcatEnrollmentHash,
			"ui.dist_hash":              s.UI.DistHash,
		} {
			if v != "" && !hashPattern.MatchString(v) {
				return fmt.Errorf("%s must be sha256:<64 hex>", name)
			}
		}
	}
	return nil
}

func isCoreAssertion(k string) bool {
	switch k {
	case "no_secret_order", "no_key_disclosure", "no_backdoor":
		return true
	}
	return false
}

func firstBitcoinHash(b []BitcoinAnchor) string {
	if len(b) == 0 {
		return ""
	}
	return b[0].Hash
}

func ComputeChallenge(previous *string, drandRandomness, bitcoinHash, issuedAt string) string {
	prev := ""
	if previous != nil {
		prev = *previous
	}
	sum := sha256.Sum256([]byte("serinus/v1/challenge\x00" + prev + drandRandomness + bitcoinHash + issuedAt))
	return fmt.Sprintf("%x", sum)
}

func VerifySignature(pub hybrid.Public, s Statement, sigs []hybrid.Signature) error {
	raw, err := s.Canonical()
	if err != nil {
		return err
	}
	return hybrid.Verify(pub, hybrid.StatementDomain, raw, sigs)
}

func (s Statement) Deadline() (time.Time, error) {
	return time.Parse(time.RFC3339Nano, s.Cadence.Deadline)
}

func (s Statement) Issued() (time.Time, error) {
	return time.Parse(time.RFC3339Nano, s.IssuedAt)
}
