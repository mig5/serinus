// Package hybrid implements Serinus' post-quantum hybrid identity:
// Ed25519 + ML-DSA dual signatures, key certificates, and an
// MLKEM768-X25519 HPKE channel for private trustee messages.
package hybrid

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"filippo.io/age"

	"github.com/mig5/serinus/core/internal/jcs"
)

const (
	AlgEd25519 = "ed25519"
	AlgMLDSA44 = "ml-dsa-44"
	AlgMLDSA65 = "ml-dsa-65"
	AlgMLDSA87 = "ml-dsa-87"

	KeyCertDomain   = "serinus/v1/key-cert"
	StatementDomain = "serinus/v1/statement"
	LogDomain       = "serinus/v1/log-checkpoint"
)

type Key struct {
	Role        string
	Epoch       uint64
	Ed25519     ed25519.PrivateKey
	MLDSA       *mldsa.PrivateKey
	MLDSAParams string
}

type Public struct {
	Role        string
	Epoch       uint64
	Ed25519     ed25519.PublicKey
	MLDSA       *mldsa.PublicKey
	MLDSAParams string
}

type Signature struct {
	Alg string `json:"alg"`
	Key string `json:"key"`
	Sig string `json:"sig"`
}

func Params(name string) (mldsa.Parameters, error) {
	switch name {
	case AlgMLDSA44:
		return mldsa.MLDSA44(), nil
	case AlgMLDSA65:
		return mldsa.MLDSA65(), nil
	case AlgMLDSA87:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("unknown ML-DSA parameter set %q", name)
	}
}

func Generate(role string, epoch uint64, params string) (*Key, error) {
	p, err := Params(params)
	if err != nil {
		return nil, err
	}
	_, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	mlPriv, err := mldsa.GenerateKey(p)
	if err != nil {
		return nil, err
	}
	return &Key{Role: role, Epoch: epoch, Ed25519: edPriv, MLDSA: mlPriv, MLDSAParams: params}, nil
}

func (k *Key) Public() Public {
	return Public{
		Role:        k.Role,
		Epoch:       k.Epoch,
		Ed25519:     k.Ed25519.Public().(ed25519.PublicKey),
		MLDSA:       k.MLDSA.PublicKey(),
		MLDSAParams: k.MLDSAParams,
	}
}

func (p Public) KeyID() (string, error) {
	h, err := jcs.Hash(map[string]any{
		"role":          p.Role,
		"epoch":         p.Epoch,
		"ed25519_pub":   B64(p.Ed25519),
		"ml_dsa_pub":    B64(p.MLDSA.Bytes()),
		"ml_dsa_params": p.MLDSAParams,
	})
	if err != nil {
		return "", err
	}
	return "sha256:" + h, nil
}

func Sign(k *Key, domain string, message []byte) ([]Signature, error) {
	id, err := k.Public().KeyID()
	if err != nil {
		return nil, err
	}
	edMsg := append([]byte(domain+"\x00"), message...)
	edSig := ed25519.Sign(k.Ed25519, edMsg)
	mlSig, err := k.MLDSA.Sign(rand.Reader, message, &mldsa.Options{Context: domain})
	if err != nil {
		return nil, err
	}
	return []Signature{
		{Alg: AlgEd25519, Key: id, Sig: B64(edSig)},
		{Alg: k.MLDSAParams, Key: id, Sig: B64(mlSig)},
	}, nil
}

func Verify(pub Public, domain string, message []byte, sigs []Signature) error {
	id, err := pub.KeyID()
	if err != nil {
		return err
	}
	var edSig, mlSig []byte
	for _, s := range sigs {
		if s.Key != id {
			continue
		}
		raw, err := UnB64(s.Sig)
		if err != nil {
			return fmt.Errorf("signature %s: %w", s.Alg, err)
		}
		switch s.Alg {
		case AlgEd25519:
			edSig = raw
		case pub.MLDSAParams:
			mlSig = raw
		}
	}
	if edSig == nil || mlSig == nil {
		return fmt.Errorf("both ed25519 and %s signatures are required", pub.MLDSAParams)
	}
	edMsg := append([]byte(domain+"\x00"), message...)
	if !ed25519.Verify(pub.Ed25519, edMsg, edSig) {
		return fmt.Errorf("ed25519 signature invalid")
	}
	if err := mldsa.Verify(pub.MLDSA, message, mlSig, &mldsa.Options{Context: domain}); err != nil {
		return fmt.Errorf("ML-DSA signature invalid: %w", err)
	}
	return nil
}

type KeyCert struct {
	Schema      string      `json:"schema"`
	RootFP      string      `json:"root_fp"`
	KeyID       string      `json:"key_id"`
	Role        string      `json:"role"`
	Epoch       uint64      `json:"epoch"`
	Ed25519Pub  string      `json:"ed25519_pub"`
	MLDSAPub    string      `json:"ml_dsa_pub"`
	MLDSAParams string      `json:"ml_dsa_params"`
	NotBefore   string      `json:"not_before"`
	NotAfter    string      `json:"not_after"`
	Signatures  []Signature `json:"signatures,omitempty"`
}

func certPayload(c KeyCert) map[string]any {
	return map[string]any{
		"schema": c.Schema, "root_fp": c.RootFP, "key_id": c.KeyID,
		"role": c.Role, "epoch": c.Epoch, "ed25519_pub": c.Ed25519Pub,
		"ml_dsa_pub": c.MLDSAPub, "ml_dsa_params": c.MLDSAParams,
		"not_before": c.NotBefore, "not_after": c.NotAfter,
	}
}

func SignKeyCert(root *Key, child Public, notBefore, notAfter string) (KeyCert, error) {
	rootFP, err := root.Public().KeyID()
	if err != nil {
		return KeyCert{}, err
	}
	childID, err := child.KeyID()
	if err != nil {
		return KeyCert{}, err
	}
	c := KeyCert{
		Schema: "serinus/key-cert/1", RootFP: rootFP, KeyID: childID,
		Role: child.Role, Epoch: child.Epoch, Ed25519Pub: B64(child.Ed25519),
		MLDSAPub: B64(child.MLDSA.Bytes()), MLDSAParams: child.MLDSAParams,
		NotBefore: notBefore, NotAfter: notAfter,
	}
	raw, err := jcs.Marshal(certPayload(c))
	if err != nil {
		return KeyCert{}, err
	}
	c.Signatures, err = Sign(root, KeyCertDomain, raw)
	return c, err
}

func VerifyKeyCert(rootFP string, root Public, c KeyCert) error {
	if c.Schema != "serinus/key-cert/1" || c.RootFP != rootFP {
		return fmt.Errorf("key certificate schema or root mismatch")
	}
	rootID, err := root.KeyID()
	if err != nil {
		return err
	}
	if rootID != rootFP {
		return fmt.Errorf("root fingerprint does not match root key")
	}
	edPub, err := UnB64(c.Ed25519Pub)
	if err != nil {
		return err
	}
	mlPub, err := UnB64(c.MLDSAPub)
	if err != nil {
		return err
	}
	p, err := Params(c.MLDSAParams)
	if err != nil {
		return err
	}
	ml, err := mldsa.NewPublicKey(p, mlPub)
	if err != nil {
		return err
	}
	child := Public{Role: c.Role, Epoch: c.Epoch, Ed25519: ed25519.PublicKey(edPub), MLDSA: ml, MLDSAParams: c.MLDSAParams}
	childID, err := child.KeyID()
	if err != nil {
		return err
	}
	if childID != c.KeyID {
		return fmt.Errorf("key certificate id mismatch")
	}
	now := time.Now().UTC()
	nb, err := time.Parse(time.RFC3339, c.NotBefore)
	if err != nil {
		return fmt.Errorf("key certificate not_before: %w", err)
	}
	na, err := time.Parse(time.RFC3339, c.NotAfter)
	if err != nil {
		return fmt.Errorf("key certificate not_after: %w", err)
	}
	if now.Before(nb) || now.After(na) {
		return fmt.Errorf("key certificate outside validity window")
	}
	raw, err := jcs.Marshal(certPayload(c))
	if err != nil {
		return err
	}
	return Verify(root, KeyCertDomain, raw, c.Signatures)
}

type keyFile struct {
	Version     int    `json:"version"`
	Role        string `json:"role"`
	Epoch       uint64 `json:"epoch"`
	MLDSAParams string `json:"ml_dsa_params"`
	Ed25519Seed string `json:"ed25519_seed"`
	MLDSASeed   string `json:"ml_dsa_seed"`
}

func SaveKey(path, passphrase string, k *Key) error {
	f := keyFile{Version: 1, Role: k.Role, Epoch: k.Epoch, MLDSAParams: k.MLDSAParams,
		Ed25519Seed: B64(k.Ed25519.Seed()), MLDSASeed: B64(k.MLDSA.Bytes())}
	raw, err := json.Marshal(f)
	if err != nil {
		return err
	}
	r, err := age.NewScryptRecipient(passphrase)
	if err != nil {
		return err
	}
	var out strings.Builder
	w, err := age.Encrypt(&out, r)
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return os.WriteFile(path, []byte(out.String()), 0o600)
}

func LoadKey(path, passphrase string) (*Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	id, err := age.NewScryptIdentity(passphrase)
	if err != nil {
		return nil, err
	}
	r, err := age.Decrypt(strings.NewReader(string(raw)), id)
	if err != nil {
		return nil, err
	}
	var f keyFile
	if err := json.NewDecoder(r).Decode(&f); err != nil {
		return nil, err
	}
	edSeed, err := UnB64(f.Ed25519Seed)
	if err != nil {
		return nil, err
	}
	mlSeed, err := UnB64(f.MLDSASeed)
	if err != nil {
		return nil, err
	}
	p, err := Params(f.MLDSAParams)
	if err != nil {
		return nil, err
	}
	ml, err := mldsa.NewPrivateKey(p, mlSeed)
	if err != nil {
		return nil, err
	}
	return &Key{Role: f.Role, Epoch: f.Epoch, Ed25519: ed25519.NewKeyFromSeed(edSeed), MLDSA: ml, MLDSAParams: f.MLDSAParams}, nil
}

func B64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func UnB64(s string) ([]byte, error) { return base64.RawURLEncoding.DecodeString(s) }

func SHA256Hex(b []byte) string { return fmt.Sprintf("%x", sha256.Sum256(b)) }
