package hybrid

import (
	"crypto/hpke"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
)

type TrusteeKey struct {
	ID     string `json:"id"`
	Public string `json:"hpke_pub"`
}

func NewTrusteeKey(id string) (TrusteeKey, hpke.PrivateKey, error) {
	kem := hpke.MLKEM768X25519()
	priv, err := kem.GenerateKey()
	if err != nil {
		return TrusteeKey{}, nil, err
	}
	return TrusteeKey{ID: id, Public: B64(priv.PublicKey().Bytes())}, priv, nil
}

func SaveHPKEPrivate(priv hpke.PrivateKey) (string, error) {
	raw, err := priv.Bytes()
	if err != nil {
		return "", err
	}
	return B64(raw), nil
}

func LoadHPKEPrivate(encoded string) (hpke.PrivateKey, error) {
	raw, err := UnB64(encoded)
	if err != nil {
		return nil, err
	}
	return hpke.MLKEM768X25519().NewPrivateKey(raw)
}

func SealSOS(trusteePublic, info string, plaintext []byte) (string, error) {
	pubRaw, err := UnB64(trusteePublic)
	if err != nil {
		return "", err
	}
	pub, err := hpke.MLKEM768X25519().NewPublicKey(pubRaw)
	if err != nil {
		return "", err
	}
	ct, err := hpke.Seal(pub, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), plaintext)
	if err != nil {
		return "", err
	}
	return B64(ct), nil
}

func OpenSOS(trusteePrivate, info string, ciphertext string) ([]byte, error) {
	priv, err := LoadHPKEPrivate(trusteePrivate)
	if err != nil {
		return nil, err
	}
	ct, err := UnB64(ciphertext)
	if err != nil {
		return nil, err
	}
	pt, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), ct)
	if err != nil {
		return nil, fmt.Errorf("open SOS: %w", err)
	}
	return pt, nil
}

func SaveHPKEPrivateFile(path, passphrase string, priv hpke.PrivateKey) error {
	raw, err := priv.Bytes()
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

func LoadHPKEPrivateFile(path, passphrase string) (hpke.PrivateKey, error) {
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
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}
	return LoadHPKEPrivate(B64(body))
}

func OpenSOSFile(path, passphrase, info, ciphertext string) ([]byte, error) {
	priv, err := LoadHPKEPrivateFile(path, passphrase)
	if err != nil {
		return nil, err
	}
	ct, err := UnB64(ciphertext)
	if err != nil {
		return nil, err
	}
	return hpke.Open(priv, hpke.HKDFSHA256(), hpke.AES256GCM(), []byte(info), ct)
}
