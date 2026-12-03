package hybrid

import (
	"testing"
)

func TestCertAndStatementSignature(t *testing.T) {
	root, err := Generate("root", 0, AlgMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := Generate("epoch", 1, AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := SignKeyCert(root, epoch.Public(), "2026-01-01T00:00:00Z", "2027-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	rootFP, _ := root.Public().KeyID()
	if err := VerifyKeyCert(rootFP, root.Public(), cert); err != nil {
		t.Fatal(err)
	}
	msg := []byte("hello serinus")
	sigs, err := Sign(epoch, StatementDomain, msg)
	if err != nil {
		t.Fatal(err)
	}
	if err := Verify(epoch.Public(), StatementDomain, msg, sigs); err != nil {
		t.Fatal(err)
	}
	if err := Verify(epoch.Public(), StatementDomain, []byte("tampered"), sigs); err == nil {
		t.Fatal("tampered message accepted")
	}
	if err := Verify(epoch.Public(), StatementDomain, msg, sigs[:1]); err == nil {
		t.Fatal("single signature accepted")
	}
}

func TestHPKERoundTrip(t *testing.T) {
	tk, priv, err := NewTrusteeKey("lawyer")
	if err != nil {
		t.Fatal(err)
	}
	enc, err := SaveHPKEPrivate(priv)
	if err != nil {
		t.Fatal(err)
	}
	ct, err := SealSOS(tk.Public, "serinus/duress/v1", []byte("I am under duress"))
	if err != nil {
		t.Fatal(err)
	}
	pt, err := OpenSOS(enc, "serinus/duress/v1", ct)
	if err != nil {
		t.Fatal(err)
	}
	if string(pt) != "I am under duress" {
		t.Fatalf("got %q", pt)
	}
}

func TestExpiredCertRejected(t *testing.T) {
	root, err := Generate("root", 0, AlgMLDSA87)
	if err != nil {
		t.Fatal(err)
	}
	epoch, err := Generate("epoch", 1, AlgMLDSA65)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := SignKeyCert(root, epoch.Public(), "2020-01-01T00:00:00Z", "2021-01-01T00:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	rootFP, _ := root.Public().KeyID()
	if err := VerifyKeyCert(rootFP, root.Public(), cert); err == nil {
		t.Fatal("expired certificate accepted")
	}
}
