package pow

import "testing"

func TestSolveVerify(t *testing.T) {
	p, err := Solve("sha256:abc", 10)
	if err != nil { t.Fatal(err) }
	if err := Verify("sha256:abc", p); err != nil { t.Fatal(err) }
	if err := Verify("sha256:def", p); err == nil { t.Fatal("wrong statement accepted") }
	p.Nonce++
	if err := Verify("sha256:abc", p); err == nil { t.Fatal("tampered nonce accepted") }
}
