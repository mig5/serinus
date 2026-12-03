// Package pow implements serinus-pow-v1, a stateless anti-abuse proof of work.
// It is not authentication and never replaces signatures or rate limits.
package pow

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"strconv"
)

const Domain = "serinus/pow/v1\x00"

type Proof struct {
	Alg    string `json:"alg"`
	Bits   int    `json:"bits"`
	Nonce  uint64 `json:"nonce"`
	Digest string `json:"digest"`
}

func digest(statementHash string, nonce uint64) [32]byte {
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], nonce)
	h := sha256.New()
	h.Write([]byte(Domain))
	h.Write([]byte(statementHash))
	h.Write(buf[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func leadingZeroBits(b [32]byte) int {
	n := 0
	for _, v := range b {
		if v == 0 {
			n += 8
			continue
		}
		for i := 7; i >= 0; i-- {
			if v&(1<<uint(i)) == 0 {
				n++
			} else {
				return n
			}
		}
	}
	return n
}

func Solve(statementHash string, bits int) (Proof, error) {
	if bits < 0 || bits > 64 {
		return Proof{}, fmt.Errorf("invalid difficulty %d", bits)
	}
	for nonce := uint64(0); ; nonce++ {
		d := digest(statementHash, nonce)
		if leadingZeroBits(d) >= bits {
			return Proof{Alg: "serinus-pow-v1", Bits: bits, Nonce: nonce, Digest: fmt.Sprintf("%x", d)}, nil
		}
		if nonce == ^uint64(0) {
			return Proof{}, fmt.Errorf("nonce space exhausted")
		}
	}
}

func Verify(statementHash string, p Proof) error {
	if p.Alg != "serinus-pow-v1" {
		return fmt.Errorf("unknown pow algorithm %q", p.Alg)
	}
	if p.Bits < 0 || p.Bits > 64 {
		return fmt.Errorf("invalid pow difficulty")
	}
	d := digest(statementHash, p.Nonce)
	if leadingZeroBits(d) < p.Bits {
		return fmt.Errorf("pow difficulty not met")
	}
	if p.Digest != "" && p.Digest != fmt.Sprintf("%x", d) {
		return fmt.Errorf("pow digest mismatch")
	}
	return nil
}

func DifficultyFor(hosted bool) int {
	if hosted {
		return 22
	}
	return 0
}

func String(p Proof) string { return strconv.FormatUint(p.Nonce, 10) }
