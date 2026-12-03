package hybrid

import (
	"crypto/ed25519"
	"crypto/mldsa"
)

type PublicJSON struct {
	Role        string `json:"role"`
	Epoch       uint64 `json:"epoch"`
	Ed25519Pub  string `json:"ed25519_pub"`
	MLDSAPub    string `json:"ml_dsa_pub"`
	MLDSAParams string `json:"ml_dsa_params"`
}

func (p Public) MarshalJSON() ([]byte, error) {
	return jsonMarshal(PublicJSON{Role: p.Role, Epoch: p.Epoch, Ed25519Pub: B64(p.Ed25519),
		MLDSAPub: B64(p.MLDSA.Bytes()), MLDSAParams: p.MLDSAParams})
}

func (p *Public) UnmarshalJSON(data []byte) error {
	var j PublicJSON
	if err := jsonUnmarshal(data, &j); err != nil {
		return err
	}
	ed, err := UnB64(j.Ed25519Pub)
	if err != nil {
		return err
	}
	mlRaw, err := UnB64(j.MLDSAPub)
	if err != nil {
		return err
	}
	params, err := Params(j.MLDSAParams)
	if err != nil {
		return err
	}
	ml, err := mldsa.NewPublicKey(params, mlRaw)
	if err != nil {
		return err
	}
	p.Role, p.Epoch, p.Ed25519, p.MLDSA, p.MLDSAParams = j.Role, j.Epoch, ed25519.PublicKey(ed), ml, j.MLDSAParams
	return nil
}

func PublicFromCert(c KeyCert) (Public, error) {
	ed, err := UnB64(c.Ed25519Pub)
	if err != nil {
		return Public{}, err
	}
	mlRaw, err := UnB64(c.MLDSAPub)
	if err != nil {
		return Public{}, err
	}
	params, err := Params(c.MLDSAParams)
	if err != nil {
		return Public{}, err
	}
	ml, err := mldsa.NewPublicKey(params, mlRaw)
	if err != nil {
		return Public{}, err
	}
	return Public{Role: c.Role, Epoch: c.Epoch, Ed25519: ed25519.PublicKey(ed), MLDSA: ml, MLDSAParams: c.MLDSAParams}, nil
}
