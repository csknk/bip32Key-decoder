// Package decode
package decode

import (
	"encoding/hex"
	"encoding/json"
)

type ExtendedKey struct {
	Version           uint32   `json:"version"`
	Depth             uint8    `json:"depth"`
	ParentFingerprint [4]byte  `json:"parent_fingerprint"`
	ChildNumber       uint32   `json:"child_number"`
	ChainCode         [32]byte `json:"chain_code"`
	PublicKey         [33]byte `json:"public_key"`
}

func (e ExtendedKey) MarshalJSON() ([]byte, error) {
	type Alias ExtendedKey
	amended := struct {
		Alias
		ChainCode         string `json:"chain_code"`
		PublicKey         string `json:"public_key"`
		ParentFingerprint string `json:"parent_fingerprint"`
		Version           string `json:"version"`
	}{
		Alias:             Alias(e),
		ChainCode:         hex.EncodeToString(e.ChainCode[:]),
		PublicKey:         hex.EncodeToString(e.PublicKey[:]),
		ParentFingerprint: hex.EncodeToString(e.ParentFingerprint[:]),
		Version:           versionMap[e.Version],
	}
	return json.Marshal(amended)
}

// Known version bytes
var versionMap = map[uint32]string{
	0x0488B21E: "xpub", // BIP44 legacy
	0x049D7CB2: "ypub", // BIP49 P2SH-P2WPKH
	0x04B24746: "zpub", // BIP84 P2WPKH
	0x043587CF: "tpub", // testnet BIP44
	0x044A5262: "upub", // testnet BIP49
	0x045F1CF6: "vpub", // testnet BIP84
}
