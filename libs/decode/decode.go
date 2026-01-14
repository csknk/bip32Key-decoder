package decode

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"

	"github.com/btcsuite/btcd/btcutil/base58"
)

// DecodeExtendedKey decodes a BIP32 extended public key. The xpub bytes are represented as a Base58 string.
// Byte encoding, in order:
// - version (4 bytes)
// - depth (1 byte)
// - parent fingerprint (4 bytes)
// - child index (4 bytes)
// - chain code (32 bytes)
// - public key (33 bytes)
// - checksum (4 bytes)
func DecodeExtendedKey(xpub string) (*ExtendedKey, error) {
	payload, _, err := DecodeBase58Check(xpub)
	if err != nil {
		return nil, err
	}

	r := bytes.NewReader(payload)

	var version uint32
	err = binary.Read(r, binary.BigEndian, &version)
	if err != nil {
		return nil, fmt.Errorf("failed to read: %w", err)
	}

	depth, err := r.ReadByte()
	if err != nil {
		return nil, fmt.Errorf("failed to read depth byte: %w", err)
	}

	var parentFingerprint [4]byte
	if _, err = io.ReadFull(r, parentFingerprint[:]); err != nil {
		return nil, fmt.Errorf("failed to read: %w", err)
	}

	var childIndex uint32
	err = binary.Read(r, binary.BigEndian, &childIndex)
	if err != nil {
		return nil, fmt.Errorf("failed to read: %w", err)
	}

	var chainCode [32]byte
	if _, err := io.ReadFull(r, chainCode[:]); err != nil {
		return nil, fmt.Errorf("error getting previous chaincode: %w", err)
	}

	var publicKey [33]byte
	if _, err := io.ReadFull(r, publicKey[:]); err != nil {
		return nil, fmt.Errorf("error getting public key: %w", err)
	}

	return &ExtendedKey{
		Version:           version,
		Depth:             depth,
		ParentFingerprint: parentFingerprint,
		ChildNumber:       childIndex,
		PublicKey:         publicKey,
		ChainCode:         chainCode,
	}, nil
}

func DecodeBase58Check(s string) ([]byte, []byte, error) {
	fmt.Printf("%s\n", s)
	decoded := base58.Decode(s)
	if len(decoded) == 0 {
		return nil, nil, fmt.Errorf("invalid base58 string, len of decoded bytes is zero")
	}

	if len(decoded) < 4 {
		return nil, nil, fmt.Errorf("decoded length in bytes is %d; too short", len(decoded))
	}

	payload := decoded[:len(decoded)-4]
	providedChecksum := decoded[len(decoded)-4:] // last 4 bytes == checksum

	if len(payload) != 78 {
		return nil, nil, fmt.Errorf(
			"xpub has payload length %d, should be 78 bytes",
			len(payload),
		)
	}

	computedChecksum := computeChecksum(payload)
	if !bytes.Equal(computedChecksum[:], providedChecksum) {
		return nil, nil, fmt.Errorf(
			"checksum mismatch; got %x, want %x",
			computedChecksum[:4],
			providedChecksum,
		)
	}
	return payload, providedChecksum, nil
}

func computeChecksum(data []byte) [4]byte {
	var first4 [4]byte
	full := doubleSha256Hash(data)
	copy(first4[:], full[:4])
	return first4
}

func doubleSha256Hash(payload []byte) [32]byte {
	h1 := sha256.Sum256(payload)
	h2 := sha256.Sum256(h1[:])
	return h2
}
