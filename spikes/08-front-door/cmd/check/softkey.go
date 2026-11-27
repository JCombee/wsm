package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
)

// softKey is a software passkey, copied from the isolation tests
// (test/isolation/dashboard_test.go) with a small CBOR encoder instead of
// the webauthn library, so the spike needs no dependency.
type softKey struct {
	priv       *ecdsa.PrivateKey
	credID     []byte
	userHandle string
	count      uint32
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagAT = 0x40
)

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func newSoftKey() (*softKey, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &softKey{priv: priv, credID: id}, nil
}

func clientData(typ, challenge, origin string) []byte {
	b, _ := json.Marshal(map[string]any{"type": typ, "challenge": challenge, "origin": origin, "crossOrigin": false})
	return b
}

func authData(rpID string, flags byte, count uint32, attested []byte) []byte {
	h := sha256.Sum256([]byte(rpID))
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, count)
	return append(out, attested...)
}

type creationOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RP        struct {
			ID string `json:"id"`
		} `json:"rp"`
		User struct {
			ID string `json:"id"`
		} `json:"user"`
	} `json:"publicKey"`
}

type requestOptions struct {
	PublicKey struct {
		Challenge string `json:"challenge"`
		RPID      string `json:"rpId"`
	} `json:"publicKey"`
}

// register answers a creation request as a browser on origin would.
func (k *softKey) register(opts creationOptions, origin string) (map[string]any, error) {
	pub, err := k.priv.PublicKey.Bytes()
	if err != nil {
		return nil, err
	}
	// COSE EC2 key, in canonical key order: 1, 3, -1, -2, -3.
	cose := cborEnc([]kv{{1, 2}, {3, -7}, {-1, 1}, {-2, pub[1:33]}, {-3, pub[33:65]}})
	attested := make([]byte, 16) // AAGUID: zero
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(k.credID)))
	attested = append(attested, k.credID...)
	attested = append(attested, cose...)
	ad := authData(opts.PublicKey.RP.ID, flagUP|flagUV|flagAT, 0, attested)
	att := cborEnc([]kv{{"fmt", "none"}, {"attStmt", []kv{}}, {"authData", ad}})
	k.userHandle = opts.PublicKey.User.ID
	return map[string]any{
		"id": b64(k.credID), "rawId": b64(k.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(clientData("webauthn.create", opts.PublicKey.Challenge, origin)),
			"attestationObject": b64(att),
		},
	}, nil
}

// assert answers a request as a browser on origin would.
func (k *softKey) assert(opts requestOptions, origin string) (map[string]any, error) {
	k.count++
	cd := clientData("webauthn.get", opts.PublicKey.Challenge, origin)
	ad := authData(opts.PublicKey.RPID, flagUP|flagUV, k.count, nil)
	cdHash := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"id": b64(k.credID), "rawId": b64(k.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64(cd),
			"authenticatorData": b64(ad),
			"signature":         b64(sig),
			"userHandle":        k.userHandle,
		},
	}, nil
}

// kv is one map entry for cborEnc; maps keep the given order.
type kv struct{ k, v any }

// cborEnc encodes ints, byte strings, text strings and ordered maps: all
// that a COSE key and a "none" attestation object need.
func cborEnc(v any) []byte {
	head := func(major byte, n uint64) []byte {
		switch {
		case n < 24:
			return []byte{major<<5 | byte(n)}
		case n < 1<<8:
			return []byte{major<<5 | 24, byte(n)}
		case n < 1<<16:
			return binary.BigEndian.AppendUint16([]byte{major<<5 | 25}, uint16(n))
		default:
			return binary.BigEndian.AppendUint32([]byte{major<<5 | 26}, uint32(n))
		}
	}
	switch x := v.(type) {
	case int:
		if x >= 0 {
			return head(0, uint64(x))
		}
		return head(1, uint64(-1-x))
	case []byte:
		return append(head(2, uint64(len(x))), x...)
	case string:
		return append(head(3, uint64(len(x))), x...)
	case []kv:
		out := head(5, uint64(len(x)))
		for _, e := range x {
			out = append(out, cborEnc(e.k)...)
			out = append(out, cborEnc(e.v)...)
		}
		return out
	}
	panic("cborEnc: unsupported type")
}
