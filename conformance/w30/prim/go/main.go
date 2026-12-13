package main

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"runtime"
)

type T map[string]any

func h(s any) []byte { b, _ := hex.DecodeString(s.(string)); return b }

func main() {
	raw, _ := os.ReadFile(os.Args[1])
	var v map[string][]T
	json.Unmarshal(raw, &v)
	res := map[string][][2]any{}
	run := func(name string, fn func(T) bool) {
		for _, t := range v[name] {
			ok := func() (ok bool) {
				defer func() { if recover() != nil { ok = false } }()
				return fn(t)
			}()
			r := "reject"
			if ok { r = "accept" }
			res[name] = append(res[name], [2]any{t["id"], r})
		}
	}
	// go-jose and jwx both verify ES256 by splitting R||S (fixed 64 bytes) and calling ecdsa.Verify
	run("ecdsa", func(t T) bool {
		sig := h(t["sig"])
		if len(sig) != 64 { return false }
		k, err := x509.ParsePKIXPublicKey(h(t["spki"]))
		if err != nil { return false }
		pk := k.(*ecdsa.PublicKey)
		if pk.Curve != elliptic.P256() { return false }
		d := sha256.Sum256(h(t["msg"]))
		return ecdsa.Verify(pk, d[:], new(big.Int).SetBytes(sig[:32]), new(big.Int).SetBytes(sig[32:]))
	})
	run("ed25519", func(t T) bool {
		pub := h(t["pub"])
		if len(pub) != ed25519.PublicKeySize { return false }
		return ed25519.Verify(ed25519.PublicKey(pub), h(t["msg"]), h(t["sig"]))
	})
	run("aesgcm", func(t T) bool {
		b, err := aes.NewCipher(h(t["key"]))
		if err != nil { return false }
		g, _ := cipher.NewGCM(b)
		pt, err := g.Open(nil, h(t["iv"]), append(h(t["ct"]), h(t["tag"])...), h(t["aad"]))
		return err == nil && bytes.Equal(pt, h(t["msg"]))
	})
	out, _ := json.Marshal(map[string]any{"backend": "Go " + runtime.Version() + " standard library (used by go-jose and jwx)", "results": res})
	os.WriteFile(os.Args[2], out, 0o644)
}
