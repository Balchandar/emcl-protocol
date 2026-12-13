package main

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/lestrrat-go/jwx/v3/jwa"
	"github.com/lestrrat-go/jwx/v3/jwe"
	"github.com/lestrrat-go/jwx/v3/jwk"
	"github.com/lestrrat-go/jwx/v3/jws"
)

type Case struct {
	ID       string          `json:"id"`
	Kind     string          `json:"kind"`
	Token    string          `json:"token"`
	Detached string          `json:"detached"`
	Key      json.RawMessage `json:"key"`
	Algs     []string        `json:"algs"`
	Encs     []string        `json:"encs"`
	Crit     []string        `json:"crit"`
	Pt       *string         `json:"pt"`
}
type Data struct {
	Cases   []Case                     `json:"cases"`
	Ref     map[string]json.RawMessage `json:"ref"`
	Payload string                     `json:"payload"`
}

var critValidation = os.Getenv("CRIT") == "1"

func mustHex(s string) []byte { b, _ := hex.DecodeString(s); return b }

func headerAlg(tok string) string {
	h := strings.Split(tok, ".")[0]
	b, err := base64.RawURLEncoding.DecodeString(h)
	if err != nil {
		return ""
	}
	var m map[string]any
	if json.Unmarshal(b, &m) != nil {
		return ""
	}
	s, _ := m["alg"].(string)
	return s
}

func run(c Case) (res, errS string) {
	defer func() {
		if r := recover(); r != nil {
			res, errS = "reject", fmt.Sprintf("panic: %v", r)
		}
	}()
	key, err := jwk.ParseKey(c.Key)
	if err != nil {
		return "reject", "key: " + err.Error()
	}
	var crit []string
	for _, k := range c.Crit {
		if k != "b64" {
			crit = append(crit, k)
		}
	}
	var got []byte
	if c.Kind == "jws" {
		algs := c.Algs
		if algs == nil {
			algs = []string{headerAlg(c.Token)} // naive usage: trust the header alg
		}
		var opts []jws.VerifyOption
		for _, a := range algs {
			sa, ok := jwa.LookupSignatureAlgorithm(a)
			if !ok {
				continue
			}
			opts = append(opts, jws.WithKey(sa, key))
		}
		if len(opts) == 0 {
			return "reject", "no usable algorithm for " + strings.Join(algs, ",")
		}
		if critValidation {
			opts = append(opts, jws.WithCritValidation(true))
		}
		if len(crit) > 0 {
			opts = append(opts, jws.WithCritExtension(crit...))
		}
		tok := []byte(c.Token)
		if c.Detached != "" {
			opts = append(opts, jws.WithDetachedPayload(mustHex(c.Detached)))
		}
		got, err = jws.Verify(tok, opts...)
		if err != nil {
			return "reject", err.Error()
		}
		if c.Detached != "" {
			got = mustHex(c.Detached)
		}
	} else {
		var opts []jwe.DecryptOption
		for _, a := range c.Algs {
			ka, ok := jwa.LookupKeyEncryptionAlgorithm(a)
			if !ok {
				continue
			}
			opts = append(opts, jwe.WithKey(ka, key))
		}
		if len(opts) == 0 {
			return "reject", "no usable key algorithm"
		}
		if critValidation {
			opts = append(opts, jwe.WithCritValidation(true))
		}
		if len(crit) > 0 {
			opts = append(opts, jwe.WithCritExtension(crit...))
		}
		got, err = jwe.Decrypt([]byte(c.Token), opts...)
		if err != nil {
			return "reject", err.Error()
		}
	}
	if c.Pt != nil && !bytes.Equal(got, mustHex(*c.Pt)) {
		return "wrong-payload", ""
	}
	return "accept", ""
}

func main() {
	raw, _ := os.ReadFile(os.Args[1])
	var d Data
	if err := json.Unmarshal(raw, &d); err != nil {
		panic(err)
	}
	var out []map[string]string
	for _, c := range d.Cases {
		r, e := run(c)
		if len(e) > 200 {
			e = e[:200]
		}
		out = append(out, map[string]string{"id": c.ID, "result": r, "err": e})
	}
	pay := mustHex(d.Payload)
	prod := map[string]any{}
	emcl := map[string]string{"v": "1.0", "iss": "https://agent.example/client", "tnt": "acme"}
	fail := func(n string, err error) { prod[n] = map[string]string{"error": err.Error()} }
	key := func(n string) jwk.Key { k, err := jwk.ParseKey(d.Ref[n]); if err != nil { return nil }; return k }

	{
		h := jws.NewHeaders()
		h.Set("typ", "emcl+jws"); h.Set("crit", []string{"emcl"}); h.Set("emcl", emcl)
		t, err := jws.Sign(pay, jws.WithKey(jwa.ES256(), key("es_priv"), jws.WithProtectedHeaders(h)))
		if err != nil { fail("jws-es256-crit", err) } else { prod["jws-es256-crit"] = string(t) }
	}
	{
		t, err := jws.Sign(pay, jws.WithKey(jwa.EdDSAEd25519(), key("ed_priv")))
		if err != nil { fail("jws-ed25519", err) } else { prod["jws-ed25519"] = string(t) }
	}
	{
		h := jws.NewHeaders()
		h.Set("b64", false); h.Set("crit", []string{"b64"})
		t, err := jws.Sign(nil, jws.WithKey(jwa.ES256(), key("es_priv"), jws.WithProtectedHeaders(h)), jws.WithDetachedPayload(pay))
		if err != nil { fail("jws-rfc7797-detached", err) } else { prod["jws-rfc7797-detached"] = string(t) }
	}
	for _, p := range [][2]string{{"jwe-p256", "p256_enc_pub"}, {"jwe-x25519", "x_enc_pub"}} {
		h := jwe.NewHeaders()
		h.Set("crit", []string{"emcl"}); h.Set("emcl", emcl)
		t, err := jwe.Encrypt(pay, jwe.WithKey(jwa.ECDH_ES(), key(p[1])), jwe.WithContentEncryption(jwa.A256GCM()), jwe.WithProtectedHeaders(h), jwe.WithCompact())
		if err != nil { fail(p[0], err) } else { prod[p[0]] = string(t) }
	}
	libName := "lestrrat-go/jwx (defaults)"
	if critValidation {
		libName = "lestrrat-go/jwx (WithCritValidation)"
	}
	res := map[string]any{"library": libName, "version": "v3.5.1", "language": "Go (go1.25)",
		"results": out, "produced": prod,
		"notes": []string{"No content-encryption (enc) allow-list option on decrypt", "No option to refuse zip=DEF on decrypt (only a decompression size cap)",
			"Algorithm allow-list is expressed by pairing each key with one alg via WithKey; for no-allow-list cases the harness passed the header alg (naive usage)"}}
	b, _ := json.Marshal(res)
	os.WriteFile(os.Args[2], b, 0o644)
}
