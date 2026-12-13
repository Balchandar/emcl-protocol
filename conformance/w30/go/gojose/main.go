package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"

	jose "github.com/go-jose/go-jose/v4"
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

var allSig = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.EdDSA, jose.HS256, jose.RS256, jose.PS256}
var allKey = []jose.KeyAlgorithm{jose.ECDH_ES, jose.ECDH_ES_A128KW, jose.ECDH_ES_A192KW, jose.ECDH_ES_A256KW}
var allEnc = []jose.ContentEncryption{jose.A128GCM, jose.A192GCM, jose.A256GCM, jose.A128CBC_HS256, jose.A192CBC_HS384, jose.A256CBC_HS512}

func run(c Case) (res string, errS string) {
	defer func() {
		if r := recover(); r != nil {
			res, errS = "reject", fmt.Sprintf("panic: %v", r)
		}
	}()
	var k jose.JSONWebKey
	if err := k.UnmarshalJSON(c.Key); err != nil {
		return "reject", "key: " + err.Error()
	}
	if k.Key == nil {
		return "reject", "key: unsupported key type (nil)"
	}
	var got []byte
	if c.Kind == "jws" {
		algs := allSig
		if c.Algs != nil {
			algs = nil
			for _, a := range c.Algs {
				algs = append(algs, jose.SignatureAlgorithm(a))
			}
		}
		if c.Detached != "" {
			parts := strings.Split(c.Token, ".")
			o, err := jose.ParseDetached(parts[0]+".."+parts[2], mustHex(c.Detached), algs)
			if err != nil {
				return "reject", err.Error()
			}
			if err := o.DetachedVerify(mustHex(c.Detached), k.Key); err != nil {
				return "reject", err.Error()
			}
			got = mustHex(c.Detached)
		} else {
			o, err := jose.ParseSignedCompact(c.Token, algs)
			if err != nil {
				return "reject", err.Error()
			}
			got, err = o.Verify(k.Key)
			if err != nil {
				return "reject", err.Error()
			}
		}
	} else {
		ka, ce := allKey, allEnc
		if c.Algs != nil {
			ka, ce = nil, nil
			for _, a := range c.Algs {
				ka = append(ka, jose.KeyAlgorithm(a))
			}
			for _, e := range c.Encs {
				ce = append(ce, jose.ContentEncryption(e))
			}
		}
		o, err := jose.ParseEncryptedCompact(c.Token, ka, ce)
		if err != nil {
			return "reject", err.Error()
		}
		got, err = o.Decrypt(k.Key)
		if err != nil {
			return "reject", err.Error()
		}
	}
	if c.Pt != nil && !bytes.Equal(got, mustHex(*c.Pt)) {
		return "wrong-payload", ""
	}
	return "accept", ""
}

func mustHex(s string) []byte { b, _ := hex.DecodeString(s); return b }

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
	key := func(n string) any {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(d.Ref[n]); err != nil || k.Key == nil {
			return nil
		}
		return k.Key
	}
	sign := func(name string, alg jose.SignatureAlgorithm, kn string, extra map[jose.HeaderKey]any) {
		k := key(kn)
		if k == nil {
			prod[name] = map[string]string{"error": "cannot import key " + kn}
			return
		}
		opts := &jose.SignerOptions{ExtraHeaders: extra}
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: k}, opts)
		if err != nil {
			prod[name] = map[string]string{"error": err.Error()}
			return
		}
		o, err := s.Sign(pay)
		if err != nil {
			prod[name] = map[string]string{"error": err.Error()}
			return
		}
		t, _ := o.CompactSerialize()
		prod[name] = t
	}
	emcl := map[string]string{"v": "1.0", "iss": "https://agent.example/client", "tnt": "acme"}
	sign("jws-es256-crit", jose.ES256, "es_priv", map[jose.HeaderKey]any{"typ": "emcl+jws", "crit": []string{"emcl"}, "emcl": emcl})
	sign("jws-ed25519", jose.SignatureAlgorithm("Ed25519"), "ed_priv", nil)
	// RFC 7797
	{
		s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: key("es_priv")}, (&jose.SignerOptions{}).WithBase64(false))
		if err == nil {
			o, err2 := s.Sign(pay)
			if err2 == nil {
				t, err3 := o.DetachedCompactSerialize()
				if err3 == nil {
					prod["jws-rfc7797-detached"] = t
				} else {
					prod["jws-rfc7797-detached"] = map[string]string{"error": err3.Error()}
				}
			} else {
				prod["jws-rfc7797-detached"] = map[string]string{"error": err2.Error()}
			}
		} else {
			prod["jws-rfc7797-detached"] = map[string]string{"error": err.Error()}
		}
	}
	for _, p := range [][2]string{{"jwe-p256", "p256_enc_pub"}, {"jwe-x25519", "x_enc_pub"}} {
		k := key(p[1])
		if k == nil {
			prod[p[0]] = map[string]string{"error": "cannot import key " + p[1]}
			continue
		}
		opts := &jose.EncrypterOptions{ExtraHeaders: map[jose.HeaderKey]any{"crit": []string{"emcl"}, "emcl": emcl}}
		e, err := jose.NewEncrypter(jose.A256GCM, jose.Recipient{Algorithm: jose.ECDH_ES, Key: k}, opts)
		if err != nil {
			prod[p[0]] = map[string]string{"error": err.Error()}
			continue
		}
		o, err := e.Encrypt(pay)
		if err != nil {
			prod[p[0]] = map[string]string{"error": err.Error()}
			continue
		}
		t, _ := o.CompactSerialize()
		prod[p[0]] = t
	}
	res := map[string]any{"library": "go-jose", "version": "v4.1.9", "language": "Go (go1.24.7)",
		"results": out, "produced": prod,
		"notes": []string{"No API to declare extension crit parameters: any crit in a JWE is rejected; JWS accepts only b64",
			"No X25519 JWK support; no RFC 9864 Ed25519 algorithm identifier"}}
	b, _ := json.Marshal(res)
	os.WriteFile(os.Args[2], b, 0o644)
}
