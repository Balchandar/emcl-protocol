package w30;

import com.google.gson.*;
import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.*;
import com.nimbusds.jose.jwk.*;
import com.nimbusds.jose.util.Base64URL;
import org.jose4j.jwa.AlgorithmConstraints;
import org.jose4j.jwe.JsonWebEncryption;
import org.jose4j.jws.JsonWebSignature;
import org.jose4j.jwk.PublicJsonWebKey;
import org.jose4j.jwk.JsonWebKey.Factory;

import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;

public class Run {
    static byte[] hex(String s) { return HexFormat.of().parseHex(s); }

    static List<String> strs(JsonElement e) {
        if (e == null || e.isJsonNull()) return null;
        List<String> l = new ArrayList<>();
        for (JsonElement x : e.getAsJsonArray()) l.add(x.getAsString());
        return l;
    }

    static String headerAlg(String tok) {
        try {
            String h = new String(Base64.getUrlDecoder().decode(tok.split("\\.")[0]), StandardCharsets.UTF_8);
            return JsonParser.parseString(h).getAsJsonObject().get("alg").getAsString();
        } catch (Exception e) { return ""; }
    }

    // ------------------------------------------------------------ Nimbus
    static byte[] nimbus(JsonObject c) throws Exception {
        String kind = c.get("kind").getAsString();
        String tok = c.get("token").getAsString();
        JWK key = JWK.parse(c.get("key").toString());
        List<String> algs = strs(c.get("algs"));
        List<String> encs = strs(c.get("encs"));
        Set<String> crit = new HashSet<>(strs(c.get("crit")));
        crit.remove("b64");
        if (kind.equals("jws")) {
            JWSObject o;
            byte[] det = c.has("detached") ? hex(c.get("detached").getAsString()) : null;
            o = det != null ? JWSObject.parse(tok, new Payload(det)) : JWSObject.parse(tok);
            // Nimbus low-level verifiers have no allow-list; EMCL code would check alg first.
            if (algs != null && !algs.contains(o.getHeader().getAlgorithm().getName()))
                throw new Exception("harness allow-list: alg not allowed");
            JWSVerifier v;
            if (key instanceof ECKey ek) v = new ECDSAVerifier(ek.toECPublicKey(), crit);
            else if (key instanceof OctetKeyPair okp) v = new Ed25519Verifier(okp.toPublicJWK(), crit);
            else throw new Exception("unsupported key");
            if (!o.verify(v)) throw new Exception("bad signature");
            return det != null ? det : o.getPayload().toBytes();
        } else {
            JWEObject o = JWEObject.parse(tok);
            if (algs != null && (!algs.contains(o.getHeader().getAlgorithm().getName())
                    || !encs.contains(o.getHeader().getEncryptionMethod().getName())))
                throw new Exception("harness allow-list: alg/enc not allowed");
            JWEDecrypter d;
            if (key instanceof ECKey ek) d = new ECDHDecrypter(ek, crit, Set.of());
            else if (key instanceof OctetKeyPair okp) d = new X25519Decrypter(okp, crit);
            else throw new Exception("unsupported key");
            o.decrypt(d);
            return o.getPayload().toBytes();
        }
    }

    // ------------------------------------------------------------ jose4j
    static byte[] jose4j(JsonObject c) throws Exception {
        String kind = c.get("kind").getAsString();
        String tok = c.get("token").getAsString();
        org.jose4j.jwk.JsonWebKey jwk = Factory.newJwk(c.get("key").toString());
        List<String> algs = strs(c.get("algs"));
        List<String> encs = strs(c.get("encs"));
        List<String> crit = new ArrayList<>(strs(c.get("crit")));
        crit.remove("b64");
        if (kind.equals("jws")) {
            JsonWebSignature s = new JsonWebSignature();
            if (algs != null) s.setAlgorithmConstraints(new AlgorithmConstraints(
                    AlgorithmConstraints.ConstraintType.PERMIT, algs.toArray(new String[0])));
            s.setKnownCriticalHeaders(crit.toArray(new String[0]));
            byte[] det = c.has("detached") ? hex(c.get("detached").getAsString()) : null;
            s.setCompactSerialization(tok);
            if (det != null) s.setPayloadBytes(det);
            s.setKey(((PublicJsonWebKey) jwk).getPublicKey());
            if (!s.verifySignature()) throw new Exception("bad signature");
            return det != null ? det : s.getPayloadBytes();
        } else {
            JsonWebEncryption e = new JsonWebEncryption();
            if (algs != null) {
                e.setAlgorithmConstraints(new AlgorithmConstraints(
                        AlgorithmConstraints.ConstraintType.PERMIT, algs.toArray(new String[0])));
                e.setContentEncryptionAlgorithmConstraints(new AlgorithmConstraints(
                        AlgorithmConstraints.ConstraintType.PERMIT, encs.toArray(new String[0])));
            }
            e.setKnownCriticalHeaders(crit.toArray(new String[0]));
            e.setCompactSerialization(tok);
            e.setKey(((PublicJsonWebKey) jwk).getPrivateKey());
            return e.getPlaintextBytes();
        }
    }

    interface Runner { byte[] run(JsonObject c) throws Exception; }

    static JsonArray runAll(JsonArray cases, Runner r) {
        JsonArray out = new JsonArray();
        for (JsonElement el : cases) {
            JsonObject c = el.getAsJsonObject();
            JsonObject res = new JsonObject();
            res.addProperty("id", c.get("id").getAsString());
            try {
                byte[] got = r.run(c);
                JsonElement pt = c.get("pt");
                if (pt != null && !pt.isJsonNull() && !Arrays.equals(got, hex(pt.getAsString())))
                    res.addProperty("result", "wrong-payload");
                else res.addProperty("result", "accept");
            } catch (Throwable t) {
                res.addProperty("result", "reject");
                String m = t.getClass().getSimpleName() + ": " + t.getMessage();
                res.addProperty("err", m.length() > 200 ? m.substring(0, 200) : m);
            }
            out.add(res);
        }
        return out;
    }

    interface P { String make() throws Exception; }
    static void tryp(JsonObject prod, String n, P p) {
        try { prod.addProperty(n, p.make()); }
        catch (Throwable t) { JsonObject e = new JsonObject(); e.addProperty("error", t.getClass().getSimpleName() + ": " + t.getMessage()); prod.add(n, e); }
    }

    public static void main(String[] a) throws Exception {
        JsonObject data = JsonParser.parseString(Files.readString(Path.of(a[0]))).getAsJsonObject();
        JsonArray cases = data.getAsJsonArray("cases");
        JsonObject ref = data.getAsJsonObject("ref");
        byte[] pay = hex(data.get("payload").getAsString());
        Map<String, Object> emcl = new LinkedHashMap<>();
        emcl.put("v", "1.0"); emcl.put("iss", "https://agent.example/client"); emcl.put("tnt", "acme");

        // Nimbus
        JsonObject np = new JsonObject();
        tryp(np, "jws-es256-crit", () -> {
            JWSObject o = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).type(new JOSEObjectType("emcl+jws"))
                    .criticalParams(Set.of("emcl")).customParam("emcl", emcl).build(), new Payload(pay));
            o.sign(new ECDSASigner(ECKey.parse(ref.get("es_priv").toString())));
            return o.serialize();
        });
        tryp(np, "jws-ed25519", () -> {
            JWSObject o = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.Ed25519).build(), new Payload(pay));
            o.sign(new Ed25519Signer(OctetKeyPair.parse(ref.get("ed_priv").toString())));
            return o.serialize();
        });
        tryp(np, "jws-rfc7797-detached", () -> {
            JWSObject o = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).base64URLEncodePayload(false)
                    .criticalParams(Set.of("b64")).build(), new Payload(pay));
            o.sign(new ECDSASigner(ECKey.parse(ref.get("es_priv").toString())));
            return o.serialize(true);
        });
        tryp(np, "jwe-p256", () -> {
            JWEObject o = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM)
                    .criticalParams(Set.of("emcl")).customParam("emcl", emcl).build(), new Payload(pay));
            o.encrypt(new ECDHEncrypter(ECKey.parse(ref.get("p256_enc_pub").toString())));
            return o.serialize();
        });
        tryp(np, "jwe-x25519", () -> {
            JWEObject o = new JWEObject(new JWEHeader.Builder(JWEAlgorithm.ECDH_ES, EncryptionMethod.A256GCM)
                    .criticalParams(Set.of("emcl")).customParam("emcl", emcl).build(), new Payload(pay));
            o.encrypt(new X25519Encrypter(OctetKeyPair.parse(ref.get("x_enc_pub").toString())));
            return o.serialize();
        });
        JsonObject nr = new JsonObject();
        nr.addProperty("library", "nimbus-jose-jwt"); nr.addProperty("version", "10.11.1 (+ Tink 1.24.0 for OKP)");
        nr.addProperty("language", "Java (OpenJDK " + System.getProperty("java.version") + ")");
        nr.add("results", runAll(cases, Run::nimbus)); nr.add("produced", np);
        JsonArray nn = new JsonArray();
        nn.add("Low-level verifiers/decrypters have no algorithm allow-list; harness checked alg/enc against the case allow-list before calling Nimbus (DefaultJOSEProcessor key selectors provide this in Nimbus)");
        nr.add("notes", nn);
        Files.writeString(Path.of(a[1], "nimbus.json"), nr.toString());

        // jose4j
        JsonObject jp = new JsonObject();
        tryp(jp, "jws-es256-crit", () -> {
            JsonWebSignature s = new JsonWebSignature();
            s.setPayloadBytes(pay); s.setAlgorithmHeaderValue("ES256"); s.setHeader("typ", "emcl+jws");
            s.getHeaders().setObjectHeaderValue("emcl", emcl); s.setCriticalHeaderNames("emcl");
            s.setKey(PublicJsonWebKey.Factory.newPublicJwk(ref.get("es_priv").toString()).getPrivateKey());
            return s.getCompactSerialization();
        });
        tryp(jp, "jws-ed25519", () -> {
            JsonWebSignature s = new JsonWebSignature();
            s.setPayloadBytes(pay); s.setAlgorithmHeaderValue("Ed25519");
            s.setKey(PublicJsonWebKey.Factory.newPublicJwk(ref.get("ed_priv").toString()).getPrivateKey());
            return s.getCompactSerialization();
        });
        tryp(jp, "jws-rfc7797-detached", () -> {
            JsonWebSignature s = new JsonWebSignature();
            s.setPayloadBytes(pay); s.setAlgorithmHeaderValue("ES256"); s.setEncodedPayload(null);
            s.getHeaders().setObjectHeaderValue("b64", false); s.setCriticalHeaderNames("b64");
            s.setKey(PublicJsonWebKey.Factory.newPublicJwk(ref.get("es_priv").toString()).getPrivateKey());
            return s.getDetachedContentCompactSerialization();
        });
        for (String[] p : new String[][]{{"jwe-p256", "p256_enc_pub"}, {"jwe-x25519", "x_enc_pub"}}) {
            tryp(jp, p[0], () -> {
                JsonWebEncryption e = new JsonWebEncryption();
                e.setPlaintext(pay); e.setAlgorithmHeaderValue("ECDH-ES"); e.setEncryptionMethodHeaderParameter("A256GCM");
                e.getHeaders().setObjectHeaderValue("emcl", emcl); e.setCriticalHeaderNames("emcl");
                e.setKey(PublicJsonWebKey.Factory.newPublicJwk(ref.get(p[1]).toString()).getPublicKey());
                return e.getCompactSerialization();
            });
        }
        JsonObject jr = new JsonObject();
        jr.addProperty("library", "jose4j"); jr.addProperty("version", "0.9.7");
        jr.addProperty("language", "Java (OpenJDK " + System.getProperty("java.version") + ")");
        jr.add("results", runAll(cases, Run::jose4j)); jr.add("produced", jp);
        Files.writeString(Path.of(a[1], "jose4j.json"), jr.toString());
    }
}
