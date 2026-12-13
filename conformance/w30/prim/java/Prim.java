import com.google.gson.*;
import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import javax.crypto.Cipher;
import javax.crypto.spec.*;

public class Prim {
    static byte[] h(JsonObject t, String k) { return HexFormat.of().parseHex(t.get(k).getAsString()); }
    interface F { boolean f(JsonObject t) throws Exception; }
    static JsonArray run(JsonArray a, F f) {
        JsonArray r = new JsonArray();
        for (JsonElement e : a) { JsonObject t = e.getAsJsonObject(); boolean ok; try { ok = f.f(t); } catch (Throwable x) { ok = false; }
            JsonArray p = new JsonArray(); p.add(t.get("id")); p.add(ok ? "accept" : "reject"); r.add(p); }
        return r;
    }
    public static void main(String[] a) throws Exception {
        JsonObject v = JsonParser.parseString(Files.readString(Path.of(a[0]))).getAsJsonObject();
        JsonObject res = new JsonObject();
        // Nimbus ECDSAVerifier: checks 64-byte R||S, transcodes to DER, JCA SHA256withECDSA. P1363 format here is the JCA equivalent.
        res.add("ecdsa", run(v.getAsJsonArray("ecdsa"), t -> {
            byte[] sig = h(t, "sig"); if (sig.length != 64) return false;
            PublicKey pk = KeyFactory.getInstance("EC").generatePublic(new X509EncodedKeySpec(h(t, "spki")));
            Signature s = Signature.getInstance("SHA256withECDSAinP1363Format"); s.initVerify(pk); s.update(h(t, "msg")); return s.verify(sig); }));
        // Nimbus Ed25519Verifier uses Tink
        res.add("ed25519", run(v.getAsJsonArray("ed25519"), t -> {
            try { new com.google.crypto.tink.subtle.Ed25519Verify(h(t, "pub")).verify(h(t, "sig"), h(t, "msg")); return true; }
            catch (GeneralSecurityException e) { return false; } }));
        // jose4j uses the JDK EdDSA provider
        res.add("ed25519_jdk", run(v.getAsJsonArray("ed25519"), t -> {
            byte[] pub = h(t, "pub"); if (pub.length != 32) return false;
            byte[] spki = HexFormat.of().parseHex("302a300506032b6570032100" + t.get("pub").getAsString());
            PublicKey pk = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
            Signature s = Signature.getInstance("Ed25519"); s.initVerify(pk); s.update(h(t, "msg")); return s.verify(h(t, "sig")); }));
        res.add("aesgcm", run(v.getAsJsonArray("aesgcm"), t -> {
            Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
            c.init(Cipher.DECRYPT_MODE, new SecretKeySpec(h(t, "key"), "AES"), new GCMParameterSpec(128, h(t, "iv")));
            c.updateAAD(h(t, "aad"));
            byte[] ct = h(t, "ct"), tag = h(t, "tag"), in = new byte[ct.length + tag.length];
            System.arraycopy(ct, 0, in, 0, ct.length); System.arraycopy(tag, 0, in, ct.length, tag.length);
            return Arrays.equals(c.doFinal(in), h(t, "msg")); }));
        JsonObject o = new JsonObject();
        o.addProperty("backend", "OpenJDK " + System.getProperty("java.version") + " SunEC/SunJCE + Tink 1.24.0 (Nimbus uses JCA for ECDSA/AES and Tink for Ed25519; jose4j uses JCA incl. JDK Ed25519)");
        o.add("results", res);
        Files.writeString(Path.of(a[1]), o.toString());
    }
}
