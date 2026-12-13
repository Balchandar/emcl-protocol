import fs from 'node:fs';
import * as jose from 'jose';

const data = JSON.parse(fs.readFileSync(process.argv[2], 'utf8'));
const hex = (h) => Buffer.from(h, 'hex');
const out = [];

for (const c of data.cases) {
  const r = { id: c.id };
  try {
    const alg = c.kind === 'jws' ? (c.algs ? c.algs[0] : undefined) : undefined;
    const key = await jose.importJWK(c.key, c.kind === 'jws' ? (c.key.alg || jwsAlgFor(c)) : 'ECDH-ES');
    const crit = Object.fromEntries(c.crit.filter((k) => k !== 'b64').map((k) => [k, true]));
    let got;
    if (c.kind === 'jws') {
      const opts = { crit };
      if (c.algs) opts.algorithms = c.algs;
      if (c.detached) {
        const [h, , s] = c.token.split('.');
        const res = await jose.flattenedVerify({ protected: h, payload: hex(c.detached), signature: s }, key, opts);
        got = Buffer.from(res.payload);
      } else {
        const res = await jose.compactVerify(c.token, key, opts);
        got = Buffer.from(res.payload);
      }
    } else {
      const opts = { crit, maxDecompressedLength: 0 };
      if (c.algs) { opts.keyManagementAlgorithms = c.algs; opts.contentEncryptionAlgorithms = c.encs; }
      const res = await jose.compactDecrypt(c.token, key, opts);
      got = Buffer.from(res.plaintext);
    }
    r.result = c.pt != null && !got.equals(hex(c.pt)) ? 'wrong-payload' : 'accept';
  } catch (e) {
    r.result = 'reject'; r.err = `${e.name}: ${e.message}`.slice(0, 200);
  }
  out.push(r);
}

// importJWK needs an alg hint for EC/OKP keys; use the header alg so the library's own checks run.
function jwsAlgFor(c) {
  try {
    const h = JSON.parse(Buffer.from(c.token.split('.')[0], 'base64url'));
    return h.alg;
  } catch { return 'ES256'; }
}

const ref = data.ref; const pay = hex(data.payload);
const emcl = { v: '1.0', iss: 'https://agent.example/client', tnt: 'acme' };
const prod = {};
async function tryp(name, fn) { try { prod[name] = await fn(); } catch (e) { prod[name] = { error: `${e.name}: ${e.message}` }; } }
await tryp('jws-es256-crit', async () => new jose.CompactSign(pay)
  .setProtectedHeader({ alg: 'ES256', typ: 'emcl+jws', crit: ['emcl'], emcl })
  .sign(await jose.importJWK(ref.es_priv, 'ES256'), { crit: { emcl: true } }));
await tryp('jws-ed25519', async () => new jose.CompactSign(pay).setProtectedHeader({ alg: 'Ed25519' })
  .sign(await jose.importJWK(ref.ed_priv, 'Ed25519')));
await tryp('jws-rfc7797-detached', async () => {
  const f = await new jose.FlattenedSign(pay).setProtectedHeader({ alg: 'ES256', b64: false, crit: ['b64'] })
    .sign(await jose.importJWK(ref.es_priv, 'ES256'));
  return `${f.protected}..${f.signature}`;
});
for (const [n, k] of [['jwe-p256', 'p256_enc_pub'], ['jwe-x25519', 'x_enc_pub']]) {
  await tryp(n, async () => new jose.CompactEncrypt(pay)
    .setProtectedHeader({ alg: 'ECDH-ES', enc: 'A256GCM', crit: ['emcl'], emcl })
    .encrypt(await jose.importJWK(ref[k], 'ECDH-ES'), { crit: { emcl: true } }));
}
const version = JSON.parse(fs.readFileSync(new URL('./node_modules/jose/package.json', import.meta.url))).version;
fs.writeFileSync(process.argv[3], JSON.stringify({
  library: 'jose (panva)', version, language: `TypeScript/JavaScript (Node ${process.version})`,
  results: out, produced: prod,
  notes: ['zip rejected only with maxDecompressedLength: 0 (default accepts DEF up to 250 kB)'],
}));
