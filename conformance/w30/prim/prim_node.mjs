import fs from 'node:fs';
const v = JSON.parse(fs.readFileSync(process.argv[2])); const res = {};
const subtle = globalThis.crypto.subtle; const h = (s) => Buffer.from(s, 'hex');
async function run(name, fn) { const r = []; for (const t of v[name]) { try { const ok = await fn(t); r.push([t.id, ok ? 'accept' : 'reject']); } catch { r.push([t.id, 'reject']); } } res[name] = r; }
await run('ecdsa', async (t) => { const k = await subtle.importKey('spki', h(t.spki), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']); return subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, k, h(t.sig), h(t.msg)); });
await run('ed25519', async (t) => { const k = await subtle.importKey('raw', h(t.pub), { name: 'Ed25519' }, false, ['verify']); return subtle.verify({ name: 'Ed25519' }, k, h(t.sig), h(t.msg)); });
await run('aesgcm', async (t) => { const k = await subtle.importKey('raw', h(t.key), 'AES-GCM', false, ['decrypt']); const pt = Buffer.from(await subtle.decrypt({ name: 'AES-GCM', iv: h(t.iv), additionalData: h(t.aad), tagLength: 128 }, k, Buffer.concat([h(t.ct), h(t.tag)]))); return pt.equals(h(t.msg)); });
fs.writeFileSync(process.argv[3], JSON.stringify({ backend: `Node ${process.version} WebCrypto (used by jose)`, results: res }));
