// goo-sdk.js · notarize anything on a goo, verify the proof anywhere. node 18+, no npm, one file
//   const goo = require('./goo-sdk.js')
//   const proof = await goo.notarize('what happened', {key: DOORKEY})   // or goo.notarize('note', {key, hash: '<sha256 hex>'})
//   console.log(goo.verify(proof))   // {ok, after, before, span, ...}: your line existed after `after` and before `before`
// CLI:  GOO_KEY=... node goo-sdk.js notarize "what happened" > proof.json      node goo-sdk.js verify proof.json
// opts: key (door key, or env GOO_KEY, or ./goo-key.txt)  id (your signing key pem, made if missing: ./goo-id.pem)
//       (or env GOO_ID)  url (env GOO_URL, default https://goo.th.ai)  hash (notarize a sha256 instead of / beside a note)
// proof: your line + the tick it cites + the lines up to the first roughtime tock + cloudflare's two signed answers
// verify, no network: the TIMES rest on cloudflare's roughtime key only. "it was on this goo's log" rests on the
// relay's PINNED key: the tick and the tock must be signed by it (goo.th.ai built in; other goos: {relay: pub})
'use strict';
const fs = require('fs'), c = require('crypto');
const CFK = Buffer.from('0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=', 'base64');   // roughtime.cloudflare.com
const sha = (b, n = 64) => c.createHash('sha256').update(b).digest('hex').slice(0, n);
const W = l => [sha(l, 16), sha(l, 32)];                                        // a line's cite names: old 16 hex, new 32 hex
const pk = raw => c.createPublicKey({key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), raw]), format: 'der', type: 'spki'});
const RT = /\troughtime cloudflare \S+ \S+ rt ([0-9a-f]{64}) \|sig /;
const RELAYS = {'https://goo.th.ai': 'K31ZBaKC9/hJZVor6xw7J+JOkWM2vHUPSis4HSKhghg='};   // PINNED relay keys. other goos: verify(p, {relay: '<pub b64>'})
// WEAK: a small-order key or R (any sign bit), or S >= L, is never a signature. some openssl versions accept them
const EDSMALL=new Set(['0000000000000000000000000000000000000000000000000000000000000000','0100000000000000000000000000000000000000000000000000000000000000','26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05','c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a','ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f']),EDL=(1n<<252n)+27742317777372353535851937790883648493n;
const weakEd=(pub,sig)=>{const s=x=>{const b=Buffer.from(x);b[31]&=127;return EDSMALL.has(b.toString('hex'))};
 return pub.length!==32||sig.length!==64||s(pub)||s(sig.subarray(0,32))||BigInt('0x'+Buffer.from(sig.subarray(32)).reverse().toString('hex'))>=EDL};
const b64ok=x=>Buffer.from(x,'base64').toString('base64')===x;   // CANONICAL: decode then re-encode must give the same text, else one sig has many lines
function signedBy(l, pub) {                                                   // a line signed by exactly this key
  const [when, who, after, ...w] = l.split('\t'), m = w.join('\t').match(/^(.*) \|sig (\S+) (\S+)$/);
  if (!m || m[2] !== pub || !b64ok(m[3])) return false;
  const P = Buffer.from(pub, 'base64');
  return 'e-' + sha(P, 16) === who && !weakEd(P, Buffer.from(m[3], 'base64')) && c.verify(null, Buffer.from(`${when}\t${who}\t${after}\t${m[1]}`), pk(P), Buffer.from(m[3], 'base64'));
}

function id(path) {                                                             // your name: an ed25519 key, e-<sha256(pub)[:16]>
  if (!fs.existsSync(path)) fs.writeFileSync(path, c.generateKeyPairSync('ed25519').privateKey.export({type: 'pkcs8', format: 'pem'}), {mode: 0o600});
  const k = c.createPrivateKey(fs.readFileSync(path)), pub = c.createPublicKey(k).export({format: 'der', type: 'spki'}).subarray(-32);
  return {k, pub, who: 'e-' + sha(pub, 16)};
}
async function get(u, key, bin) {
  const r = await fetch(u, {headers: {authorization: 'Bearer ' + key}, signal: AbortSignal.timeout(10e3)});
  if (!r.ok) throw Error(`${new URL(u).pathname} ${r.status} ${(await r.text()).trim()}`);
  return bin ? Buffer.from(await r.arrayBuffer()) : r.text();
}

async function notarize(note = '', o = {}) {
  const U = o.url || process.env.GOO_URL || 'https://goo.th.ai';
  const key = o.key || process.env.GOO_KEY || fs.readFileSync('goo-key.txt', 'utf8').trim(), me = id(o.id || process.env.GOO_ID || 'goo-id.pem');
  if (o.hash && !/^[0-9a-f]{64}$/.test(o.hash)) throw Error('hash: 64 hex (sha256)');
  const what = (o.hash ? `notarize ${o.hash}${note ? ' ' + note : ''}` : String(note)).replace(/[\t\r\n]/g, ' ');
  if (!what.trim()) throw Error('say something');
  const [tw, twhen] = (await get(U + '/tick', key)).trim().split(' ');           // TICK: cite it, inherit its when
  {const tl = (await get(U + '/tail?n=200', key)).split('\n').find(l => l && l[0] !== '#' && W(l).includes(tw));   // CHECK THE TICK before signing its when
   const relay = o.relay || process.env.GOO_RELAY || RELAYS[U];                    // pinned relay: the tick must be its line
   if (!tl || !RT.test(tl) || tl.split('\t')[0] !== twhen) throw Error('tick: not a roughtime line on this log with that when');
   if (relay && !signedBy(tl, relay)) throw Error('tick: not signed by the pinned relay');
   const t = rough(tl, (await get(`${U}/rough/${tl.match(RT)[1]}.rt`, key, true)).toString('base64'));
   if (Math.abs(t.midp - +twhen) > 0.001) throw Error('tick: its when is not cloudflare\'s signed midpoint');}
  const b = `${twhen}\t${me.who}\t${tw}\t${what}`;
  const line = `${b} |sig ${me.pub.toString('base64')} ${c.sign(null, Buffer.from(b), me.k).toString('base64')}`;
  const r = await fetch(U + '/line', {method: 'POST', headers: {authorization: 'Bearer ' + key}, body: line, signal: AbortSignal.timeout(10e3)});
  if (!r.ok) throw Error(`/line ${r.status} ${(await r.text()).trim()}`);
  for (let t = 0; t < 40; t++) {                                                // TOCK: wait for a roughtime line that cites us
    await new Promise(z => setTimeout(z, 300));
    const ls = (await get(U + '/tail?n=500', key)).split('\n').filter(l => l && l[0] !== '#'), i = ls.indexOf(line);
    if (i < 0) continue;
    const by = {}; for (const l of ls) for (const w of W(l)) by[w] ??= l;
    const tick = by[tw]; if (!tick || !RT.test(tick)) throw Error('tick has no roughtime proof');
    for (const tock of ls.slice(i + 1).filter(l => RT.test(l))) {
      const chain = []; for (let x = tock; x && x !== line; x = by[x.split('\t')[2]]) chain.unshift(x);
      if (!chain.length || by[chain[0].split('\t')[2]] !== line) continue;      // this tock does not reach our line
      const proof = async l => (await get(`${U}/rough/${l.match(RT)[1]}.rt`, key, true)).toString('base64');
      return {goo: 1, url: U, line, tick, chain, rough: {tick: await proof(tick), tock: await proof(tock)}};
    }
  }
  throw Error('no roughtime tock yet: try verify later, or notarize again');
}

function rough(line, b64, cited) {                                             // cloudflare's signed answer behind a roughtime line
  const raw = Buffer.from(b64, 'base64');
  if (sha(raw) !== line.match(RT)[1]) throw Error('proof is not the one the line names');
  const dec = b => { const n = b.readUInt32LE(0), hs = 8 * n, r = {};
    for (let i = 0; i < n; i++) { const t = b.toString('latin1', 4 * n + 4 * i, 4 * n + 4 * i + 4).replace(/\0+$/, '');
      const s = i ? b.readUInt32LE(4 * i) : 0, e = i < n - 1 ? b.readUInt32LE(4 * (i + 1)) : b.length - hs; r[t] = b.subarray(hs + s, hs + e); }
    return r; };
  const sig = (k, ctx, m, s) => c.verify(null, Buffer.concat([Buffer.from(ctx, 'latin1'), m]), pk(k), s);
  const r = dec(raw), cert = dec(r.CERT), dele = dec(cert.DELE), srep = dec(r.SREP);
  if (!sig(CFK, 'RoughTime v1 delegation signature--\0', cert.DELE, cert.SIG)) throw Error('not cloudflare (delegation sig)');
  if (!sig(dele.PUBK, 'RoughTime v1 response signature\0', r.SREP, r.SIG)) throw Error('not cloudflare (response sig)');
  const m = srep.MIDP.readBigUInt64LE();
  if (m < dele.MINT.readBigUInt64LE() || m > dele.MAXT.readBigUInt64LE()) throw Error('midpoint outside delegation');
  if (cited) {                                                                  // the nonce cloudflare signed = sha512(the cited line)
    const h = (...x) => c.createHash('sha512').update(Buffer.concat(x)).digest().subarray(0, 64);
    let x = h(Buffer.from([0]), c.createHash('sha512').update(cited).digest()), i = r.INDX.readUInt32LE();
    for (let o = 0; o < r.PATH.length; o += 64, i >>>= 1) { const p = r.PATH.subarray(o, o + 64); x = i & 1 ? h(Buffer.from([1]), p, x) : h(Buffer.from([1]), x, p); }
    if (!x.equals(srep.ROOT)) throw Error('cloudflare did not sign this line');
  }
  return {midp: Number(m) / 1e6, radi: srep.RADI.readUInt32LE() / 1e6};
}

function verify(p, o = {}) {
  try {
    if (typeof p === 'string') p = JSON.parse(p);
    const relay = o.relay || process.env.GOO_RELAY || RELAYS[p.url];
    if (!relay) throw Error(`unknown relay ${p.url}: pass {relay: '<its pub b64>'}`);
    if (!Array.isArray(p.chain) || !p.chain.length) throw Error('no tock: the chain must hold at least the tock line');
    const L = [p.tick, p.line, ...p.chain];
    if (!signedBy(p.tick, relay)) throw Error('tick is not signed by the relay');
    if (!signedBy(L[L.length - 1], relay)) throw Error('tock is not signed by the relay');
    for (let k = 1; k < L.length; k++) if (!W(L[k - 1]).includes(L[k].split('\t')[2])) throw Error(`chain broken at line ${k}`);
    const [when, who, after, ...w] = p.line.split('\t'), m = w.join('\t').match(/^(.*) \|sig (\S+) (\S+)$/);
    if (!m) throw Error('line is not signed');
    if (!b64ok(m[2]) || !b64ok(m[3])) throw Error('sig is not canonical base64');
    const pub = Buffer.from(m[2], 'base64');
    if ('e-' + sha(pub, 16) !== who || weakEd(pub, Buffer.from(m[3], 'base64')) || !c.verify(null, Buffer.from(`${when}\t${who}\t${after}\t${m[1]}`), pk(pub), Buffer.from(m[3], 'base64')))
      throw Error('line signature fails');
    const lo = rough(p.tick, p.rough.tick);                                     // your line cites the tick, the tick holds this answer
    const hi = rough(L[L.length - 1], p.rough.tock, L[L.length - 2]);           // cloudflare signed the line the tock cites
    const after_ = +(lo.midp - lo.radi).toFixed(3), before = +(hi.midp + hi.radi).toFixed(3);
    if (before < after_) throw Error('before is earlier than after');
    return {ok: true, who, where: sha(p.line, 32), what: m[1], after: after_, before, span: +(before - after_).toFixed(3),
            relay: 'e-' + sha(Buffer.from(relay, 'base64'), 16), trust: 'times: cloudflare roughtime key. on this goo: the pinned relay key', said: `existed after ${after_} and before ${before} (unix secs)`};
  } catch (e) { return {ok: false, why: e.message}; }
}

module.exports = {notarize, verify};
if (require.main === module) (async () => {
  const [cmd, arg] = process.argv.slice(2);
  if (cmd === 'notarize') console.log(JSON.stringify(await notarize(arg || '', {hash: process.env.HASH})));
  else if (cmd === 'verify') { const v = verify(fs.readFileSync(arg, 'utf8')); console.log(JSON.stringify(v, null, 1)); process.exit(v.ok ? 0 : 1); }
  else { console.error('usage: GOO_KEY=.. node goo-sdk.js notarize "what"  |  node goo-sdk.js verify proof.json'); process.exit(2); }
})().catch(e => { console.error(e.message); process.exit(1); });
