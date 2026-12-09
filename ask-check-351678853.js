#!/usr/bin/env node
// ask-check  g0 351678853 (e- ed25519 + n- nostr; was 351685091)  reads ask-log, scores frames
// whens may be fractional (ms). spans print to 3 decimals: S(x)
// span: the time between the signed line you cited and the first signed line that cited you
// prints WIN, WOW (worth gained per hour, last hour, and its slope), RICH
// WIN is the narrowest player span: partly luck, posting just before a tick. SPAN median is the honest number
// usage: CLOCKS=e-..,e-.. [STAFF=e-..,e-..] [TAIL=20000] node ask-check-*.js [ask-log-*.txt] [more logs]
// MANY LOGS (log of logs): pass each log as its own file, never cat them. FWD is judged inside one log only:
//   there the relay's order is a witness. across logs, cited lines are put before their citers
// TAIL=N checks only the last N lines. cites into the cut-off part read as no-after
// tocks are transitive: whoever cites your citer cites you
// AHEAD: when later than the next line that cites you. you
//        claimed a time after you were already seen
// EARLY: when earlier than any honest when up your after path
// NOISE: when more than a day from its neighbours on both sides
// ahead, early, noise stay in order. they are not witnesses
// no verdicts. a clock leaned one way. the check says which
// SIGNED: a frame counts only if lo and hi are both signed lines
// signed = who in CLOCKS (keyed names later). unsigned whens order only
// AHEAD by signed evidence below you, transitive
// a signed line is never EARLY and always counts as a kid: its when is signed
// a clock is never a frame end for its own lines. self-tock is no tock
// kids = lines that cite you. down = everyone below you, bitset per line
const fs=require('fs'),c=require('crypto');
const FS=process.argv.slice(2);const f=FS[0]||fs.readdirSync('.').filter(x=>/^ask-log-\d+\.txt$/.test(x)).sort().pop();
if(!f){console.log('no ask-log');process.exit(1)}
const CLOCKS=new Set((process.env.CLOCKS||'roughtime').split(','));
// KEYED: who = e-<16 hex of sha256(pubkey)>, what ends with " |sig <pub b64> <sig b64>"
// sig is ed25519 over "when\twho\tafter\t<what before |sig>". a good sig makes the line signed
// a bad sig or a pub that does not hash to who: FAKEKEY, never a witness
// WEAK: a small-order key or R (any sign bit), or S >= L, is never a signature. some openssl versions accept them
const EDSMALL=new Set(['0000000000000000000000000000000000000000000000000000000000000000','0100000000000000000000000000000000000000000000000000000000000000','26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05','c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a','ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f']),EDL=(1n<<252n)+27742317777372353535851937790883648493n;
const weakEd=(pub,sig)=>{const s=x=>{const b=Buffer.from(x);b[31]&=127;return EDSMALL.has(b.toString('hex'))};
 return pub.length!==32||sig.length!==64||s(pub)||s(sig.subarray(0,32))||BigInt('0x'+Buffer.from(sig.subarray(32)).reverse().toString('hex'))>=EDL};
// NOSTR: who = n-<16 hex of sha256(32-byte x-only pubkey)>, what ends with " |nostr <pub 64 hex> <created_at> <sig 128 hex>"
// the sig is BIP340 schnorr (secp256k1) over a nostr event id: sha256 of [0,pub,created_at,2038,[],"when\twho\tafter\t<what before |nostr>"]
// kind 2038: not a feed kind, so a goo line never shows as a note. any NIP-07 signer (nos2x, alby..) can sign it
// lowercase hex and a plain created_at only: one sig, one line. schnorr below = BIP340 verify, all 19 official vectors pass
const NKIND=2038,NOSTR=/^(.*) \|nostr ([0-9a-f]{64}) (0|[1-9][0-9]{0,11}) ([0-9a-f]{128})$/;
const schnorrOk=(()=>{
const P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2Fn;
const N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141n;
const G = [0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798n, 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8n];
const md = (a, m = P) => { const r = a % m; return r < 0n ? r + m : r };
const pw = (b, e, m = P) => { let r = 1n; b = md(b, m); while (e > 0n) { if (e & 1n) r = r * b % m; b = b * b % m; e >>= 1n } return r };
const int = b => BigInt('0x' + (b.length ? Buffer.from(b).toString('hex') : '0'));
const b32 = x => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
const sha = (...bs) => c.createHash('sha256').update(Buffer.concat(bs)).digest();
const tagged = (tag, ...bs) => { const t = sha(Buffer.from(tag)); return sha(t, t, ...bs) };
// jacobian points [X, Y, Z], Z = 0n is infinity. y^2 = x^3 + 7
const INF = [0n, 1n, 0n];
const dbl = ([X, Y, Z]) => { if (Z === 0n || Y === 0n) return INF;
  const S = md(4n * X * Y * Y), M = md(3n * X * X), X3 = md(M * M - 2n * S);
  return [X3, md(M * (S - X3) - 8n * Y * Y * Y * Y), md(2n * Y * Z)] };
const add = (p, q) => { if (p[2] === 0n) return q; if (q[2] === 0n) return p;
  const [X1, Y1, Z1] = p, [X2, Y2, Z2] = q, Z1s = Z1 * Z1 % P, Z2s = Z2 * Z2 % P;
  const U1 = X1 * Z2s % P, U2 = X2 * Z1s % P, S1 = Y1 * Z2s * Z2 % P, S2 = Y2 * Z1s * Z1 % P;
  if (U1 === U2) return S1 === S2 ? dbl(p) : INF;
  const H = md(U2 - U1), R = md(S2 - S1), H2 = H * H % P, H3 = H2 * H % P, X3 = md(R * R - H3 - 2n * U1 * H2);
  return [X3, md(R * (U1 * H2 - X3) - S1 * H3), H * Z1 * Z2 % P] };
const mul = (k, p) => { let r = INF; for (let i = BigInt(k.toString(2).length) - 1n; i >= 0n; i--) { r = dbl(r); if ((k >> i) & 1n) r = add(r, p) } return r };
const aff = ([X, Y, Z]) => { if (Z === 0n) return null; const zi = pw(Z, P - 2n), zi2 = zi * zi % P; return [X * zi2 % P, Y * zi2 * zi % P] };
const liftX = x => { if (x >= P) return null; const y2 = md(x * x * x + 7n), y = pw(y2, (P + 1n) / 4n); if (y * y % P !== y2) return null; return [x, y & 1n ? P - y : y] };
// schnorrOk(pub 32 bytes x-only, msg bytes, sig 64 bytes) -> true | false. any bad input = false, never throws
function schnorrOk(pub, msg, sig) {
  try {
    pub = Buffer.from(pub); sig = Buffer.from(sig); msg = Buffer.from(msg);
    if (pub.length !== 32 || sig.length !== 64) return false;
    const Pt = liftX(int(pub)); if (!Pt) return false;
    const r = int(sig.subarray(0, 32)), s = int(sig.subarray(32));
    if (r >= P || s >= N) return false;
    const e = md(int(tagged('BIP0340/challenge', sig.subarray(0, 32), pub, msg)), N);
    const R = aff(add(mul(s, [G[0], G[1], 1n]), mul(md(N - e, N), [Pt[0], Pt[1], 1n])));
    return !!R && (R[1] & 1n) === 0n && R[0] === r;
  } catch (e) { return false }
}
return schnorrOk})();
const b64ok=x=>Buffer.from(x,'base64').toString('base64')===x;   // CANONICAL: decode then re-encode must give the same text, else one sig has many lines
const keyed=r=>{const n=r.what.match(NOSTR);if(n){const pub=Buffer.from(n[2],'hex');
  const id=c.createHash('sha256').update(JSON.stringify([0,n[2],+n[3],NKIND,[],`${r.whenS}\t${r.who}\t${r.after}\t${n[1]}`])).digest();
  const ok='n-'+c.createHash('sha256').update(pub).digest('hex').slice(0,16)===r.who&&schnorrOk(pub,id,Buffer.from(n[4],'hex'));r.keyok=ok;r.fakekey=!ok;return}
 const m=r.what.match(/^(.*) \|sig (\S+) (\S+)$/);if(!m)return;
 if(!(b64ok(m[2])&&b64ok(m[3]))){r.keyok=false;r.fakekey=true;return}   // a re-encoded sig: same fact, different line. FAKEKEY
 try{const pub=Buffer.from(m[2],'base64');const id='e-'+c.createHash('sha256').update(pub).digest('hex').slice(0,16);
  const key=c.createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),pub]),format:'der',type:'spki'});
  const ok=id===r.who&&!weakEd(pub,Buffer.from(m[3],'base64'))&&c.verify(null,Buffer.from(`${r.whenS}\t${r.who}\t${r.after}\t${m[1]}`),key,Buffer.from(m[3],'base64'));
  r.keyok=ok;r.fakekey=!ok}catch(e){r.keyok=false;r.fakekey=true}};
// a key proves WHO wrote a line, never WHEN. keyed lines are identities, not clocks.
// a clock is a name in CLOCKS. to make a key a clock, list its e-<hash> in CLOCKS
// a clock is a name in CLOCKS whose signature checks. the name alone is a word anyone can type
const signed=r=>CLOCKS.has(r.who)&&r.keyok===true;
const TAIL=+(process.env.TAIL||0);
// STAFF: keys that run the place (watch, ots receipts). they witness and are weighed, but never win and are not clocks
const STAFF=new Set((process.env.STAFF||'').split(',').filter(Boolean));
const S=x=>+(+x).toFixed(3);   // secs to ms, no float dust
const H=s=>c.createHash('sha256').update(s).digest('hex').slice(0,16);
const LOGS=FS.length>1?FS:[f];
let L=LOGS.flatMap((p,src)=>{const ls=fs.readFileSync(p,'utf8').split('\n').filter(l=>l&&l[0]!=='#');return (LOGS.length>1?ls:ls.slice(TAIL?-TAIL:0)).map((l,j)=>{
 const [when,who,after,...w]=l.split('\t');
 return {src,j,i:j,when:+when,whenS:when,who,after,what:w.join('\t'),where:H(l),w32:c.createHash('sha256').update(l).digest('hex').slice(0,32),kids:[]}})});   // src = which log, j = place in it   // whenS: the when as written, for sigs
// SIGCACHE: a signature never changes. verified wheres go to <log>.sigs, one per line: where ok|bad
const sigf=f+'.sigs';const sigc={};try{for(const l of fs.readFileSync(sigf,'utf8').split('\n')){const [w,v]=l.split(' ');if(w)sigc[w]=v}}catch(e){}
let sigNew='';
for(const r of L){const m=r.what.match(/ \|(sig \S+ \S+|nostr \S+ \S+ \S+)$/);if(!m)continue;
 if(r.where in sigc){r.keyok=sigc[r.where]==='ok';r.fakekey=!r.keyok}else{keyed(r);sigNew+=`${r.where} ${r.keyok?'ok':'bad'}\n`}}
if(sigNew&&LOGS.length===1)try{fs.appendFileSync(sigf,sigNew)}catch(e){}
// duplicates: the same text twice has one where. the first one is the line, the rest are copies
// CITES: after may be 16 hex (old lines) or 32 hex (new). every line is indexed under both. a copy = same 32 hex
const byW={};for(const r of L){if(byW[r.w32])r.dup=true;else{byW[r.w32]=r;if(!byW[r.where])byW[r.where]=r}}
// FWD: after points at a line later in the log. you cited what did not exist yet. not a cite
for(const r of L){const a=byW[r.after];if(a&&a.src===r.src&&a.j>=r.j){r.fwd=true;r.after='-'}}   // inside one log only
// many logs: cited lines first. walk up each line's afters (a loop: chains run thousands deep), emit oldest first
if(LOGS.length>1){const o=[],seen=new Set();for(const r of L){const st=[];for(let x=r;x&&!seen.has(x);x=byW[x.after]){seen.add(x);st.push(x)}while(st.length)o.push(st.pop())}L=o}
L.forEach((r,i)=>r.i=i);
// NAMECLASH: a e- name is only a LABEL for a full key (the full pub rides in every signed line). the first full key seen
// wearing a label owns it. a later DIFFERENT key whose sha256 starts with the same label (2^64 work) is NAMECLASH:
// renamed apart (e-label~<more hex>), never a clock, never a witness, earns nothing. hold the unique, show the label
const owner={};for(const r of L){if(r.keyok!==true)continue;const n=r.what.match(NOSTR),m=r.what.match(/ \|sig (\S+) \S+$/);
 const full=c.createHash('sha256').update(n?Buffer.from(n[2],'hex'):Buffer.from(m[1],'base64')).digest('hex');
 if(!(r.who in owner))owner[r.who]=full;else if(owner[r.who]!==full){r.nameclash=true;r.who=r.who+'~'+full.slice(16,24)}}
for(const r of L){const a=byW[r.after];if(a)a.kids.push(r)}
// NOISE: more than a day off the 5 lines just before you AND the 5 just after (median of each side). a log lives for years
// and sleeps: across a sleep one side jumps a day, the other side still agrees. a lone wild when disagrees with both
const whens=L.map(r=>r.when);const med=a=>{a=a.slice().sort((x,y)=>x-y);return a[a.length>>1]};
const off=(r,a)=>a.length?Math.abs(r.when-med(a))>86400:null;
for(const r of L){const b=off(r,whens.slice(Math.max(0,r.i-5),r.i)),f=off(r,whens.slice(r.i+1,r.i+6));r.noise=b!==false&&f!==false&&(b||f)===true; r.ahead=false}
// AHEAD: you claimed a when later than a SIGNED line anywhere below you.
// signed evidence only, transitive, so friends who inherit your claim cannot shield you
// and enemies who contradict you with an unsigned clock cannot be blamed for it
for(let i=L.length-1;i>=0;i--){const r=L[i];r.hiSig=Infinity;for(const k of r.kids){if(signed(k)&&!k.noise)r.hiSig=Math.min(r.hiSig,k.when);r.hiSig=Math.min(r.hiSig,k.hiSig)}}
for(const r of L){r.ahead=!signed(r)&&r.when>r.hiSig}
// up each line, built once from the head down (after always points earlier in the log):
//   pathMax = latest honest when above, loS = latest signed witness when above
for(const r of L){const a=byW[r.after];
 r.pathMax=a?Math.max(a.pathMax,(!a.ahead&&!a.noise)?a.when:-Infinity):-Infinity;
 r.early=!signed(r)&&(r.whenS.includes('.')?r.pathMax:Math.floor(r.pathMax))>r.when}   // a whole-sec when is coarse, not a lie: compare at the precision written
// loS: latest signed witness above, kept as top two with distinct whos, so a line can skip its own name
const top2=(t,when,who)=>{const u=[...t,[when,who]].sort((x,y)=>y[0]-x[0]);const out=[];for(const e of u){if(!out.some(o=>o[1]===e[1]))out.push(e);if(out.length===2)break}return out};
for(const r of L){const a=byW[r.after];
 r.loT=a?((signed(a)&&!a.ahead&&!a.early&&!a.noise)?top2(a.loT,a.when,a.who):a.loT):[]}
// NOSIG: a line whose who looks like a key (e-...) but carries no valid sig. it is nobody's: in order, never a witness
for(const r of L){r.nosig=/^[a-z]-[0-9a-f]{16}$/.test(r.who)&&r.keyok===undefined}   // no sig at all. a sig that is there but wrong is FAKEKEY
const wit=s=>!s.ahead&&!s.early&&!s.noise&&!s.fakekey&&!s.nosig&&!s.nameclash;
// below each line, built once from the tail up:
//   whos = set of witness names below (bitset over names)
//   hiS  = earliest signed when below
// hiT: earliest signed witness below, top two distinct whos
const top2m=(t,when,who)=>{const u=(when==null?t:[...t,[when,who]]).sort((x,y)=>x[0]-y[0]);const out=[];for(const e of u){if(!out.some(o=>o[1]===e[1]))out.push(e);if(out.length===2)break}return out};
const whoId={},WN=[];for(const r of L)if(!(r.who in whoId)){whoId[r.who]=WN.length;WN.push(r.who)}
const WW=(WN.length+31)>>5;
for(let i=L.length-1;i>=0;i--){const r=L[i];r.whos=new Uint32Array(WW);r.hiT=[];
 for(const k of r.kids){if(wit(k))r.whos[whoId[k.who]>>5]|=1<<(whoId[k.who]&31);
  for(let j=0;j<WW;j++)r.whos[j]|=k.whos[j];
  if(signed(k)&&wit(k))r.hiT=top2m(r.hiT,k.when,k.who);r.hiT=r.hiT.concat(k.hiT);r.hiT=top2m(r.hiT)}}
const popcnt=a=>{let c=0;for(let v of a){v=v-((v>>>1)&0x55555555);v=(v&0x33333333)+((v>>>2)&0x33333333);c+=(((v+(v>>>4))&0xF0F0F0F)*0x1010101)>>>24}return c};
// WEIGHT: a cite is worth what the citer is worth, halved per hop, split by the citer's output.
// WIN needs weight >= 0.5: one clock cited you, or strangers worth as much
// clocks are worth 1 and are not split: ticking is their job. each line has one after,
// so what is below you is a tree: one pass, newest first. wdown = what flowed in from below
const out=L.reduce((m,r)=>(m[r.who]=(m[r.who]||0)+1,m),{});
for(let i=L.length-1;i>=0;i--){const r=L[i];r.w=signed(r)?1:0;r.wdown=0;
 for(const k of r.kids){if(wit(k)&&k.who!==r.who){const f=k.w*0.5/(signed(k)?1:Math.sqrt(out[k.who]));r.w+=f}}
 r.wdown=r.w-(signed(r)?1:0)}
// EARN: only a clean line earns for its who. a tagged line (AHEAD EARLY NOISE FAKEKEY NOSIG DUP FWD) stays in order, earns nothing
const earn=r=>wit(r)&&!r.dup&&!r.fwd;
const wwho={};for(const r of L)if(earn(r))wwho[r.who]=(wwho[r.who]||0)+r.w;
let best=null;
console.log('where            who                after tocks  weight span');
for(const r of L){
 const a=byW[r.after];
 const self=whoId[r.who];const selfIn=(r.whos[self>>5]>>>(self&31))&1;const indep={size:popcnt(r.whos)-selfIn};
 const loE=r.loT.find(e=>e[1]!==r.who);const lo=loE?loE[0]:null;
 const hiE=r.hiT.find(e=>e[1]!==r.who);const hi=hiE?hiE[0]:null;
 const frame=(lo!=null&&hi!=null)?hi-lo:null;r._span=frame;
 const open=lo==null?(a?'no-signed-after':'no-after'):hi==null?'no-signed-before':'';
 let tag=frame==null?'OPEN '+open:S(frame)+'s';
 if(r.dup)tag='DUP'; else if(r.nosig)tag='NOSIG'; else if(r.fakekey)tag='FAKEKEY'; else if(r.nameclash)tag='NAMECLASH'; else if(r.fwd)tag='FWD'; else if(r.ahead)tag='AHEAD +'+S(r.when-Math.min(...r.kids.map(k=>k.when)))+'s'; else if(r.early)tag='EARLY'; else if(r.noise)tag='NOISE';
 console.log(`${r.where} ${r.who.padEnd(18)} ${a?'yes':'-  '}   ${String(indep.size).padEnd(6)} ${r.wdown.toFixed(2).padStart(6)} ${tag}`);
 // WIN is for players. clocks frame each other every second; that is their job, not a win
 if(wit(r)&&!signed(r)&&!STAFF.has(r.who)&&frame!=null&&frame>=0&&indep.size>=2&&r.wdown>=0.5&&(!best||frame<best.frame))best={r,frame,n:indep.size};
}
{const tmax=Math.max(...L.map(r=>r.when));const sp=L.filter(r=>!signed(r)&&!STAFF.has(r.who)&&wit(r)&&r.when>tmax-3600&&r._span!=null).map(r=>r._span).sort((a,b)=>a-b);console.log(sp.length?`\nSPAN players last hour: median ${S(sp[sp.length>>1])}s min ${S(sp[0])}s n=${sp.length}`:'\nSPAN players last hour: none');}
console.log(best?`WIN ${best.r.where} ${best.r.who} span ${S(best.frame)}s tocks ${best.n} weight ${best.r.wdown.toFixed(2)}`:'\nWIN none yet.');
// WOW: momentum. weighted cites received per hour, per name, last hour vs the hour before.
// rate = worth gained in the last 3600s of log time. slope = rate minus the previous hour's rate
{const tmax=Math.max(...L.map(r=>r.when));const gain={};
 for(const r of L){if(!earn(r))continue;for(const k of r.kids){if(!wit(k)||k.who===r.who)continue;const f=k.w*0.5/(signed(k)?1:Math.sqrt(out[k.who]));
  const h=k.when>tmax-3600?0:k.when>tmax-7200?1:-1;if(h<0)continue;gain[r.who]=gain[r.who]||[0,0];gain[r.who][h]+=f}}
 const wow=Object.entries(gain).filter(([w])=>!CLOCKS.has(w)).map(([w,[a,b]])=>[w,a,a-b]).sort((x,y)=>y[1]-x[1]).slice(0,6);
 console.log('WOW  '+(wow.length?wow.map(([w,a,d])=>`${w} ${a.toFixed(2)}/h ${d>=0?'+':''}${d.toFixed(2)}`).join(', '):'quiet'));}
// CUT: for each name, cites received from strangers vs from friends. friend = a name you have also cited.
// strangers/all = conductance. near 0 = a club or a hand. near 1 = open. clocks skipped
{const cited={},citedBy={};for(const r of L){const a=byW[r.after];if(!a||a.who===r.who)continue;(cited[r.who]=cited[r.who]||new Set()).add(a.who);(citedBy[a.who]=citedBy[a.who]||[]).push(r.who)}
 const cut=Object.entries(citedBy).filter(([w])=>!CLOCKS.has(w)).map(([w,arr])=>{const fr=arr.filter(c=>cited[w]&&cited[w].has(c)).length;return [w,arr.length,arr.length-fr]}).filter(([,n])=>n>=5).sort((a,b)=>b[1]-a[1]).slice(0,6);
 console.log('CUT  '+(cut.length?cut.map(([w,n,st])=>`${w} ${st}/${n} ${(st/n).toFixed(2)}`).join(', '):'quiet'));}
console.log('RICH '+Object.entries(wwho).sort((a,b)=>b[1]-a[1]).slice(0,6).map(([w,v])=>`${w} ${v.toFixed(2)}`).join(', '));
const who=k=>[...new Set(L.filter(r=>r[k]&&!r.nosig).map(r=>r.who))];
const nosig=L.filter(r=>r.nosig);if(nosig.length)console.log(`NOSIG ${nosig.length} line(s) wear a key name with no sig: ${nosig.slice(-5).map(r=>r.where).join(' ')}`);
if(who('ahead').length)console.log(`AHEAD ${who('ahead').join(' ')}: claimed later than first tock.`);
if(who('early').length)console.log(`EARLY ${who('early').join(' ')}: claimed earlier than own path.`);
const clash=L.filter(r=>r.nameclash);if(clash.length)console.log(`NAMECLASH ${clash.length} line(s) by a second key wearing a taken name: ${clash.slice(-5).map(r=>r.where).join(' ')}`);
const fake=L.filter(r=>r.fakekey);if(fake.length)console.log(`FAKEKEY ${fake.length} line(s) carry a sig that fails or a key that is not their name: ${fake.slice(-5).map(r=>r.where).join(' ')}`);   // by where, never by name: anyone can type a name
if(who('fwd').length)console.log(`FWD ${who('fwd').join(' ')}: cited a line that did not exist yet.`);
if(who('noise').length)console.log(`NOISE ${who('noise').join(' ')}: >1 day off the lines before and after.`);
