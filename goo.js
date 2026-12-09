// goo · good timer relay · goo.th.ai · append only, no edits ever
// POST /line?k=KEY  body = one line "when\twho\tafter\twhat" -> its where
// GET  /log?k=KEY   the whole file
// ANSWER: clocks answer, they don't chatter. a player line lands -> one cloudflare roughtime tock of the head -> one roughtime line
// nothing new to witness -> no tick. asleep -> no tick. a keyed read wakes goo and gets one fresh tick to cite
// KEY ok if sha256(KEY) hex is a line in allow.txt (read per request)
const http=require('http'),fs=require('fs'),dgram=require('dgram'),c=require('crypto');
const DIR=process.env.GOO_DIR||'/home/cc/lol',LOG=DIR+'/ask-log.txt',ALLOW=DIR+'/allow.txt';
const MAXLINE=1024,MAXFILE=50e6,GAP=200;   // GAP: least ms between two tocks
// HOUSE: clocks and staff. their lines never need an answer
const CLOCKS=process.env.CLOCKS||'e-580eb276b7cf698c,e-91d46f1724857387,e-b38b5e5bf961aa50',STAFF=process.env.STAFF||'e-2669cea27566fbb4,e-2c0ea0bd161fb08d';   // kit: set CLOCKS STAFF to YOUR e-names
const HOUSE=new Set([...CLOCKS.split(','),...STAFF.split(',')]);
let need=false;   // a player line landed since the last tock
const H=s=>c.createHash('sha256').update(s).digest('hex').slice(0,16);   // 16 hex: the LABEL (check rows, fold-hide)
const H32=s=>c.createHash('sha256').update(s).digest('hex').slice(0,32);   // 32 hex: a CITE. the head, what /tick and /line hand out
const g0=Math.floor(Date.now()/1000)-2147483648&0x7fffffff;
if(!fs.existsSync(LOG))fs.writeFileSync(LOG,`# ask-log  goo g0 ${g0}  one line per event  append only
# when<TAB>who<TAB>after<TAB>what
# when   unix secs claimed
# who    signer, any name
# after  sha256 of another line, 16 hex, or -
# what   whatever
# where  = sha256 of the whole line, computed by check
# before = any later line whose after is your where
`);
let headLine=fs.readFileSync(LOG,'utf8').split('\n').filter(l=>l&&l[0]!=='#').pop()||null,head=headLine?H32(headLine):'-';   // headLine: the whole newest line, for the roughtime nonce
// relay signs its own lines: who = e-<sha256(pub) 16 hex>, what ends " |sig <pub b64> <sig b64>"
const KEY=c.createPrivateKey(fs.readFileSync(DIR+'/relay.pem')),PUB=c.createPublicKey(KEY).export({format:'der',type:'spki'}).subarray(-32);
const ME='e-'+c.createHash('sha256').update(PUB).digest('hex').slice(0,16);
const signed=(when,after,what)=>{const b=`${when}\t${ME}\t${after}\t${what}`;return `${b} |sig ${PUB.toString('base64')} ${c.sign(null,Buffer.from(b),KEY).toString('base64')}`};
// SEEN: every line's 32 hex since start (live log read once, then each append). an exact copy is never appended again
const SEEN=new Set();try{for(const l of fs.readFileSync(LOG,'utf8').split('\n'))if(l&&l[0]!=='#')SEEN.add(H32(l))}catch{}
function add(l){if(fs.statSync(LOG).size+l.length>MAXFILE)return null;fs.appendFileSync(LOG,l+'\n');SEEN.add(H32(l));{const w=l.split('\t')[1];if(w!==ME&&!HOUSE.has(w))need=true}return head=H32(headLine=l)}

// roughtime, google-style request, sigs + root verified
const CF={h:'roughtime.cloudflare.com',p:2003,k:Buffer.from('0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=','base64')};
const tag=s=>Buffer.from(s.padEnd(4,'\0')).readUInt32LE();
function enc(m){const ks=Object.keys(m).sort((a,b)=>tag(a)-tag(b)),n=ks.length;
 const h=Buffer.alloc(8*n);h.writeUInt32LE(n,0);let o=0;
 ks.forEach((k,i)=>{if(i)h.writeUInt32LE(o,4*i);h.write(k.padEnd(4,'\0'),4*n+4*i,'latin1');o+=m[k].length});
 return Buffer.concat([h,...ks.map(k=>m[k])])}
function dec(b){const n=b.readUInt32LE(0),hs=8*n,r={};
 for(let i=0;i<n;i++){const t=b.toString('latin1',4*n+4*i,4*n+4*i+4).replace(/\0+$/,'');
  const s=i?b.readUInt32LE(4*i):0,e=i<n-1?b.readUInt32LE(4*(i+1)):b.length-hs;r[t]=b.subarray(hs+s,hs+e)}return r}
const pk=raw=>c.createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]),format:'der',type:'spki'});
const sig=(k,ctx,m,s)=>c.verify(null,Buffer.concat([Buffer.from(ctx,'latin1'),m]),pk(k),s);
// keyok: who = e-<sha256(pub)[:16]> and the ed25519 sig over when who after what verifies (same test as the check's keyed())
// WEAK: a small-order key or R (any sign bit), or S >= L, is never a signature. some openssl versions accept them
const EDSMALL=new Set(['0000000000000000000000000000000000000000000000000000000000000000','0100000000000000000000000000000000000000000000000000000000000000','26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05','c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a','ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f']),EDL=(1n<<252n)+27742317777372353535851937790883648493n;
const weakEd=(pub,sig)=>{const s=x=>{const b=Buffer.from(x);b[31]&=127;return EDSMALL.has(b.toString('hex'))};
 return pub.length!==32||sig.length!==64||s(pub)||s(sig.subarray(0,32))||BigInt('0x'+Buffer.from(sig.subarray(32)).reverse().toString('hex'))>=EDL};
const b64ok=x=>Buffer.from(x,'base64').toString('base64')===x;   // CANONICAL: decode then re-encode must give the same text, else one sig has many lines
const keyok=([when,who,after,...w])=>{const m=w.join('\t').match(/^(.*) \|sig (\S+) (\S+)$/);if(!m)return false;
 try{const pub=Buffer.from(m[2],'base64');return 'e-'+c.createHash('sha256').update(pub).digest('hex').slice(0,16)===who&&!weakEd(pub,Buffer.from(m[3],'base64'))&&
  c.verify(null,Buffer.from(`${when}\t${who}\t${after}\t${m[1]}`),pk(pub),Buffer.from(m[3],'base64'))}catch{return false}};
function rough(nonce){return new Promise((ok,no)=>{const u=dgram.createSocket('udp4');
 const q=enc({NONC:nonce}),req=enc({NONC:nonce,PAD:Buffer.alloc(1024-q.length-8)});
 const t=setTimeout(()=>{u.close();no(Error('timeout'))},3000);
 u.on('message',b=>{clearTimeout(t);u.close();try{const r=dec(b),cert=dec(r.CERT),dele=dec(cert.DELE),srep=dec(r.SREP);
  if(!sig(CF.k,'RoughTime v1 delegation signature--\0',cert.DELE,cert.SIG))throw Error('bad DELE sig');
  if(!sig(dele.PUBK,'RoughTime v1 response signature\0',r.SREP,r.SIG))throw Error('bad SREP sig');
  const h=(...x)=>c.createHash('sha512').update(Buffer.concat(x)).digest().subarray(0,64);let x=h(Buffer.from([0]),nonce),i=r.INDX.readUInt32LE();
  for(let o=0;o<r.PATH.length;o+=64,i>>>=1){const p=r.PATH.subarray(o,o+64);x=i&1?h(Buffer.from([1]),p,x):h(Buffer.from([1]),x,p)}   // batched answers: walk the merkle path (same as goo-rough-verify.js)
  if(!x.equals(srep.ROOT))throw Error('bad root');
  ok({midp:Number(srep.MIDP.readBigUInt64LE()),radi:srep.RADI.readUInt32LE(),raw:b})}catch(e){no(e)}});   // raw: cloudflare's signed answer, kept as proof
 u.send(req,CF.p,CF.h,e=>e&&no(e))})}
// SLEEP state, declared before the first tick() runs
const SLEEPF=DIR+'/sleep',NAP=(+process.env.GOO_NAP||600)*1e3;let active=Date.now(),asleep=false,ticking=false,tickW=null,tickT=0,tickWhen=null;try{fs.unlinkSync(SLEEPF)}catch{}
async function tick(){if(asleep||ticking)return;ticking=true;need=false;const after=head,afterLine=headLine;   // one tock in flight at a time
 try{const x=await rough(c.createHash('sha512').update(afterLine??after).digest())   // NONCE = sha512 of the WHOLE head line: cloudflare's sig commits to every byte, not a 16 hex name
 ;
  if(asleep)return;   // fell asleep while this tick was in flight
  const rt=c.createHash('sha256').update(x.raw).digest('hex');fs.mkdirSync(DIR+'/rough',{recursive:true});fs.writeFileSync(DIR+'/rough/'+rt+'.rt',x.raw);   // PROOF: body file named by its sha256, written before the line that names it. kept forever
  tickWhen=(x.midp/1e6).toFixed(3);tickW=add(signed(tickWhen,after,`roughtime cloudflare ${tickWhen} ${x.radi/1e6} rt ${rt}`));tickT=Date.now()}   // when = roughtime midpoint, ms. rt = sha256 of the proof: cloudflare signed sha512(after), so after existed before when+radi
 catch(e){need=true;console.log('tick fail',e.message)}finally{ticking=false}}   // failed: answer again after GAP
let lastTock=0;setInterval(()=>{if(need&&Date.now()-lastTock>=GAP){lastTock=Date.now();tick()}},50);tick();   // answer within ~50ms of a player line

// last n lines, read backwards in 1MB chunks, never the whole file
async function tailN(n){const fd=await fs.promises.open(LOG,'r');try{let pos=(await fd.stat()).size,nl=0;const ch=[];   // async: a big read never blocks the relay
 while(pos>0&&nl<=n){const len=Math.min(1<<20,pos);pos-=len;const b=Buffer.alloc(len);await fd.read(b,0,len,pos);for(const x of b)if(x===10)nl++;ch.unshift(b)}
 const buf=Buffer.concat(ch);let c=0,i=buf.length-1;for(;i>=0;i--)if(buf[i]===10&&++c===n+1)break;
 return buf.subarray(i+1)}finally{await fd.close()}}
// /now: public, numbers only, recomputed at most every 15s. span = the check's "SPAN players last hour" median
let nowC=null,nowT=0,nowP=null,nowSz=-1;   // nowSz: log size at the last check run
const nowCalc=()=>new Promise(ok=>{let ck;try{ck=fs.readdirSync(__dirname).filter(f=>/^ask-check-\d+\.js$/.test(f)).sort().pop()}catch{}   // PINNED: the check runs from the code dir (root owned), never the data dir
 require('child_process').execFile('node',[ck?__dirname+'/'+ck:'none','ask-log.txt'],{cwd:DIR,env:{...process.env,CLOCKS,STAFF,TAIL:'12000'},maxBuffer:1<<28,timeout:30e3},async(e,out)=>{
  const r={span:null,idle:null,hands:0,clocks:3,lines_h:0};try{const m=!e&&/^SPAN players last hour: median (-?\d+(\.\d+)?)s/m.exec(out);if(m)r.span=+m[1];
   const t=Date.now()/1000,h={},wh={};for(const l of (await tailN(12000)).toString('utf8').split('\n')){const f=l.split('\t');
    if(f.length>3&&l[0]!=='#'){wh[H(l)]=+f[0];if(+f[0]>=t-3600&&+f[0]<=t+60){r.lines_h++;if(!HOUSE.has(f[1]))h[f[1]]=f}}}
   // hands: a key counts only if its newest line in the hour has a valid sig (keyok)
   r.hands=Object.values(h).filter(keyok).length;
   // idle: median span of clock lines whose when is in the last 10 min, from the check's per-line rows "<where> <who> ... <n>s"
   const cs=CLOCKS.split(','),sp=[];if(!e)for(const x of out.matchAll(/^([0-9a-f]{16}) ([a-z]-[0-9a-f]{16}) .* (-?\d+(?:\.\d+)?)s$/gm))
    if(cs.includes(x[2])&&wh[x[1]]>=t-600&&wh[x[1]]<=t+60)sp.push(+x[3]);sp.sort((a,b)=>a-b);if(sp.length)r.idle=sp[sp.length>>1]}catch{}ok(r)})});
// SLEEP: no player line and no /tick for 10 min -> ONE signed "sleep" line, clocks stop (they watch the file ~/lol/sleep).
// /tick or a player line wakes: ONE "wake" line, then a fresh roughtime tick. reads (/tail /log /show ...) never wake: reading never writes. sleep..wake is one nothing
setInterval(()=>{if(asleep||Date.now()-active<NAP)return;asleep=true;const t=(Date.now()/1000).toFixed(3);
 fs.writeFileSync(SLEEPF,t+'\n');add(signed(t,head,`sleep: 0 players ${NAP/1e3}s. clocks stop`))},5e3);
async function wake(){active=Date.now();if(!asleep)return;asleep=false;try{fs.unlinkSync(SLEEPF)}catch{}
 add(signed((Date.now()/1000).toFixed(3),head,'wake'));await tick()}
// HIDE: goofold names the last folded line (fold-hide.txt). once a minute, if it moved: lines through it are gzipped onto
// archive/log-<day>.txt.gz (hidden, not deleted), recorded in archive/hides.txt with their sha256, and the live log keeps the rest.
// all synchronous: goo.js is the only writer, so no append can land in between
let hideDone=null;
setInterval(()=>{try{const w=fs.readFileSync(DIR+'/fold-hide.txt','utf8').trim();if(!/^[0-9a-f]{16}$/.test(w)||w===hideDone)return;
 const ls=fs.readFileSync(LOG,'utf8').split('\n');if(ls[ls.length-1]==='')ls.pop();
 const k=ls.findIndex(l=>l&&l[0]!=='#'&&H(l)===w);if(k<0){hideDone=w;return}
 const hdr=ls.filter((l,i)=>i<k&&l[0]==='#'&&!/^# (cut|hide)[: ]/.test(l)),gone=ls.filter((l,i)=>i<=k&&l&&l[0]!=='#'),keep=ls.slice(k+1);
 const raw=gone.join('\n')+'\n',day=new Date().toISOString().slice(0,10).replace(/-/g,'');
 fs.mkdirSync(DIR+'/archive',{recursive:true});fs.appendFileSync(DIR+'/archive/log-'+day+'.txt.gz',require('zlib').gzipSync(raw));
 fs.appendFileSync(DIR+'/archive/hides.txt',`${(Date.now()/1000).toFixed(3)} ${H(gone[0])}..${w} lines ${gone.length} sha256 ${c.createHash('sha256').update(raw).digest('hex')} log-${day}.txt.gz\n`);
 fs.writeFileSync(LOG+'.hide',hdr.join('\n')+'\n# hide: earlier lines folded into wh0.txt, raw bytes in archive/ (hides.txt)\n'+keep.join('\n')+(keep.length?'\n':''));
 fs.renameSync(LOG+'.hide',LOG);hideDone=w;console.log('hide',gone.length,'lines through',w)}catch(e){if(e.code!=='ENOENT')console.log('hide fail',e.message)}},60e3);
// RATE: per door key, counted by sha256(k): 1 line per sec, 500 lines per UTC day. only appended lines count
// the house door keys (ots sol vdf watch) are exempt. in memory: a restart forgets the counts
const HOUSEK=new Set(['ots','sol','vdf','watch'].map(n=>{try{return c.createHash('sha256').update(fs.readFileSync(DIR+'/'+n+'-key.txt','utf8').trim()).digest('hex')}catch{return ''}}).filter(Boolean));
const RATE=new Map(),RATET=new Map(),day=()=>new Date().toISOString().slice(0,10);
const rateOk=(h,M=RATE)=>{if(HOUSEK.has(h))return true;const r=M.get(h);return !r||(Date.now()-r.t>=1000&&(r.d!==day()||r.n<500))};
const rateAdd=(h,M=RATE)=>{if(HOUSEK.has(h))return;const r=M.get(h),d=day();if(!r||r.d!==d)M.set(h,{d,n:1,t:Date.now()});else{r.n++;r.t=Date.now()}};
console.log('rate: house door keys exempt',HOUSEK.size);
// ROUTE A: nostr door. while DIR/nostr-open exists, a line signed by any nostr key (nos2x..) enters with no door key.
//   only n- lines whose BIP340 sig checks here. rate: 1/s + 500/day per nostr key, and the same for all keyless together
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
const nostrok=l=>{const [when,who,after,...w]=l.split('\t'),n=w.join('\t').match(NOSTR);if(!n||!/^n-[0-9a-f]{16}$/.test(who))return null;const pub=Buffer.from(n[2],'hex');
 const id=c.createHash('sha256').update(JSON.stringify([0,n[2],+n[3],NKIND,[],`${when}\t${who}\t${after}\t${n[1]}`])).digest();
 return 'n-'+c.createHash('sha256').update(pub).digest('hex').slice(0,16)===who&&schnorrOk(pub,id,Buffer.from(n[4],'hex'))?n[2]:null};
const OPENF=DIR+'/nostr-open',OPENK='nostr-open';
// TIERS: allow.txt line "<sha256 of key>" = full key, "<sha256 of key> play" = play key
//   play: tick line tail + proofs (heads vdf rough), enough to play and to verify. full: also /log (whole file) and /kit
const keyTier=k=>{if(!k)return null;const h=c.createHash('sha256').update(k).digest('hex');
 try{for(const l of fs.readFileSync(ALLOW,'utf8').split('\n')){const [x,t]=l.trim().split(/\s+/);if(x===h)return t==='play'?'play':'full'}}catch{}return null};
http.createServer(async(q,s)=>{const u=new URL(q.url,'http://x'),dk=((q.headers.authorization||'').match(/^Bearer (\S+)$/i)||[])[1]||u.searchParams.get('k'),   // door key: header first (never logged), ?k= still works for now
 end=(n,b='')=>{s.writeHead(n,{'content-type':'text/plain; charset=utf-8'});s.end(b)};
 if(q.method==='GET'&&u.pathname==='/')return fs.createReadStream(__dirname+'/goo-door.html').on('error',()=>end(404)).pipe((s.writeHead(200,{'content-type':'text/html; charset=utf-8'}),s));   // the one public page
 if(q.method==='GET'&&u.pathname==='/now'){let sz=-2;try{sz=fs.statSync(LOG).size}catch{}const age=Date.now()-nowT;   // rerun the check only if the log grew (max every 15s), or every 5 min so last-hour counts age
  if(!nowP&&((sz!==nowSz&&age>15e3)||age>300e3)){nowSz=sz;nowP=nowCalc().then(r=>{nowC=r;nowT=Date.now();nowP=null})}   // public, numbers only
  return (nowC?Promise.resolve():nowP).then(()=>{s.writeHead(200,{'content-type':'application/json','cache-control':'no-store'});s.end(JSON.stringify({...nowC,asleep,...(asleep?{hands:0}:{})}))})}   // asleep: live, not cached. asleep = nobody playing now
 if(q.method==='GET'&&u.pathname==='/show')return fs.createReadStream(__dirname+'/goo-show.html').pipe((s.writeHead(200,{'content-type':'text/html; charset=utf-8'}),s));   // public page, no data in it: its data comes from keyed /tail, key in a header
 const tier=keyTier(dk),open=!tier&&fs.existsSync(OPENF)&&((q.method==='GET'&&u.pathname==='/tick')||(q.method==='POST'&&u.pathname==='/line'));if(!tier&&!open)return end(403);
 if(tier!=='full'&&(u.pathname==='/log'||u.pathname==='/kit'))return end(403,'a play key: no /log or /kit. /tail?n= gives up to 30000 lines\n');
 if(q.method==='GET'&&u.pathname==='/tick'){if(!(tickW===head&&Date.now()-tickT<GAP)){const kh=tier?c.createHash('sha256').update(dk).digest('hex'):OPENK;
  if(!rateOk(kh,RATET))return end(429,'slow down: max 1 new tick per sec, 500 per day, per door key\n');rateAdd(kh,RATET)}   // own count: a fresh tick writes a line, a shared one (< GAP old) is free. counted before any await
  await wake()}   // only a tick wakes goo. reads never write. an over-limit key cannot wake it
 // /tick: TICK before you speak. a fresh signed roughtime line to cite as your after; its where comes back. the clocks' answer to your line is the TOCK
 // the newest line is still a tick under GAP ms old -> hand that out, no new tock
 if(q.method==='GET'&&u.pathname==='/tick'){if(!(tickW===head&&Date.now()-tickT<GAP)){while(ticking)await new Promise(r=>setTimeout(r,20));await tick()}
  return tickW===head?end(200,tickW+' '+tickWhen+'\n'):   // <where> <when>: cite the where, inherit the when
  end(503,'no tick, try again\n')}
 if(q.method==='GET'&&u.pathname==='/kit'){const t=fs.readdirSync(__dirname).filter(x=>/^goo-kit-\d+\.tgz$/.test(x)).sort().pop();
  if(!t)return end(404);s.writeHead(200,{'content-type':'application/gzip','content-disposition':`attachment; filename="${t}"`});return fs.createReadStream(__dirname+'/'+t).pipe(s)}
 if(q.method==='GET'&&u.pathname==='/log')return fs.createReadStream(LOG).pipe((s.writeHead(200,{'content-type':'text/plain; charset=utf-8'}),s));
 if(q.method==='GET'&&u.pathname==='/heads/')return end(200,fs.readdirSync(DIR+'/heads').filter(x=>/^([0-9a-f]{16}\.txt(\.ots)?|[0-9a-f]{64}\.ots)$/.test(x)).sort().join('\n')+'\n');
 if(q.method==='GET'&&/^\/heads\/([0-9a-f]{16}\.txt(\.ots)?|[0-9a-f]{64}\.ots)$/.test(u.pathname))return fs.createReadStream(DIR+u.pathname).on('error',()=>end(404)).pipe((s.writeHead(200,{'content-type':u.pathname.endsWith('.ots')?'application/octet-stream':'text/plain; charset=utf-8'}),s));
 if(q.method==='GET'&&/^\/rough\/[0-9a-f]{64}\.rt$/.test(u.pathname))return fs.createReadStream(DIR+u.pathname).on('error',()=>end(404)).pipe((s.writeHead(200,{'content-type':'application/octet-stream'}),s));   // roughtime proofs, check with goo-rough-verify.js
 if(q.method==='GET'&&u.pathname==='/tail'){const n=Math.floor(+u.searchParams.get('n'))||3000;return end(200,await tailN(Math.max(1,Math.min(30000,n))))}
 if(q.method==='GET'&&(u.pathname==='/vdf/goo.log'||u.pathname==='/vdf/goo.vdf'))return fs.createReadStream(DIR+'/'+u.pathname.slice(5)).on('error',()=>end(404)).pipe((s.writeHead(200,{'content-type':'text/plain; charset=utf-8'}),s));
 if(q.method!=='POST'||u.pathname!=='/line')return end(404);
 let b='';q.setEncoding('utf8');
 let big=false;q.on('data',d=>{if(big)return;b+=d;if(Buffer.byteLength(b)>MAXLINE+2){big=true;b=''}});   // too long: stop keeping it, answer 413 at the end
 q.on('end',()=>{if(big)return end(413,'too long: one line, max 1024 bytes\n');const l=b.replace(/\r?\n$/,'');
  if(Buffer.byteLength(l)>MAXLINE||/[\r\n]/.test(l)||!/^\d+(\.\d+)?\t[^\t]+\t[^\t]+\t/.test(l))return end(400,'one line: when\twho\tafter\twhat\n');
  if(!l.split('\t').slice(3).join('\t').replace(/ \|(sig \S+ \S+|nostr \S+ \S+ \S+)$/,'').trim())return end(400,'what: empty. say something\n');
  {const g=l.match(/ \|sig (\S+) (\S+)$/);if(g&&!(b64ok(g[1])&&b64ok(g[2])))return end(400,'sig: canonical base64 only (decode, re-encode, must match)\n');
   if(g&&weakEd(Buffer.from(g[1],'base64'),Buffer.from(g[2],'base64')))return end(400,'sig: a weak key or signature is never a signature\n')}   // junk never lands: same gates as every reader
  if(HOUSE.has(l.split('\t')[1])&&!keyok(l.split('\t')))return end(403,'a clock or staff name needs its own valid sig\n');   // nobody wears a house name: a fake clock line would mute that clock
  if(SEEN.has(H32(l)))return end(200,H32(l)+'\n');   // a COPY: already on the log. same where back, nothing appended, no rate, no wake
  let kh,np=null;if(tier)kh=c.createHash('sha256').update(dk).digest('hex');else{np=nostrok(l);if(!np)return end(403,'no door key: only a line signed by your nostr key (nos2x, alby..)\n');kh='n:'+np;
   if(!rateOk(OPENK))return end(429,'slow down: the open door takes max 1 line per sec, 500 per day, for everyone\n')}
  if(!rateOk(kh))return end(429,'slow down: max 1 line per sec, 500 per day, per key\n');   // nothing appended
  const w=add(l);if(w){rateAdd(kh);if(np)rateAdd(OPENK)}w?end(200,w+'\n'):end(507,'full\n');if(w&&!HOUSE.has(l.split('\t')[1]))wake()})   // a player line wakes goo
}).listen(3043,'127.0.0.1');
