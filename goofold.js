// goofold · WH0 ledger · cron every 10 min as cc · reads the log, never writes it
// a slice whose btc stamp is done (and whose bytes rehash to its sha) is FOLDED: its lines move into wh0.txt as numbers
// done is never taken on a staff line's word: goots.py verify opens the receipt, checks it commits to the slice sha, and checks
//   its bitcoin attestation against that block's real merkle root. bad -> RECEIPTBAD (never folded, never hidden). can't reach
//   mempool -> skip, try next run. the block time comes from the chain, not from the line
//   wh0.txt        snapshot, one line per WH0 (players, not clocks or staff), rewritten each fold. head lines: WOW
//   wh0-folds.txt  append only, one line per folded slice: what moved, and each WH0's earned weight from it (who:+w)
// the check judges lines (tags, spans): fold reads its per-line rows. fold judges WH0s:
//   clean  = a line with no fault tag. tocked = a clean line a clock answered directly (a clean clock line cites it)
//   EARNED per clean line = 1 if tocked, + 0.5 per distinct TRUSTED WH0 of another birth slice citing it directly
//     clocks answer at most a few times a second, so earning is capped by witnessed time, however many keys a hand holds
//     cites from your own birth slice (your cohort) earn nothing: a hand born together cannot vouch for itself
//   weight = sum of earned. TRUSTED = weight >= TRUST_W and secs since G0 >= TRUST_AGE, as of the folds before
//   born = btc block of the first slice holding the WH0's first clean line. G0 TIME = that block's time, never a when the
//     player claims: a key cannot backdate its own age. fold time = the folding slice's btc block time, so folds replay exactly
//   only validly signed lines touch a WH0's row; only a clean line can create it. a forged line wearing your e- does nothing
//   WOW = earned by trusted WH0s in the last hour and last 7 days of log time, from wh0-folds.txt
//   fold-hide.txt = where of the last line of the unbroken run of folded slices: goo.js hides the log through it
const fs=require('fs'),c=require('crypto'),{execFileSync}=require('child_process');
const D=process.env.GOO_DIR||'/home/cc/lol',LOG=process.env.GOO_LOG||D+'/ask-log.txt',LED=D+'/wh0.txt',FOLDS=D+'/wh0-folds.txt';
const CLOCKLIST=process.env.CLOCKS||'e-580eb276b7cf698c,e-91d46f1724857387,e-b38b5e5bf961aa50';
const STAFF=process.env.STAFF||'e-2669cea27566fbb4,e-2c0ea0bd161fb08d';
const PY=process.env.GOO_PY||D+'/.venv/bin/python',GOOTS=process.env.GOOTS||__dirname+'/goots.py';
const LIE_TOL=+(process.env.LIE_TOL||2.0);   // a step back under your own line must beat both clocks' radii to be a LIE
const TRUST_W=+(process.env.TRUST_W||10),TRUST_AGE=+(process.env.TRUST_AGE||3600);
const CLOCKS=new Set(CLOCKLIST.split(',')),STAFFS=new Set(STAFF.split(',')),HOUSE=new Set([...CLOCKS,...STAFFS]);
const H=s=>c.createHash('sha256').update(s).digest('hex');
const S=x=>+(+x).toFixed(3);
// the log, raw lines with their where and kids
const L=fs.readFileSync(LOG,'utf8').split('\n').filter(l=>l&&l[0]!=='#').map((raw,i)=>{const [when,who,after,...w]=raw.split('\t');return {i,raw,when:+when,ws:when,who,after,what:w.join('\t'),where:H(raw).slice(0,16),w32:H(raw).slice(0,32),kids:[]}});
const byW={};for(const r of L){if(!byW[r.w32])byW[r.w32]=r;if(!byW[r.where])byW[r.where]=r}   // cites: 16 hex (old) or 32 hex (new)
for(const r of L){const a=byW[r.after];if(a&&a.i<r.i)a.kids.push(r)}
// the check's rows: where who after tocks weight tag
const CHECK=fs.readdirSync(__dirname).filter(f=>/^ask-check-\d+\.js$/.test(f)).sort().pop();   // PINNED: code dir, never the data dir
const out=execFileSync('node',[__dirname+'/'+CHECK,LOG],{cwd:D,env:{...process.env,CLOCKS:CLOCKLIST,STAFF},maxBuffer:1<<28}).toString();
const row={};for(const m of out.matchAll(/^([0-9a-f]{16}) (\S+)\s+(?:yes|-)\s+(\d+)\s+(-?[\d.]+) (.*)$/gm))if(!row[m[1]])row[m[1]]={tag:m[5]};   // the first row of a where is the line, later rows are its copies (DUP)
const ok=r=>row[r.where]&&!/^(DUP|NOSIG|FAKEKEY|NAMECLASH|FWD|AHEAD|EARLY|NOISE)/.test(row[r.where].tag);
const sigok=r=>row[r.where]&&!/^(NOSIG|FAKEKEY|NAMECLASH)/.test(row[r.where].tag);   // signed by the key its who names, and that key owns the name
// LIE: two lines signed by one key that cannot both be true. r sits below y (r cites y, maybe through others), so r was
//   written after y was seen, yet r's when is earlier than y's. no clock, no vote: the key contradicts itself.
//   whole-sec whens are coarse: compare at the coarser precision. returns y's where, or null
const lieAbove=r=>{for(let y=byW[r.after],x=r;y&&y.i<x.i;x=y,y=byW[y.after]){if(y.who!==r.who||!ok(y))continue;   // the earlier line must be clean: an AHEAD or pasted line convicts nothing
 const whole=!r.ws.includes('.')||!y.ws.includes('.');if((whole?Math.floor(y.when):y.when)-LIE_TOL>(whole?Math.floor(r.when):r.when))return y.where}return null};
// ledger so far
const led={};let through='-';
try{for(const l of fs.readFileSync(LED,'utf8').split('\n')){if(!l)continue;const m=l.match(/^# folded through slice (\S+)/);if(m){through=m[1];continue}if(l[0]==='#')continue;
 const [who,g0where,g0when,born,lines,clean,tocked,weight,spansum,lastseen,,lies]=l.split(' ');led[who]={g0where,g0when,born,lines:+lines,clean:+clean,tocked:+tocked,weight:+weight,spansum:+spansum,lastseen,lies:+lies||0}}}catch(e){}
// KIN: who's your MOM. "vouch e-child" (clean, signed) makes the edge: the first voucher is MOM. "deny e-child" from MOM
// prunes (vouch again to restore). "mom e-parent" from the child is its handshake, never an edge alone. house, self,
// and cycles (vouching for your own ancestor) are ignored. kin.txt: one line per child, rewritten each fold
const KIN=D+'/kin.txt',kin={};
try{for(const l of fs.readFileSync(KIN,'utf8').split('\n')){if(!l||l[0]==='#')continue;const [child,mom,since,state,stateT,ack]=l.split(' ');kin[child]={mom,since,state,stateT,ack}}}catch(e){}
const anc=(w,x)=>{for(let i=0,y=w;y&&kin[y]&&kin[y].state!=='claim'&&i<10000;i++){y=kin[y].mom;if(y===x)return true}return false};   // claims are not edges   // is x an ancestor of w
// SEEDS: keys you trust first, grouped by TIME SOURCE (spec goo-seeds-spec-351953565.txt). the fold never picks a seed
//   SEEDS=name:key[/whatprefix]+key..,name:..  a line's source = the first group holding its key whose prefix starts its what
//   default: ruff = the relay's roughtime lines (cloudflare signs midp + radius). box = every line on the droplet clock
//   (sol, vdf, the relay's sleep/wake): one witness, never two
//   radius: a roughtime line's own signed radius, else SEED_R (2.0s)
//   seeds vs seeds: X above Y (Y cites X, maybe through others) and X.when - rX > Y.when + rY: they can't both be true
//     same source  -> LIE:<source>@<Y>~<X>. that source stops being evidence from Y on (rule 5)
//     other source -> SPLIT:<sX>@<X>~<sY>@<Y>. the asker picks by changing SEEDS (Q5)
//     both lines, and every seed line in such a pair, convict nobody (rule 3b)
//   OUT (rule 3): a player line proven wrong by a seed line that is still evidence, beyond its radius
//     AHEAD  when later than a seed line below it + radius     EARLY  when earlier than a seed line above it - radius
//     never OUT: a line whose when equals the when of the seed line it cites (rule 3a: it repeated a seed)
//     a whole-sec when may be up to 1s more than written: EARLY compares when+1
//   OUT burns like a LIE: weight 0, counted in lies, logged OUT:<who>@<line>~<seed line>
const SEEDS=process.env.SEEDS||'ruff:e-580eb276b7cf698c/roughtime,box:e-91d46f1724857387+e-b38b5e5bf961aa50+e-580eb276b7cf698c',SEED_R=+(process.env.SEED_R||2.0);
const VETO=new Set((process.env.SEED_VETO??'box').split(',').filter(Boolean));   // sources that may contradict (LIE, SPLIT) but never convict: box alone can't burn a key on its own clock
const SG=SEEDS.split(',').filter(Boolean).map(g=>{const [name,m]=g.split(':');return {name,m:(m||'').split('+').filter(Boolean).map(x=>{const [k,p]=x.split('/');return {k,p:p||''}})}});
for(const l of L){l.src=null;if(byW[l.w32]!==l||!sigok(l))continue;
 for(const g of SG){if(g.m.some(x=>x.k===l.who&&l.what.startsWith(x.p))){l.src=g.name;break}}
 if(l.src){const m=l.what.match(/^roughtime \S+ \S+ ([\d.]+) /);l.rad=m?+m[1]:SEED_R}}
const sev=[],dropAt={},seen=new Set();
for(const l of L){const a=byW[l.after],up=a&&a.i<l.i?a:null;l.hiS=up?Object.assign({},up.hiS):{};   // per source: [max when-rad, line] above
 if(up&&up.src){const v=up.when-up.rad;if(!l.hiS[up.src]||v>l.hiS[up.src][0])l.hiS[up.src]=[v,up]}
 if(!l.src)continue;
 for(const [g,[v,x]] of Object.entries(l.hiS))if(v>l.when+l.rad){l.bad=x.bad=true;if(seen.has(x))continue;seen.add(x);   // one event per contradicted line
  if(g===l.src){sev.push([l.i,` LIE:${g}@${l.where}~${x.where}`]);if(dropAt[g]==null||l.i<dropAt[g])dropAt[g]=l.i}
  else sev.push([l.i,` SPLIT:${g}@${x.where}~${l.src}@${l.where}`])}}
for(let i=L.length-1;i>=0;i--){const l=L[i];l.loS=null;   // min when+rad of seed lines below: marks every seed line above a contradiction
 for(const k of l.kids){if(k.src){const v=k.when+k.rad;if(!l.loS||v<l.loS)l.loS=v}if(k.loS!=null&&(l.loS==null||k.loS<l.loS))l.loS=k.loS}
 if(l.src&&l.loS!=null&&l.when-l.rad>l.loS)l.bad=true}
const ev=l=>l.src&&!VETO.has(l.src)&&!l.bad&&!(dropAt[l.src]!=null&&l.i>=dropAt[l.src]);   // still evidence
for(const l of L){const a=byW[l.after],up=a&&a.i<l.i?a:null;l.eHi=up?up.eHi:null;
 if(up&&ev(up)&&(!l.eHi||up.when-up.rad>l.eHi[0]))l.eHi=[up.when-up.rad,up]}
for(let i=L.length-1;i>=0;i--){const l=L[i];l.eLo=null;
 for(const k of l.kids){if(ev(k)&&(!l.eLo||k.when+k.rad<l.eLo[0]))l.eLo=[k.when+k.rad,k];if(k.eLo&&(!l.eLo||k.eLo[0]<l.eLo[0]))l.eLo=k.eLo}}
const outOf=r=>{if(!sigok(r))return null;const a=byW[r.after];if(!(a&&a.i<r.i))return null;   // no parent on this log: no cite here, no verdict (a line signed elsewhere, pasted in)
 if(a&&a.i<r.i&&a.src&&a.when===r.when)return null;   // 3a
 if(r.eLo&&r.when>r.eLo[0])return r.eLo[1].where;
 if(r.eHi&&r.eHi[0]>(r.ws.includes('.')?r.when:r.when+1))return r.eHi[1].where;return null};
const folded=new Set(),bad=new Set(),hist=[];   // hist: [log time, who, earned] from past folds, for WOW
try{for(const l of fs.readFileSync(FOLDS,'utf8').split('\n')){if(!l||l[0]==='#')continue;const f=l.split(' ');folded.add(f[0]);if(/ (SLICEBAD|RECEIPTBAD) /.test(l))bad.add(f[0]);const t=+(l.match(/ t (\S+)/)||[])[1];
 for(const m of l.matchAll(/ ([a-z]-[0-9a-f]{16}|\S+):\+([\d.]+)/g))hist.push([t,m[1],+m[2]])}}catch(e){}
const trusted=(w,t)=>{const e=led[w];return !!e&&e.weight>=TRUST_W&&t-+e.g0when>=TRUST_AGE};
// slices and their btc done, both by staff, both clean in the check
const slices={},done={},doneT={};
for(const r of L){if(!STAFFS.has(r.who)||!ok(r))continue;
 let m=r.what.match(/^slice ([0-9a-f]{16})\.\.([0-9a-f]{16}) ([0-9a-f]{64})( tip \d+)? \|sig /);if(m){slices[m[3].slice(0,16)]={a:m[1],z:m[2],sha:m[3],at:r.when};continue}
 m=r.what.match(/^ots done ([0-9a-f]{16}) btc block (\d+)(?: (\d+))?/);if(m&&!done[m[1]]){done[m[1]]=+m[2];doneT[m[1]]=m[3]?+m[3]:null}}
let n=0,tnow=0;
for(const [id,s] of Object.entries(slices).filter(([,s])=>byW[s.a]).sort((x,y)=>byW[x[1].a].i-byW[y[1].a].i)){
 if(folded.has(id)||!done[id])continue;const a=byW[s.a],z=byW[s.z];if(!z||a.i>z.i)continue;
 const h=c.createHash('sha256');for(let k=a.i;k<=z.i;k++)h.update(L[k].raw+'\n');
 if(h.digest('hex')!==s.sha){fs.appendFileSync(FOLDS,`${id} SLICEBAD t ${z.when}\n`);folded.add(id);bad.add(id);continue}
 let v;try{v={code:0,out:execFileSync(PY,[GOOTS,'verify',s.sha,String(done[id])],{timeout:60e3}).toString()}}catch(e){v={code:e.status,out:String(e.stdout||'')}}
 if(v.code===1){fs.appendFileSync(FOLDS,`${id} RECEIPTBAD ${v.out.trim().replace(/\s+/g,'_')} t ${s.at}\n`);folded.add(id);bad.add(id);continue}
 if(v.code!==0||!/^ok \d+ \d+/.test(v.out))continue;   // cannot check now: next run
 doneT[id]=+v.out.trim().split(' ')[2];   // block time from the chain
 const t=doneT[id],trustNow=new Set(Object.keys(led).filter(w=>trusted(w,t)));   // trust as of the folds before this one
 const earned={},lies=[];let ln=0;
 for(let k=a.i;k<=z.i;k++){const r=L[k];if(HOUSE.has(r.who))continue;ln++;
  if(byW[r.w32]!==r)continue;   // a copy is not a line: it touches no row
  if(!sigok(r)||(!led[r.who]&&!ok(r)))continue;   // forged or unsigned: no row touched. a row is born only from a clean line
  {const km=ok(r)&&r.what.match(/^(vouch|deny|mom) ([a-z]-[0-9a-f]{16})( |$)/);   // KIN lines: clean + signed only
   if(km&&!HOUSE.has(km[2])&&km[2]!==r.who){const [,act,x]=km;
    if(act==='vouch'){const k=kin[x];if(!k||k.state==='claim'){if(!anc(r.who,x))kin[x]={mom:r.who,since:String(t),state:'on',stateT:String(t),ack:k&&k.mom===r.who?'yes':'-'}}
                       else if(k.mom===r.who&&k.state==='denied'){k.state='on';k.stateT=String(t)}}
    else if(act==='deny'){const k=kin[x];if(k&&k.mom===r.who&&k.state==='on'){k.state='denied';k.stateT=String(t)}}
    else if(act==='mom'){const k=kin[r.who];if(k&&k.mom===x)k.ack='yes';else if(!k)kin[r.who]={mom:x,since:String(t),state:'claim',stateT:String(t),ack:'yes'}}}}   // a claim waits for that MOM's vouch
  const e=led[r.who]||(led[r.who]={g0where:r.where,g0when:String(t),born:String(done[id]),lines:0,clean:0,tocked:0,weight:0,spansum:0,lies:0,lastseen:String(r.when)});
  e.lines++;e.lastseen=String(r.when);
  {const y=sigok(r)&&lieAbove(r);if(y){e.lies=(e.lies||0)+1;e.weight=0;delete earned[r.who];lies.push(` LIE:${r.who}@${r.where}~${y}`);continue}}   // a lie burns all weight so far
  {const o=outOf(r);if(o){e.lies=(e.lies||0)+1;e.weight=0;delete earned[r.who];lies.push(` OUT:${r.who}@${r.where}~${o}`);continue}}   // a seed proved it wrong
  if(!ok(r))continue;e.clean++;
  let w=0;if(r.kids.some(k=>CLOCKS.has(k.who)&&ok(k))){w=1;e.tocked++;const sp=row[r.where].tag.match(/^(-?[\d.]+)s/);if(sp)e.spansum=S(e.spansum+ +sp[1])}
  const vouch=new Set(r.kids.filter(k=>!HOUSE.has(k.who)&&k.who!==r.who&&ok(k)&&trustNow.has(k.who)&&led[k.who].born!==e.born).map(k=>k.who));
  w+=0.5*vouch.size;if(w){e.weight=S(e.weight+w);earned[r.who]=S((earned[r.who]||0)+w)}}
 for(const [i,x] of sev)if(i>=a.i&&i<=z.i)lies.push(x);   // seed LIEs and SPLITs whose later line sits in this slice
 fs.appendFileSync(FOLDS,`${id} btc ${done[id]} lines ${a.i}..${z.i} players ${ln} t ${t}${Object.entries(earned).map(([w,x])=>` ${w}:+${x}`).join('')}${lies.join('')}\n`);
 for(const [w,x] of Object.entries(earned))hist.push([t,w,x]);folded.add(id);through=id;tnow=t;n++}
// HIDE: the longest unbroken run of folded slices, from the top of the log. goo.js hides lines through its last line
{let hideW=null;for(const [id,s] of Object.entries(slices).filter(([,s])=>byW[s.a]).sort((x,y)=>byW[x[1].a].i-byW[y[1].a].i)){if(!folded.has(id)||bad.has(id))break;hideW=s.z}
 if(hideW)try{if(fs.readFileSync(D+'/fold-hide.txt','utf8').trim()!==hideW)throw 0}catch(e){fs.writeFileSync(D+'/fold-hide.txt',hideW+'\n')}}
if(!n)process.exit(0);
// WOW: earned by WH0s trusted now, last hour and last 7 days of log time
const tr=new Set(Object.keys(led).filter(w=>trusted(w,tnow)));
const wow=span=>{const g={};for(const [t,w,x] of hist)if(t>tnow-span&&tr.has(w))g[w]=S((g[w]||0)+x);return g};
const fmt=g=>{const e=Object.entries(g).sort((x,y)=>y[1]-x[1]);return `${S(e.reduce((s,x)=>s+x[1],0))} from ${e.length} trusted wh0${e.length?': '+e.slice(0,5).map(([w,x])=>w+' +'+x).join(', '):''}`};
const rows=Object.entries(led).sort((x,y)=>y[1].weight-x[1].weight).map(([w,e])=>[w,e.g0where,e.g0when,e.born,e.lines,e.clean,e.tocked,e.weight,e.spansum,e.lastseen,tr.has(w)?'trusted':'wait',e.lies||0,tr.has(w)&&e.lines?S(e.tocked/e.lines):0].join(' '));
fs.writeFileSync(LED+'.new',`# wh0 ledger  one line per WH0, folded from btc-confirmed slices only. snapshot, rewritten each fold
# folded through slice ${through}  btc time ${tnow}  trust: weight >= ${TRUST_W} and ${TRUST_AGE}s since g0
# WOW 1h ${fmt(wow(3600))}
# WOW 7d ${fmt(wow(7*86400))}
# KIN ${Object.values(kin).filter(k=>k.state!=='claim').length} kids, ${Object.values(kin).filter(k=>k.state==='denied').length} denied, ${Object.values(kin).filter(k=>k.state==='claim').length} claims waiting, see kin.txt
# who g0where g0when born lines clean tocked weight spansum lastseen trust lies cred   (mean span = spansum/tocked)
# cred 0-1 = tocked/lines for a trusted WH0, else 0. a lie burns weight, so trust and cred go with it
${rows.join('\n')}${rows.length?'\n':''}`);
fs.renameSync(LED+'.new',LED);
{const ks=Object.entries(kin);fs.writeFileSync(KIN+'.new',`# kin  who's your MOM. one line per child, folded from btc-confirmed slices. snapshot, rewritten each fold
# child mom since state statetime ack   (state on|denied|claim. claim = the child named a mom who has not vouched yet: no edge)
${ks.map(([c,k])=>[c,k.mom,k.since,k.state,k.stateT,k.ack].join(' ')).join('\n')}${ks.length?'\n':''}`);fs.renameSync(KIN+'.new',KIN)}
console.log(new Date().toISOString(),'folded',n,'slice(s), wh0',rows.length,'trusted',tr.size,'through',through);
