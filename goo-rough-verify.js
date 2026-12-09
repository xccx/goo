// goo-rough-verify LOG ROUGHDIR   check every kept roughtime proof in a goo log. trust only cloudflare's key, not the relay
// a tock line: when  who  after  roughtime cloudflare <when> <radi> rt <sha256> |sig ...
// proof = ROUGHDIR/<sha256>.rt, cloudflare's raw signed answer to nonce sha512(whole line named by after)
//   older proofs used sha512(after), the 16 hex name only: still checked, marked (short nonce)
// ok = cloudflare signed that nonce: the line <after> existed before when+radi (secs, its own clock)
// get them: GET /log?k=KEY and GET /rough/<sha256>.rt?k=KEY.  node, no npm
const fs=require('fs'),c=require('crypto');
const CFK=Buffer.from('0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=','base64');   // roughtime.cloudflare.com long-term key
function dec(b){const n=b.readUInt32LE(0),hs=8*n,r={};
 for(let i=0;i<n;i++){const t=b.toString('latin1',4*n+4*i,4*n+4*i+4).replace(/\0+$/,'');
  const s=i?b.readUInt32LE(4*i):0,e=i<n-1?b.readUInt32LE(4*(i+1)):b.length-hs;r[t]=b.subarray(hs+s,hs+e)}return r}
const pk=raw=>c.createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]),format:'der',type:'spki'});
const sig=(k,ctx,m,s)=>c.verify(null,Buffer.concat([Buffer.from(ctx,'latin1'),m]),pk(k),s);
const h=(...b)=>c.createHash('sha512').update(Buffer.concat(b)).digest().subarray(0,64);
function check(raw,nonce){const r=dec(raw),cert=dec(r.CERT),dele=dec(cert.DELE),srep=dec(r.SREP);
 if(!sig(CFK,'RoughTime v1 delegation signature--\0',cert.DELE,cert.SIG))return 'bad DELE sig';
 if(!sig(dele.PUBK,'RoughTime v1 response signature\0',r.SREP,r.SIG))return 'bad SREP sig';
 let x=h(Buffer.from([0]),nonce),i=r.INDX.readUInt32LE();   // leaf = our nonce
 for(let o=0;o<r.PATH.length;o+=64,i>>>=1){const p=r.PATH.subarray(o,o+64);x=i&1?h(Buffer.from([1]),p,x):h(Buffer.from([1]),x,p)}   // batched answers: walk the merkle path
 if(!x.equals(srep.ROOT))return 'nonce not in signed root';
 const m=srep.MIDP.readBigUInt64LE();if(m<dele.MINT.readBigUInt64LE()||m>dele.MAXT.readBigUInt64LE())return 'midpoint outside delegation';
 return {midp:Number(m)/1e6,radi:srep.RADI.readUInt32LE()/1e6}}
const [LOG,DIR='rough']=process.argv.slice(2);if(!LOG){console.error('usage: node goo-rough-verify.js LOG [ROUGHDIR]');process.exit(1)}
let ok=0,bad=0,none=0;const ALL=fs.readFileSync(LOG,'utf8').split('\n'),byW={};for(const l of ALL)if(l&&l[0]!=='#'){const x=c.createHash('sha256').update(l).digest('hex');byW[x.slice(0,16)]=byW[x.slice(0,32)]=l}   // after: 16 or 32 hex
const nonce=s=>c.createHash('sha512').update(s).digest();
for(const l of ALL){const f=l.split('\t');if(f.length<4||l[0]==='#')continue;
 const m=f.slice(3).join('\t').match(/^roughtime cloudflare (\S+) (\S+) rt ([0-9a-f]{64}) \|sig /);if(!m){if(/^roughtime /.test(f[3]))none++;continue}
 const where=c.createHash('sha256').update(l).digest('hex').slice(0,16);let raw;
 try{raw=fs.readFileSync(`${DIR}/${m[3]}.rt`)}catch{console.log(where,'MISSING',m[3]);bad++;continue}
 if(c.createHash('sha256').update(raw).digest('hex')!==m[3]){console.log(where,'BAD file sha');bad++;continue}
 let v,how='';try{v=byW[f[2]]!==undefined?check(raw,nonce(byW[f[2]])):'x';if(typeof v==='string'){v=check(raw,nonce(f[2]));how='(short nonce)'}}catch(e){v='unreadable '+e.message}
 if(typeof v==='string'){console.log(where,'BAD',v);bad++;continue}
 const off=Math.abs(v.midp-+f[0]);console.log(where,'ok',f[2],'existed before',(v.midp+v.radi).toFixed(3),'±',v.radi,how,off>0.001?'WHEN DIFFERS by '+off.toFixed(3):'');ok++}
console.log(`ok ${ok}  bad ${bad}  older lines without proof ${none}`);process.exit(bad?1:0)
