// goo-sol-verify LOG [N]   check the last N (default 20) "sol slot" lines of a goo log against public solana. node, no npm
// per line: 1 its own ed25519 sig, by the key its who names   2 solana says that slot's block hash is the one in the line
//   3 its when is not before that block's time (a sol clock cannot claim a time before the block it names)
// proves: the sol line was written AFTER that block. it does NOT prove an upper bound: reading solana is free.
//   "existed before" comes from roughtime (goo-rough-verify.js) and btc (goots.py verify)
// env RPC=<url> (default api.mainnet-beta.solana.com). get the log: curl -H "Authorization: Bearer KEY" https://goo.th.ai/log
const fs=require('fs'),c=require('crypto');
const RPC=process.env.RPC||'https://api.mainnet-beta.solana.com';
const pk=raw=>c.createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),raw]),format:'der',type:'spki'});
// WEAK: a small-order key or R (any sign bit), or S >= L, is never a signature. some openssl versions accept them
const EDSMALL=new Set(['0000000000000000000000000000000000000000000000000000000000000000','0100000000000000000000000000000000000000000000000000000000000000','26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05','c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a','ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f']),EDL=(1n<<252n)+27742317777372353535851937790883648493n;
const weakEd=(pub,sig)=>{const s=x=>{const b=Buffer.from(x);b[31]&=127;return EDSMALL.has(b.toString('hex'))};
 return pub.length!==32||sig.length!==64||s(pub)||s(sig.subarray(0,32))||BigInt('0x'+Buffer.from(sig.subarray(32)).reverse().toString('hex'))>=EDL};
const sigok=l=>{const [when,who,after,...w]=l.split('\t');const m=w.join('\t').match(/^(.*) \|sig (\S+) (\S+)$/);if(!m)return false;
 try{const pub=Buffer.from(m[2],'base64');return 'e-'+c.createHash('sha256').update(pub).digest('hex').slice(0,16)===who&&!weakEd(pub,Buffer.from(m[3],'base64'))&&
  c.verify(null,Buffer.from(`${when}\t${who}\t${after}\t${m[1]}`),pk(pub),Buffer.from(m[3],'base64'))}catch{return false}};
const [LOG,N='20']=process.argv.slice(2);if(!LOG){console.error('usage: node goo-sol-verify.js LOG [N]');process.exit(1)}
const ls=fs.readFileSync(LOG,'utf8').split('\n').filter(l=>/^[^#][^\t]*\t[^\t]+\t[^\t]+\tsol slot \d+ \S+ \|sig /.test(l)).slice(-(+N));
(async()=>{let ok=0,bad=0,skip=0;
 for(const l of ls){const where=c.createHash('sha256').update(l).digest('hex').slice(0,16),[when]=l.split('\t'),m=l.match(/\tsol slot (\d+) (\S+) \|sig /);
  if(!sigok(l)){console.log(where,'BAD sig');bad++;continue}
  let b;try{const r=await (await fetch(RPC,{method:'POST',headers:{'content-type':'application/json'},signal:AbortSignal.timeout(8000),
   body:JSON.stringify({jsonrpc:'2.0',id:1,method:'getBlock',params:[+m[1],{transactionDetails:'none',rewards:false,maxSupportedTransactionVersion:0}]})})).json();b=r.result}catch(e){}
  await new Promise(r=>setTimeout(r,250));                                       // be gentle with public rpc
  if(!b){console.log(where,'cannot check now (rpc)');skip++;continue}
  if(b.blockhash!==m[2]){console.log(where,'BAD hash: slot',m[1],'is',b.blockhash);bad++;continue}
  const d=+when-b.blockTime;                                                     // blockTime is whole secs: allow 2s
  if(d<-2){console.log(where,'BAD claims',(-d).toFixed(1)+'s before its own block');bad++;continue}
  console.log(where,'ok slot',m[1],'written after',b.blockTime,'(+'+d.toFixed(1)+'s)',d>60?'STALE: old block':'');ok++}
 console.log(`ok ${ok}  bad ${bad}  could not check ${skip}`);process.exit(bad?1:0)})();
