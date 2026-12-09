// goosol · solana finalized slot watcher for goo · ANSWERS: one line when a player line is newer than our last line, else silent
// what = "sol slot <slot> <blockhash>", signed ed25519, who = e-<sha256(pub) 16 hex>
const fs=require('fs'),c=require('crypto');
const D=process.env.GOO_DIR||'/home/cc/lol',LOG=D+'/ask-log.txt',KEY=fs.readFileSync(D+'/sol-key.txt','utf8').trim();
const RPC=['https://api.mainnet-beta.solana.com','https://solana-rpc.publicnode.com'];
const PK=c.createPrivateKey(fs.readFileSync(D+'/sol.pem')),PUB=c.createPublicKey(PK).export({format:'der',type:'spki'}).subarray(-32);
const ME='e-'+c.createHash('sha256').update(PUB).digest('hex').slice(0,16);
const H=s=>c.createHash('sha256').update(s).digest('hex').slice(0,32);   // 32 hex: a cite
const sign=(when,after,what)=>{const b=`${when}\t${ME}\t${after}\t${what}`;return `${b} |sig ${PUB.toString('base64')} ${c.sign(null,Buffer.from(b),PK).toString('base64')}`};
function head(){const fd=fs.openSync(LOG,'r'),n=fs.fstatSync(fd).size,len=Math.min(65536,n),b=Buffer.alloc(len);
 fs.readSync(fd,b,0,len,n-len);fs.closeSync(fd);const ls=b.toString('utf8').split('\n');if(len<n)ls.shift();
 for(let i=ls.length-1;i>=0;i--){const l=ls[i];if(l&&l[0]!=='#'&&l.split('\t')[1]!==ME)return H(l)}return '-'}
async function slot(){for(const u of RPC){try{const r=await fetch(u,{method:'POST',headers:{'content-type':'application/json'},signal:AbortSignal.timeout(1500),
  body:JSON.stringify({jsonrpc:'2.0',id:1,method:'getLatestBlockhash',params:[{commitment:'finalized'}]})});
  const j=await r.json();if(j.result)return {slot:j.result.context.slot,hash:j.result.value.blockhash}}catch(e){}}return null}
// HOUSE: clocks and staff. owed() = a line by someone else, not house, is newer than our own last line
const HOUSE=new Set([...(process.env.CLOCKS||'e-580eb276b7cf698c,e-91d46f1724857387,e-b38b5e5bf961aa50').split(','),...(process.env.STAFF||'e-2669cea27566fbb4,e-2c0ea0bd161fb08d').split(','),ME]);
function owed(){const fd=fs.openSync(LOG,'r'),n=fs.fstatSync(fd).size,len=Math.min(65536,n),b=Buffer.alloc(len);
 fs.readSync(fd,b,0,len,n-len);fs.closeSync(fd);const ls=b.toString('utf8').split('\n');if(len<n)ls.shift();
 for(let i=ls.length-1;i>=0;i--){const w=(ls[i].split('\t')[1])||'';if(!w||ls[i][0]==='#')continue;if(w===ME)return false;if(!HOUSE.has(w))return true}return false}
let last=null,busy=false;
console.log('goosol',ME);
setInterval(async()=>{if(busy||fs.existsSync(D+'/sleep')||!owed())return;   // asleep, or nothing new to answer: no tick
 busy=true;try{
 const s=await slot();if(!s){console.log('both rpc fail');return}
 if(s.slot===last)return;
 const r=await fetch('http://127.0.0.1:3043/line?k='+KEY,{method:'POST',body:sign((Date.now()/1000).toFixed(3),head(),`sol slot ${s.slot} ${s.hash}`),signal:AbortSignal.timeout(1500)});
 if(r.ok)last=s.slot;else console.log('post',r.status);
}catch(e){console.log('tick fail',e.message)}finally{busy=false}},250);   // look 4x a second; an RPC call only when owed
