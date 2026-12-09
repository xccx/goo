// goowatch · cron every 15 min as cc · run the check, post its summary as ONE signed line
// what = "watch: <WIN | WOW | CUT | RICH | tag lines>", whole line kept under goo's 1024 byte cap
const fs=require('fs'),c=require('crypto'),{execFileSync}=require('child_process');
const D=process.env.GOO_DIR||'/home/cc/lol',LOG=D+'/ask-log.txt',KEY=fs.readFileSync(D+'/watch-key.txt','utf8').trim();
const CLOCKS=process.env.CLOCKS||'e-580eb276b7cf698c,e-91d46f1724857387,e-b38b5e5bf961aa50',STAFF=process.env.STAFF||'e-2669cea27566fbb4,e-2c0ea0bd161fb08d';
const CHECK=fs.readdirSync(__dirname).filter(f=>/^ask-check-\d+\.js$/.test(f)).sort().pop();   // the one check, PINNED in the code dir (root owned)
const PK=c.createPrivateKey(fs.readFileSync(D+'/watch.pem')),PUB=c.createPublicKey(PK).export({format:'der',type:'spki'}).subarray(-32);
const ME='e-'+c.createHash('sha256').update(PUB).digest('hex').slice(0,16);
const H=s=>c.createHash('sha256').update(s).digest('hex').slice(0,32);   // 32 hex: a cite
function head(){const fd=fs.openSync(LOG,'r'),n=fs.fstatSync(fd).size,len=Math.min(65536,n),b=Buffer.alloc(len);
 fs.readSync(fd,b,0,len,n-len);fs.closeSync(fd);const ls=b.toString('utf8').split('\n');if(len<n)ls.shift();
 for(let i=ls.length-1;i>=0;i--){const l=ls[i];if(l&&l[0]!=='#'&&l.split('\t')[1]!==ME)return H(l)}return '-'}
if(fs.existsSync(D+'/sleep')){console.log(new Date().toISOString(),'asleep, no watch');process.exit(0)}   // SLEEP: nothing changed, no summary
const out=execFileSync('node',[__dirname+'/'+CHECK,'ask-log.txt'],{cwd:D,env:{...process.env,CLOCKS,STAFF,TAIL:'30000'},maxBuffer:1<<28}).toString();
const sum=out.split('\n').filter(l=>/^(WIN|WOW|CUT|RICH|AHEAD|EARLY|NOISE|FAKEKEY|NAMECLASH|FWD|DUP) /.test(l)).map(l=>l.replace(/\s+/g,' ').trim());
const when=(Date.now()/1000).toFixed(3),after=head();
const room=1023-Buffer.byteLength(`${when}\t${ME}\t${after}\t`)-(6+44+1+88);    // " |sig <44> <88>"
let what=('watch: '+sum.join(' | ')).replace(/[\t\r\n]/g,' ');
if(Buffer.byteLength(what)>room)what=Buffer.from(what).subarray(0,room-3).toString('utf8').replace(/�$/,'')+'...';
const b=`${when}\t${ME}\t${after}\t${what}`;
const line=`${b} |sig ${PUB.toString('base64')} ${c.sign(null,Buffer.from(b),PK).toString('base64')}`;
fetch('http://127.0.0.1:3043/line?k='+KEY,{method:'POST',body:line,signal:AbortSignal.timeout(5000)})
 .then(async r=>console.log(new Date().toISOString(),CHECK,r.status,(await r.text()).trim(),Buffer.byteLength(line)+'B',what))
 .catch(e=>{console.log(new Date().toISOString(),'post fail',e.message);process.exitCode=1});
