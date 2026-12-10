// gooshow.js · cloe · writes show.txt: the log's last lines as plain text, span first, newest first. cron as cc, 1/min
// read-only view for goo.th.ai/show. runs the same check as everyone (ask-check), reads nothing secret, writes one file
// asleep (GOO_DIR/sleep) and show.txt exists -> nothing (the log did not change)
const fs = require('fs'), c = require('crypto'), { execFileSync } = require('child_process');
const D = process.env.GOO_DIR || '/home/cc/lol', OUT = process.env.SHOW_OUT || '/var/www/goo/show.txt', N = 300;
if (fs.existsSync(D + '/sleep') && fs.existsSync(OUT) && fs.statSync(OUT).mtimeMs > fs.statSync(D + '/sleep').mtimeMs) process.exit(0);
const NAME = { 'e-580eb276b7cf698c': 'roughtime', 'e-91d46f1724857387': 'vdf', 'e-b38b5e5bf961aa50': 'sol', 'e-2669cea27566fbb4': 'ots', 'e-2c0ea0bd161fb08d': 'watch' };
const chk = require('path').join(__dirname, fs.readdirSync(__dirname).filter(f => /^ask-check-\d+\.js$/.test(f)).sort().pop());
// the log since g0 = archived (HIDE moves folded lines to archive/log-<day>.txt.gz) + live. never before g0
const G0 = 1796843648, zlib = require('zlib'), all = [];
try { for (const f of fs.readdirSync(D + '/archive').filter(f => /^log-\d{8}\.txt\.gz$/.test(f) && f >= 'log-20261209').sort())
  all.push(...zlib.gunzipSync(fs.readFileSync(D + '/archive/' + f)).toString('utf8').split('\n')); } catch {}
all.push(...fs.readFileSync(D + '/ask-log.txt', 'utf8').split('\n'));
const lines = all.filter(l => l && l[0] !== '#' && +l.split('\t')[0] >= G0).slice(-300);
const TMP = D + '/show-tail.txt'; fs.writeFileSync(TMP, lines.join('\n') + '\n');
const out = execFileSync('node', [chk, TMP], { env: { ...process.env,
  CLOCKS: 'e-580eb276b7cf698c,e-91d46f1724857387,e-b38b5e5bf961aa50', STAFF: 'e-2669cea27566fbb4,e-2c0ea0bd161fb08d' }, encoding: 'utf8', maxBuffer: 1 << 26 });
const what = {}, when = {}; for (const l of lines) { const h = c.createHash('sha256').update(l).digest('hex').slice(0, 16); what[h] = l.split('\t').slice(3).join(' ').replace(/ \|(sig|nostr) .*$/, ''); when[h] = l.split('\t')[0]; }
const HID = new Set(); try { for (const l of fs.readFileSync(D + '/show-hide.txt', 'utf8').split('\n')) { const w = (l.match(/^([0-9a-f]{16})\b/) || [])[1]; if (w) HID.add(w); } } catch {}   // HIDE for show: where16 per line. the log keeps everything
const rows = [], sum = [];
for (const l of out.split('\n')) {
  const m = l.match(/^([0-9a-f]{16}) (\S+)\s+\S+\s+\d+\s+[\d.]+ (.+)$/);
  if (m && HID.has(m[1])) continue;
  if (m) rows.push(`${(/^[\d.]+s$/.test(m[3]) ? m[3] : 'open').padStart(9)}  ${(NAME[m[2]] || m[2]).padEnd(18)}  ${(when[m[1]] || '-').padEnd(14)}  ${m[1]}  ${(what[m[1]] || '').slice(0, 70)}`);
  else if (/^(SPAN|WIN|WOW|CUT) /.test(l)) sum.push(l.replace(/\s+/g, ' ').slice(0, 110));
}
const asleep = fs.existsSync(D + '/sleep');
const t = [`log as of ${(Date.now() / 1e3).toFixed(3)}  ${asleep ? 'asleep: nobody played for 10 min' : 'awake'}`, ...sum, '- - - -',
  '     span  who                 when            where             what', ...rows.slice(-N).reverse(), '',
  'span = secs between the clock a line cited and the first clock that answered it. smaller = better WHEN. open = no answer yet'].join('\n') + '\n';
fs.writeFileSync(OUT + '.tmp', t); fs.renameSync(OUT + '.tmp', OUT);
