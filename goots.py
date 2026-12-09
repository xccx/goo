# goots · ots stamps for goo · run by cron as cc
#   goots.py stamp    every minute, follows the squeeze: awake -> one slice per new btc block; falling asleep -> one last slice; asleep -> nothing
#                     SLICE = the exact bytes of ask-log.txt from the end of the last slice to now
#                     sha256(slice) -> heads/<sha 16>.txt "slice <first where>..<last where> <sha>"
#                     receipt heads/<sha>.ots whose digest IS the slice sha -> post "slice <first>..<last> <sha> tip <btc height at slice>"
#                     nothing new but our own lines (asleep) -> no slice
#   goots.py upgrade  every 10 min: ots upgrade pending; each that completes AND verifies -> "ots done <where or sha 16> btc block <h> <time>"
#   goots.py verify <sha> <h>   the btc check, also run by goofold: heads/<sha>.ots must commit to exactly <sha>, and its bitcoin
#                     attestation at height h must equal that block's real merkle root (2 sources agree,
#                     header hash + proof of work checked here, no api trusted). exit 0 "ok <h> <block time>",
#                     1 bad (never fold), 2 cannot check now (try later). a calendar's word is not enough
import base64, hashlib, os, re, subprocess, sys, tempfile, time, urllib.request
D = os.environ.get('GOO_DIR', '/home/cc/lol'); HEADS = D + '/heads'; OTS = D + '/.venv/bin/ots'
CLOCKS = set(os.environ.get('CLOCKS', 'e-580eb276b7cf698c,e-91d46f1724857387').split(','))   # signed clocks whose lines a slice may end on
KEY = open(D + '/ots-key.txt').read().strip()
PEM = D + '/ots.pem'
PUB = subprocess.run(['openssl', 'pkey', '-in', PEM, '-pubout', '-outform', 'DER'], capture_output=True, check=True).stdout[-32:]
ME = 'e-' + hashlib.sha256(PUB).hexdigest()[:16]
SPKI = bytes.fromhex('302a300506032b6570032100')

def tmp(b):
    t = tempfile.NamedTemporaryFile(); t.write(b); t.flush(); return t

def sign(when, after, what):
    b = f"{when}\t{ME}\t{after}\t{what}"
    with tmp(b.encode()) as m:
        s = subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', PEM, '-rawin', '-in', m.name], capture_output=True, check=True).stdout
    return f"{b} |sig {base64.b64encode(PUB).decode()} {base64.b64encode(s).decode()}"

# WEAK: a small-order key or R (any sign bit), or S >= L, is never a signature. some openssl versions accept them
EDSMALL = {bytes.fromhex(h) for h in ('0000000000000000000000000000000000000000000000000000000000000000','0100000000000000000000000000000000000000000000000000000000000000','26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05','c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a','ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f')}
EDL = 2**252 + 27742317777372353535851937790883648493
def _weak(pub, sig):
    s = lambda x: bytes(x[:31]) + bytes([x[31] & 127]) in EDSMALL
    return len(pub) != 32 or len(sig) != 64 or s(pub) or s(sig[:32]) or int.from_bytes(sig[32:], 'little') >= EDL

def sig_ok(line):                    # who is a clock, pub hashes to who, ed25519 checks
    f = line.split('\t', 3)
    if len(f) < 4 or f[1] not in CLOCKS: return False
    m = re.match(r'^(.*) \|sig (\S+) (\S+)$', f[3])
    if not m: return False
    pub, sig = base64.b64decode(m[2]), base64.b64decode(m[3])
    if 'e-' + hashlib.sha256(pub).hexdigest()[:16] != f[1] or _weak(pub, sig): return False
    with tmp(SPKI + pub) as k, tmp(f"{f[0]}\t{f[1]}\t{f[2]}\t{m[1]}".encode()) as msg, tmp(sig) as s:
        return subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', k.name,
                               '-rawin', '-in', msg.name, '-sigfile', s.name], capture_output=True).returncode == 0

def post(line):
    r = urllib.request.urlopen(urllib.request.Request('http://127.0.0.1:3043/line?k=' + KEY, data=line.encode(), method='POST'), timeout=10)
    return r.read().decode().strip()

CALS = ['https://a.pool.opentimestamps.org', 'https://b.pool.opentimestamps.org',
        'https://a.pool.eternitywall.com', 'https://ots.btc.catallaxy.com']
H = lambda b: hashlib.sha256(b).hexdigest()[:16]

def newest():
    with open(D + '/ask-log.txt', 'rb') as f:
        f.seek(max(0, os.path.getsize(D + '/ask-log.txt') - 65536)); ls = [l for l in f.read().split(b'\n')[1:] if l and not l.startswith(b'#')]
    return H(ls[-1])

def slice_stamp():
    from opentimestamps.calendar import RemoteCalendar
    from opentimestamps.core.op import OpAppend, OpSHA256
    from opentimestamps.core.serialize import StreamSerializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
    for full in (False, True):                                                       # the last 4MB holds the last slice; else read it all
        with open(D + '/ask-log.txt', 'rb') as fd:
            n = os.path.getsize(D + '/ask-log.txt'); cut = 0 if full else max(0, n - (4 << 20)); fd.seek(cut); b = fd.read(n - cut)
        if cut: b = b[b.find(b'\n') + 1:]                                            # drop the partial first line
        b = b[:b.rfind(b'\n') + 1]                                                    # whole lines only
        prev = re.findall(rf'\t{ME}\t[0-9a-f]{{16}}\tslice [0-9a-f]{{16}}\.\.([0-9a-f]{{16}}) ', b.decode('utf-8', 'replace'))
        if prev or full or not cut: break
    ls, o = [], 0                                                                    # (start, end, where, who) per line
    for l in b.split(b'\n')[:-1]:
        if l and not l.startswith(b'#'): ls.append((o, o + len(l) + 1, H(l), l.split(b'\t')[1:2]))
        o += len(l) + 1
    i = 0
    if prev: i = next((k for k in range(len(ls) - 1, -1, -1) if ls[k][2] == prev[-1]), -1) + 1   # end hidden away by goo.js: start at the top
    new = ls[i:]
    if all(x[3] == [ME.encode()] for x in new): return                              # nothing new but our own lines: silent
    tips = re.findall(rf'\t{ME}\t[0-9a-f]{{16}}\tslice \S+ [0-9a-f]{{64}} tip (\d+) ', b.decode('utf-8', 'replace'))
    try: tip = int(urllib.request.urlopen('https://mempool.space/api/blocks/tip/height', timeout=10).read())
    except Exception as e: tip = None; print(time.strftime('%FT%T'), 'tip fail', repr(e)[:80])
    asleep = os.path.exists(D + '/sleep')
    if not asleep and (tip is None or (tips and tip <= int(tips[-1]))): return       # awake: wait for the next block
    sl = b[new[0][0]:new[-1][1]]; sha = hashlib.sha256(sl).hexdigest(); a, z = new[0][2], new[-1][2]
    what = f"slice {a}..{z} {sha}" + (f" tip {tip}" if tip else '')
    if os.path.exists(f"{HEADS}/{sha}.ots"):                                       # stamped before, but its line never posted: post again, no new receipt
        open(f"{HEADS}/{sha[:16]}.txt", 'w').write(what + '\n')
        return print(time.strftime('%FT%T'), 'slice repost', len(new), 'lines', sha[:16], post(sign(f'{time.time():.3f}', z, what)))
    f = DetachedTimestampFile(OpSHA256(), Timestamp(bytes.fromhex(sha)))           # receipt digest = slice sha
    tip = f.timestamp.ops.add(OpAppend(os.urandom(16))).ops.add(OpSHA256()); ok = 0
    for u in CALS:
        try: tip.merge(RemoteCalendar(u).submit(tip.msg, timeout=10)); ok += 1
        except Exception as e: print('calendar fail', u, repr(e)[:80])
    if not ok: return print('slice stamp fail', sha)
    open(f"{HEADS}/{sha[:16]}.txt", 'w').write(what + '\n')        # only after a calendar answered: a failed try leaves nothing, the next run retries
    with open(f"{HEADS}/{sha}.ots", 'xb') as fd: f.serialize(StreamSerializationContext(fd))
    print(time.strftime('%FT%T'), 'slice', len(new), 'lines', len(sl), 'bytes', ok, 'calendars', post(sign(f'{time.time():.3f}', z, what)))

def stamp():
    with open(D + '/ask-log.txt', 'rb') as f:
        f.seek(max(0, os.path.getsize(D + '/ask-log.txt') - 65536))
        ls = f.read().decode('utf-8', 'replace').split('\n')[1:]
    line = next(l for l in reversed(ls) if l and l[0] != '#' and sig_ok(l))
    w = hashlib.sha256(line.encode()).hexdigest()[:16]
    p = f"{HEADS}/{w}.txt"
    open(p, 'x').write(w + '\n')     # 'x': never overwrite
    subprocess.run([OTS, 'stamp', p], capture_output=True, check=True)
    print('stamp', w, post(sign(f'{time.time():.3f}', w, f"ots stamp {w} pending")))

BTC = ['https://mempool.space/api', 'https://blockstream.info/api']
def block(h):                        # the block at height h: 2 sources must agree, and its raw header is checked HERE
    g = lambda u: urllib.request.urlopen(urllib.request.Request(u, headers={'User-Agent': 'goo'}), timeout=10).read().decode().strip()
    hs, hdr = set(), None            # header: sha256d = its hash, hash under the work target it states. no api is trusted
    for api in BTC:
        src = api.split('/')[2]
        try: bh = g(f'{api}/block-height/{h}'); hb = bytes.fromhex(g(f'{api}/block/{bh}/header'))
        except Exception as e: return 2, f'{src} fail ' + repr(e)[:60], None
        if len(hb) != 80 or hashlib.sha256(hashlib.sha256(hb).digest()).digest()[::-1].hex() != bh: return 1, f'{src} header does not hash to its block', None
        hs.add(bh); hdr = hb
    if len(hs) != 1: return 1, f'sources disagree on block {h}', None
    bits = int.from_bytes(hdr[72:76], 'little'); target = (bits & 0xffffff) << (8 * ((bits >> 24) - 3))
    if int(hs.pop(), 16) > target or target > 1 << 200: return 1, f'block {h} lacks real proof of work', None
    return 0, 'ok', (hdr[36:68], int.from_bytes(hdr[68:72], 'little'))   # merkle root (internal order), block time

def blocktime(h):
    code, msg, b = block(h)
    if code: print('btc fail', h, msg); return None
    return str(b[1])

def check(sha, h):
    from opentimestamps.core.serialize import StreamDeserializationContext
    from opentimestamps.core.timestamp import DetachedTimestampFile
    from opentimestamps.core.notary import BitcoinBlockHeaderAttestation
    import json
    if not re.fullmatch(r'[0-9a-f]{64}', sha): return 1, 'not a sha', None
    try:
        with open(f'{HEADS}/{sha}.ots', 'rb') as f: d = DetachedTimestampFile.deserialize(StreamDeserializationContext(f))
    except FileNotFoundError: return 1, 'no receipt', None
    if d.file_digest != bytes.fromhex(sha): return 1, 'receipt digest is not the slice sha', None
    msgs = [m for m, a in d.timestamp.all_attestations() if isinstance(a, BitcoinBlockHeaderAttestation) and a.height == h]
    if not msgs: return 1, f'no btc attestation at {h}', None
    code, msg, b = block(h)
    if code: return code, msg, None
    if b[0] not in msgs: return 1, f'attestation is not block {h} merkle root', None
    return 0, 'ok', b[1]

def verify():
    code, msg, t = check(sys.argv[2], int(sys.argv[3]))
    print(f'ok {sys.argv[3]} {t}' if code == 0 else msg); sys.exit(code)

def upgrade():
    done = set(re.findall(rf'\t{ME}\t[0-9a-f]{{16}}\tots done ([0-9a-f]{{16}}) ', open(D + '/ask-log.txt').read()))
    for f in sorted(os.listdir(HEADS)):
        sl = re.fullmatch(r'[0-9a-f]{64}\.ots', f) and os.path.exists(f"{HEADS}/{f[:16]}.txt") and open(f"{HEADS}/{f[:16]}.txt").read().startswith('slice ')
        if not (f.endswith('.txt.ots') or sl) or f[:16] in done: continue
        w, p = f[:16], f"{HEADS}/{f}"
        if subprocess.run([OTS, 'upgrade', p], capture_output=True).returncode != 0: continue   # still pending
        if os.path.exists(p + '.bak'): os.remove(p + '.bak')   # pending copy, superseded by the complete one
        info = subprocess.run([OTS, 'info', p], capture_output=True, text=True).stdout
        hs = [int(x) for x in re.findall(r'BitcoinBlockHeaderAttestation\((\d+)\)', info)]
        if not hs: continue
        h = min(hs); t = blocktime(h)
        if sl:                                                 # a slice: check the receipt against the real block before saying done
            code, msg, t2 = check(f[:-4], h)
            if code: print('not done', w, msg); continue
            t = t2
        what = f"ots done {w} btc block {h}" + (f" {t}" if t else '')
        after = w if not sl else newest()                     # a slice sha is not a line: cite the newest line instead
        print('done', w, post(sign(f'{time.time():.3f}', after, what)))

os.umask(0o022)
{'stamp': slice_stamp, 'upgrade': upgrade, 'verify': verify}[sys.argv[1]]()
