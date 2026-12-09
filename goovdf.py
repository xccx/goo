# goovdf · vdf ticker for goo · ANSWERS: one ~2s rung when a player line is newer than our last line (LOL_TICKS in the unit), else idle
# goo head where -> lol.py goo push "goo <where>" -> POST vdf line to goo
import hashlib, os, subprocess, sys, time, urllib.request
D = os.environ.get('GOO_DIR', '/home/cc/lol')
T = os.environ.get('LOL_TICKS', '720000')
KEY = open(D + '/vdf-key.txt').read().strip()
PY = D + '/.venv/bin/python'
# ticker signs its own lines, ed25519 via openssl (no python dep): who = e-<sha256(pub) 16 hex>
PEM = D + '/ticker.pem'
PUB = subprocess.run(['openssl', 'pkey', '-in', PEM, '-pubout', '-outform', 'DER'], capture_output=True, check=True).stdout[-32:]
ME = 'e-' + hashlib.sha256(PUB).hexdigest()[:16]
import base64, re, tempfile
def signed(when, after, what):
    b = f"{when}\t{ME}\t{after}\t{what}"
    with tempfile.NamedTemporaryFile() as t:
        t.write(b.encode()); t.flush()
        s = subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', PEM, '-rawin', '-in', t.name], capture_output=True, check=True).stdout
    return f"{b} |sig {base64.b64encode(PUB).decode()} {base64.b64encode(s).decode()}"

def goo_head():
    with open(D + '/ask-log.txt', 'rb') as f:
        f.seek(max(0, os.path.getsize(D + '/ask-log.txt') - 65536))
        ls = [l for l in f.read().split(b'\n')[1:] if l and not l.startswith(b'#') and l.split(b'\t')[1:2] != [ME.encode()]]
    return hashlib.sha256(ls[-1]).hexdigest()[:32]                                # 32 hex: a cite

HOUSE = {*os.environ.get('CLOCKS', 'e-580eb276b7cf698c,e-91d46f1724857387,e-b38b5e5bf961aa50').split(','), *os.environ.get('STAFF', 'e-2669cea27566fbb4,e-2c0ea0bd161fb08d').split(','), ME}
SPKI = bytes.fromhex('302a300506032b6570032100'); _ok = {}
# WEAK: a small-order key or R (any sign bit), or S >= L, is never a signature. some openssl versions accept them
EDSMALL = {bytes.fromhex(h) for h in ('0000000000000000000000000000000000000000000000000000000000000000','0100000000000000000000000000000000000000000000000000000000000000','26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05','c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a','ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f')}
EDL = 2**252 + 27742317777372353535851937790883648493
def _weak(pub, sig):
    s = lambda x: bytes(x[:31]) + bytes([x[31] & 127]) in EDSMALL
    return len(pub) != 32 or len(sig) != 64 or s(pub) or s(sig[:32]) or int.from_bytes(sig[32:], 'little') >= EDL
def signed_ok(l):                    # a valid ed25519 sig by the key its who names. cached per line: one openssl per new line
    h = hashlib.sha256(l.encode()).hexdigest()
    if h in _ok: return _ok[h]
    f = l.split('\t', 3); v = False
    m = len(f) == 4 and re.match(r'^(.*) \|sig (\S+) (\S+)$', f[3])
    if m:
        try:
            pub, sig = base64.b64decode(m[2]), base64.b64decode(m[3])
            if 'e-' + hashlib.sha256(pub).hexdigest()[:16] == f[1] and not _weak(pub, sig):
                with tempfile.NamedTemporaryFile() as k, tempfile.NamedTemporaryFile() as msg, tempfile.NamedTemporaryFile() as sg:
                    k.write(SPKI + pub); k.flush(); msg.write(f"{f[0]}\t{f[1]}\t{f[2]}\t{m[1]}".encode()); msg.flush(); sg.write(sig); sg.flush()
                    v = subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', k.name,
                                        '-rawin', '-in', msg.name, '-sigfile', sg.name], capture_output=True).returncode == 0
        except Exception: v = False
    if len(_ok) > 10000: _ok.clear()
    _ok[h] = v; return v

def owed():                          # a SIGNED line by someone not house is newer than our own last line. unsigned/forged: skipped, never worth a rung
    with open(D + '/ask-log.txt', 'rb') as f:
        f.seek(max(0, os.path.getsize(D + '/ask-log.txt') - 65536)); ls = f.read().decode('utf-8', 'replace').split('\n')[1:]
    for l in reversed(ls):
        w = (l.split('\t')[1:2] or [''])[0]
        if not w or l.startswith('#'): continue
        if w == ME: return False
        if w not in HOUSE and signed_ok(l): return True
    return False

def last_line(p):
    with open(p, 'rb') as f:
        f.seek(max(0, os.path.getsize(p) - 4096))
        return f.read().decode().rstrip('\n').split('\n')[-1]

while True:
    if os.path.exists(D + '/sleep') or not owed(): time.sleep(0.25); continue   # asleep, or nothing new to answer: no rung
    try:
        gw = goo_head()
        out = subprocess.run([PY, D + '/lol.py', 'goo', 'push', 'goo ' + gw], cwd=D,
                             env={**os.environ, 'LOL_TICKS': T}, capture_output=True, text=True, check=True)
        rw = out.stdout.split()[0]
        vw, proof = last_line(D + '/goo.vdf').split()
        if vw != rw: raise RuntimeError('vdf line mismatch ' + vw)
        if os.path.exists(D + '/sleep'): continue                    # fell asleep during this rung: drop it, no trailing tick
        line = signed(f'{time.time():.3f}', gw, f"vdf {rw} ticks {T} chain {proof[:200]}")
        r = urllib.request.urlopen(urllib.request.Request(
            'http://127.0.0.1:3043/line?k=' + KEY, data=line.encode(), method='POST'), timeout=5)
        print('ok', rw[:8], r.read().decode().strip(), flush=True)
    except Exception as e:
        print('fail', repr(e)[:300], flush=True); time.sleep(10)
