# goo_sdk.py · notarize anything on a goo, verify the proof anywhere. python 3.8+, stdlib + openssl 3 (command line), one file
#   import goo_sdk as goo
#   proof = goo.notarize('what happened', key=DOORKEY)          # or goo.notarize('note', key=.., hash='<sha256 hex>')
#   print(goo.verify(proof))   # {'ok', 'after', 'before', 'span', ...}: your line existed after `after` and before `before`
# CLI:  GOO_KEY=... python3 goo_sdk.py notarize "what happened" > proof.json      python3 goo_sdk.py verify proof.json
# same proof format as goo-sdk.js: a proof made by one verifies in the other
# verify, no network: the TIMES rest on cloudflare's roughtime key only. "it was on this goo's log" rests on the
# relay's PINNED key: the tick and the tock must be signed by it (goo.th.ai built in; other goos: relay=pub)
import base64, hashlib, json, os, re, subprocess, sys, tempfile, time, urllib.request
CFK = base64.b64decode('0GD7c3yP8xEc4Zl2zeuN2SlLvDVVocjsPSL8/Rl/7zg=')      # roughtime.cloudflare.com
SPKI = bytes.fromhex('302a300506032b6570032100')
RT = re.compile(r'\troughtime cloudflare \S+ \S+ rt ([0-9a-f]{64}) \|sig ')
RELAYS = {'https://goo.th.ai': 'K31ZBaKC9/hJZVor6xw7J+JOkWM2vHUPSis4HSKhghg='}   # PINNED relay keys. other goos: verify(p, relay='<pub b64>')
sha = lambda b, n=64: hashlib.sha256(b if isinstance(b, bytes) else b.encode()).hexdigest()[:n]
W = lambda l: (sha(l, 16), sha(l, 32))                                     # cite names: old 16 hex, new 32 hex

def _tmp(b):
    t = tempfile.NamedTemporaryFile(); t.write(b); t.flush(); return t
# WEAK: a small-order key or R (any sign bit), or S >= L, is never a signature. some openssl versions accept them
EDSMALL = {bytes.fromhex(h) for h in ('0000000000000000000000000000000000000000000000000000000000000000','0100000000000000000000000000000000000000000000000000000000000000','26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05','c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a','ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f')}
EDL = 2**252 + 27742317777372353535851937790883648493
def _weak(pub, sig):
    s = lambda x: bytes(x[:31]) + bytes([x[31] & 127]) in EDSMALL
    return len(pub) != 32 or len(sig) != 64 or s(pub) or s(sig[:32]) or int.from_bytes(sig[32:], 'little') >= EDL
def _ed_ok(pub, msg, sig):                                                  # ed25519 verify via openssl
    if _weak(pub, sig): return False
    with _tmp(SPKI + pub) as k, _tmp(msg) as m, _tmp(sig) as s:
        return subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', k.name,
                               '-rawin', '-in', m.name, '-sigfile', s.name], capture_output=True).returncode == 0
def _id(path):                                                              # your name: ed25519 key, e-<sha256(pub)[:16]>
    if not os.path.exists(path):
        old = os.umask(0o077)
        try: subprocess.run(['openssl', 'genpkey', '-algorithm', 'ed25519', '-out', path], capture_output=True, check=True)
        finally: os.umask(old)
    pub = subprocess.run(['openssl', 'pkey', '-in', path, '-pubout', '-outform', 'DER'], capture_output=True, check=True).stdout[-32:]
    return path, pub, 'e-' + sha(pub, 16)
def _http(u, key, body=None, binary=False):
    r = urllib.request.Request(u, data=body, method='POST' if body is not None else 'GET', headers={'Authorization': 'Bearer ' + key, 'User-Agent': 'goo-sdk'})
    try:
        with urllib.request.urlopen(r, timeout=10) as x: b = x.read()
    except urllib.error.HTTPError as e: raise RuntimeError(f'{urllib.parse.urlparse(u).path} {e.code} {e.read().decode().strip()}')
    return b if binary else b.decode()

def notarize(note='', key=None, id=None, url=None, hash=None):
    U = url or os.environ.get('GOO_URL', 'https://goo.th.ai')
    key = key or os.environ.get('GOO_KEY') or open('goo-key.txt').read().strip()
    pem, pub, who = _id(id or os.environ.get('GOO_ID', 'goo-id.pem'))
    if hash and not re.fullmatch(r'[0-9a-f]{64}', hash): raise ValueError('hash: 64 hex (sha256)')
    what = re.sub(r'[\t\r\n]', ' ', f'notarize {hash}' + (f' {note}' if note else '') if hash else str(note))
    if not what.strip(): raise ValueError('say something')
    tw, twhen = _http(U + '/tick', key).split()                            # TICK: cite it, inherit its when
    tl = next((l for l in _http(U + '/tail?n=200', key).split('\n') if l and not l.startswith('#') and tw in W(l)), None)   # CHECK THE TICK before signing its when
    relay = os.environ.get('GOO_RELAY') or RELAYS.get(U)                       # pinned relay: the tick must be its line
    if not tl or not RT.search(tl) or tl.split('\t')[0] != twhen: raise RuntimeError('tick: not a roughtime line on this log with that when')
    if relay and not _signed_by(tl, relay): raise RuntimeError('tick: not signed by the pinned relay')
    midp, _ = _rough(tl, base64.b64encode(_http(f'{U}/rough/{RT.search(tl)[1]}.rt', key, binary=True)).decode())
    if abs(midp - float(twhen)) > 0.001: raise RuntimeError("tick: its when is not cloudflare's signed midpoint")
    b = f'{twhen}\t{who}\t{tw}\t{what}'
    with _tmp(b.encode()) as m:
        s = subprocess.run(['openssl', 'pkeyutl', '-sign', '-inkey', pem, '-rawin', '-in', m.name], capture_output=True, check=True).stdout
    line = f'{b} |sig {base64.b64encode(pub).decode()} {base64.b64encode(s).decode()}'
    _http(U + '/line', key, line.encode())
    for _ in range(40):                                                     # TOCK: wait for a roughtime line that cites us
        time.sleep(0.3)
        ls = [l for l in _http(U + '/tail?n=500', key).split('\n') if l and not l.startswith('#')]
        if line not in ls: continue
        i = ls.index(line); by = {}
        for l in ls:
            for w in W(l): by.setdefault(w, l)
        tick = by.get(tw)
        if not tick or not RT.search(tick): raise RuntimeError('tick has no roughtime proof')
        for tock in [l for l in ls[i + 1:] if RT.search(l)]:
            chain, x = [], tock
            while x and x != line: chain.insert(0, x); x = by.get(x.split('\t')[2])
            if not chain or by.get(chain[0].split('\t')[2]) != line: continue
            proof = lambda l: base64.b64encode(_http(f'{U}/rough/{RT.search(l)[1]}.rt', key, binary=True)).decode()
            return {'goo': 1, 'url': U, 'line': line, 'tick': tick, 'chain': chain, 'rough': {'tick': proof(tick), 'tock': proof(tock)}}
    raise RuntimeError('no roughtime tock yet: try verify later, or notarize again')

def _rough(line, b64, cited=None):                                          # cloudflare's signed answer behind a roughtime line
    raw = base64.b64decode(b64)
    if sha(raw) != RT.search(line)[1]: raise ValueError('proof is not the one the line names')
    def dec(b):
        n = int.from_bytes(b[0:4], 'little'); hs = 8 * n; r = {}
        for i in range(n):
            t = b[4 * n + 4 * i: 4 * n + 4 * i + 4].rstrip(b'\0').decode('latin1')
            s = int.from_bytes(b[4 * i: 4 * i + 4], 'little') if i else 0
            e = int.from_bytes(b[4 * (i + 1): 4 * (i + 1) + 4], 'little') if i < n - 1 else len(b) - hs
            r[t] = b[hs + s: hs + e]
        return r
    r = dec(raw); cert = dec(r['CERT']); dele = dec(cert['DELE']); srep = dec(r['SREP'])
    if not _ed_ok(CFK, b'RoughTime v1 delegation signature--\0' + cert['DELE'], cert['SIG']): raise ValueError('not cloudflare (delegation sig)')
    if not _ed_ok(dele['PUBK'], b'RoughTime v1 response signature\0' + r['SREP'], r['SIG']): raise ValueError('not cloudflare (response sig)')
    m = int.from_bytes(srep['MIDP'], 'little')
    if not int.from_bytes(dele['MINT'], 'little') <= m <= int.from_bytes(dele['MAXT'], 'little'): raise ValueError('midpoint outside delegation')
    if cited is not None:                                                   # the nonce cloudflare signed = sha512(the cited line)
        h = lambda *x: hashlib.sha512(b''.join(x)).digest()[:64]
        x = h(b'\0', hashlib.sha512(cited.encode()).digest()); i = int.from_bytes(r['INDX'], 'little'); P = r['PATH']
        for o in range(0, len(P), 64):
            p = P[o:o + 64]; x = h(b'\1', p, x) if i & 1 else h(b'\1', x, p); i >>= 1
        if x != srep['ROOT']: raise ValueError('cloudflare did not sign this line')
    return m / 1e6, int.from_bytes(srep['RADI'], 'little') / 1e6

def _b64ok(x):                       # CANONICAL: decode then re-encode must give the same text, else one sig has many lines
    try: return base64.b64encode(base64.b64decode(x, validate=True)).decode() == x
    except Exception: return False

def _signed_by(l, pub):                                                   # a line signed by exactly this key
    when, who, after, rest = (l.split('\t', 3) + ['', '', '', ''])[:4]; m = re.match(r'^(.*) \|sig (\S+) (\S+)$', rest)
    if not m or m[2] != pub or not _b64ok(m[3]): return False
    P = base64.b64decode(pub)
    return 'e-' + sha(P, 16) == who and _ed_ok(P, f'{when}\t{who}\t{after}\t{m[1]}'.encode(), base64.b64decode(m[3]))

def verify(p, relay=None):
    try:
        if isinstance(p, str): p = json.loads(p)
        relay = relay or os.environ.get('GOO_RELAY') or RELAYS.get(p.get('url'))
        if not relay: raise ValueError(f"unknown relay {p.get('url')}: pass relay='<its pub b64>'")
        if not isinstance(p.get('chain'), list) or not p['chain']: raise ValueError('no tock: the chain must hold at least the tock line')
        L = [p['tick'], p['line'], *p['chain']]
        if not _signed_by(p['tick'], relay): raise ValueError('tick is not signed by the relay')
        if not _signed_by(L[-1], relay): raise ValueError('tock is not signed by the relay')
        for k in range(1, len(L)):
            if L[k].split('\t')[2] not in W(L[k - 1]): raise ValueError(f'chain broken at line {k}')
        when, who, after, rest = p['line'].split('\t', 3); m = re.match(r'^(.*) \|sig (\S+) (\S+)$', rest)
        if not m: raise ValueError('line is not signed')
        if not (_b64ok(m[2]) and _b64ok(m[3])): raise ValueError('sig is not canonical base64')
        pub = base64.b64decode(m[2])
        if 'e-' + sha(pub, 16) != who or not _ed_ok(pub, f'{when}\t{who}\t{after}\t{m[1]}'.encode(), base64.b64decode(m[3])):
            raise ValueError('line signature fails')
        lm, lr = _rough(p['tick'], p['rough']['tick'])                     # your line cites the tick, the tick holds this answer
        hm, hr = _rough(L[-1], p['rough']['tock'], L[-2])                   # cloudflare signed the line the tock cites
        a, b = round(lm - lr, 3), round(hm + hr, 3)
        if b < a: raise ValueError('before is earlier than after')
        return {'ok': True, 'who': who, 'where': sha(p['line'], 32), 'what': m[1], 'after': a, 'before': b, 'span': round(b - a, 3),
                'relay': 'e-' + sha(base64.b64decode(relay), 16), 'trust': 'times: cloudflare roughtime key. on this goo: the pinned relay key', 'said': f'existed after {a} and before {b} (unix secs)'}
    except Exception as e:
        return {'ok': False, 'why': str(e)}

if __name__ == '__main__':
    cmd, arg = (sys.argv[1:] + ['', ''])[:2]
    if cmd == 'notarize': print(json.dumps(notarize(arg, hash=os.environ.get('HASH'))))
    elif cmd == 'verify':
        v = verify(open(arg).read()); print(json.dumps(v, indent=1)); sys.exit(0 if v['ok'] else 1)
    else: sys.exit('usage: GOO_KEY=.. python3 goo_sdk.py notarize "what"  |  python3 goo_sdk.py verify proof.json')
