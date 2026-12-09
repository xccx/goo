# goo-vdf-verify.py LOG VDFLOG [N]   check the last N (default 20) "vdf" lines of a goo log. needs lol.py beside it + chiavdf
# get the files: curl -H "Authorization: Bearer KEY" https://goo.th.ai/log > log.txt ; /vdf/goo.log > goo.log ; /vdf/goo.vdf > goo.vdf
# per line: 1 its own ed25519 sig   2 its rung is in VDFLOG and lol.py replay says proof + chain hold   3 the rung started
#   from THIS line's after ("goo <after>"), with the same ticks and proof
# proves: at least TICKS sequential squarings were done AFTER the line it cites existed. elapsed work, not a time of day.
#   "existed before" comes from roughtime (goo-rough-verify.js) and btc (goots.py verify)
import base64, hashlib, os, re, subprocess, sys, tempfile
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__))); import lol
# WEAK: a small-order key or R (any sign bit), or S >= L, is never a signature. some openssl versions accept them
EDSMALL = {bytes.fromhex(h) for h in ('0000000000000000000000000000000000000000000000000000000000000000','0100000000000000000000000000000000000000000000000000000000000000','26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05','c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a','ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f','eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f')}
EDL = 2**252 + 27742317777372353535851937790883648493
def _weak(pub, sig):
    s = lambda x: bytes(x[:31]) + bytes([x[31] & 127]) in EDSMALL
    return len(pub) != 32 or len(sig) != 64 or s(pub) or s(sig[:32]) or int.from_bytes(sig[32:], 'little') >= EDL
def sigok(l):
    f = l.split('\t', 3); m = len(f) == 4 and re.match(r'^(.*) \|sig (\S+) (\S+)$', f[3])
    if not m: return False
    try: pub, sig = base64.b64decode(m[2]), base64.b64decode(m[3])
    except Exception: return False
    if 'e-' + hashlib.sha256(pub).hexdigest()[:16] != f[1] or _weak(pub, sig): return False
    with tempfile.NamedTemporaryFile() as k, tempfile.NamedTemporaryFile() as g, tempfile.NamedTemporaryFile() as s:
        k.write(bytes.fromhex('302a300506032b6570032100') + pub); k.flush(); g.write(f"{f[0]}\t{f[1]}\t{f[2]}\t{m[1]}".encode()); g.flush(); s.write(sig); s.flush()
        return subprocess.run(['openssl', 'pkeyutl', '-verify', '-pubin', '-keyform', 'DER', '-inkey', k.name, '-rawin', '-in', g.name, '-sigfile', s.name], capture_output=True).returncode == 0
if len(sys.argv) < 3: sys.exit('usage: python goo-vdf-verify.py LOG VDFLOG [N]')
LOG, VL = sys.argv[1], sys.argv[2]; N = int(sys.argv[3]) if len(sys.argv) > 3 else 20
rungs = lol.read(VL); stands = lol.replay(VL); pf = lol.proofs(VL)
byw = {lol.b32c(r['where']): (r, ok) for r, ok in zip(rungs, stands)}
ls = [l for l in open(LOG, encoding='utf-8', errors='replace').read().split('\n') if re.match(r'^[^#][^\t]*\t[^\t]+\t[^\t]+\tvdf \S+ ticks \d+ chain \S+ \|sig ', l)][-N:]
ok = bad = 0
for l in ls:
    where = hashlib.sha256(l.encode()).hexdigest()[:16]; when, who, after, what = l.split('\t', 3)
    rw, T, chain = re.match(r'^vdf (\S+) ticks (\d+) chain (\S+) \|sig ', what).groups()
    if not sigok(l): print(where, 'BAD sig'); bad += 1; continue
    if rw not in byw: print(where, 'MISSING rung', rw[:12], 'not in', VL); bad += 1; continue
    r, stood = byw[rw]
    if not stood: print(where, 'BAD rung: proof or chain fails replay'); bad += 1; continue
    if r['what'] != 'goo ' + after: print(where, 'BAD start: rung began from', r['what'], 'not this line\'s after', after); bad += 1; continue
    if r['ticks'] != int(T) or pf.get(rw, b'').hex()[:len(chain)] != chain: print(where, 'BAD: ticks or proof differ from the rung'); bad += 1; continue
    print(where, 'ok', T, 'sequential squarings done after', after); ok += 1
print(f'ok {ok}  bad {bad}'); sys.exit(1 if bad else 0)
