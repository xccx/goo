# goonostr · cron hourly at :09 as cc
#  1 ONE kind 1 per hour, content = newest ots-stamped head where (goots stamps it at :07), tag t=goo
#  2 ots stamp the raw 32-byte id of every kind 1 we published -> ~/lol/heads/<eventid>.ots
#  3 ots upgrade those; when one completes, publish kind 1040 (NIP-03) e-tagged to its kind 1
# relays = ~/lol/nostr-relays.txt. records, append only, plain text:
#   ~/lol/nostr-heads.txt  "<where> <kind1 id> <ok relays>"
#   ~/lol/nostr-1040.txt   "<kind1 id> <kind1040 id> <ok relays>"
import asyncio, base64, os, re, subprocess, time
from datetime import timedelta
import nostr_sdk as n
from opentimestamps.calendar import RemoteCalendar
from opentimestamps.core.op import OpAppend, OpSHA256
from opentimestamps.core.serialize import StreamSerializationContext
from opentimestamps.core.timestamp import DetachedTimestampFile, Timestamp
D = os.environ.get('GOO_DIR', '/home/cc/lol'); HEADS = D + '/heads'; OTS = D + '/.venv/bin/ots'
KEYS = n.Keys.parse(open(D + '/nostr.key').read().strip())
RELAYS = [l.strip() for l in open(D + '/nostr-relays.txt') if l.strip() and not l.startswith('#')]
REC, REC1040 = D + '/nostr-heads.txt', D + '/nostr-1040.txt'
CALS = ['https://a.pool.opentimestamps.org', 'https://b.pool.opentimestamps.org',
        'https://a.pool.eternitywall.com', 'https://ots.btc.catallaxy.com']
log = lambda *a: print(time.strftime('%FT%T'), *a, flush=True)

def rec(p):
    try: return [l.split() for l in open(p) if l.strip()]
    except FileNotFoundError: return []

def newest_head():
    hs = [f for f in os.listdir(HEADS) if re.fullmatch(r'[0-9a-f]{16}\.txt', f)]
    return max(hs, key=lambda f: os.path.getmtime(f"{HEADS}/{f}"))[:16] if hs else None

def stamp_id(eid):                   # receipt whose digest IS the event id, as NIP-03 wants
    f = DetachedTimestampFile(OpSHA256(), Timestamp(bytes.fromhex(eid)))
    tip = f.timestamp.ops.add(OpAppend(os.urandom(16))).ops.add(OpSHA256())
    ok = 0
    for u in CALS:
        try: tip.merge(RemoteCalendar(u).submit(tip.msg, timeout=10)); ok += 1
        except Exception as e: log('calendar fail', u, repr(e)[:80])
    if not ok: return log('stamp fail', eid)
    with open(f"{HEADS}/{eid}.ots", 'xb') as fd: f.serialize(StreamSerializationContext(fd))
    log('stamped id', eid, ok, 'calendars')

async def send(c, e):
    out = await c.send_event(e)
    return sorted(str(u) for u in out.success), {str(k): v for k, v in out.failed.items()}

async def main():
    c = n.Client()
    for u in RELAYS: await c.add_relay(n.RelayUrl.parse(u))
    await c.try_connect(timedelta(seconds=15))     # waits; connect() alone sends before relays are up
    w = newest_head()
    if w and w not in {r[0] for r in rec(REC)}:
        e = n.EventBuilder(n.Kind(1), w).tags([n.Tag.parse(['t', 'goo'])]).finalize(KEYS)
        ok, bad = await send(c, e); log('kind1', w, e.id().to_hex(), 'ok', ok, 'failed', bad)
        if ok: open(REC, 'a').write(f"{w} {e.id().to_hex()} {','.join(ok)}\n")
    else: log('kind1 nothing new', w)
    done = {r[0] for r in rec(REC1040)}
    for w, eid, relays in rec(REC):
        p = f"{HEADS}/{eid}.ots"
        if not os.path.exists(p): stamp_id(eid); continue
        if eid in done: continue
        if subprocess.run([OTS, 'upgrade', p], capture_output=True).returncode != 0: continue   # still pending
        if os.path.exists(p + '.bak'): os.remove(p + '.bak')
        e = n.EventBuilder(n.Kind(1040), base64.b64encode(open(p, 'rb').read()).decode()).tags([
            n.Tag.parse(['e', eid, relays.split(',')[0]]), n.Tag.parse(['k', '1']),
            n.Tag.parse(['alt', 'opentimestamps attestation'])]).finalize(KEYS)
        ok, bad = await send(c, e); log('kind1040', eid, e.id().to_hex(), 'ok', ok, 'failed', bad)
        if ok: open(REC1040, 'a').write(f"{eid} {e.id().to_hex()} {','.join(ok)}\n")
    await c.disconnect()

asyncio.run(main())
