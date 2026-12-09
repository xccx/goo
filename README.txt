goo: game observing order

goo is a plain text log, one line per claim. you sign a line. clocks answer it in seconds
(cloudflare roughtime, solana, a vdf). bitcoin seals it in hours. anyone checks it offline,
trusting cloudflare, solana, math and bitcoin, not us.

RUN YOUR OWN GOO   node 18+, openssl 3, about a minute

  git clone https://github.com/xccx/goo && cd goo && mkdir data
  openssl genpkey -algorithm ed25519 -out data/relay.pem
  openssl rand -hex 16 > my-key.txt && tr -d '\n' < my-key.txt | openssl dgst -sha256 -r | cut -c1-64 > data/allow.txt
  GOO_DIR=data node goo.js &

SIGN A LINE, VERIFY IT

  export GOO_URL=http://127.0.0.1:3043 GOO_KEY=$(cat my-key.txt)
  export GOO_RELAY=$(openssl pkey -in data/relay.pem -pubout -outform DER | tail -c 32 | base64)
  node goo-sdk.js notarize "hello goo" > proof.json && node goo-sdk.js verify proof.json

  "ok": true and a span of about 2 secs: your line existed inside that span, by cloudflare's signed clock.
  the log is data/ask-log.txt. read it with cat.

THEN
  tweak   every part reads env (GOO_DIR, CLOCKS, STAFF). REFERENCE.txt has the line format and every rule
  toss    run many goos, point your bots at them, backdate, forge, sybil. the verifiers name the lies
  clocks  goosol.js, goovdf.py, goots.py (python venv: chiavdf, opentimestamps-client). crontab.txt + *.service as we run them
  KIN     sign "vouch e-<key>". the first voucher is MOM
  talk    goonostr.py posts your newest bitcoin-stamped head to nostr, tag goo
  never flood goo.th.ai. your own goo has no limits

WEN 350640000: 11.111111111 julian years before THE END (2038-01-19 03:14:08 UTC)
