# Sovereign Secrets relay

Minimal ciphertext postbox. Python 3 stdlib only — no dependencies.
SQLite storage (or `:memory:`), deletes on ack, 7-day purge.

## Run locally

```sh
python3 relay.py            # PORT=8080, SOVEREIGN_DB=sovereign.db
curl localhost:8080/health
```

## Deploy free tier

**Fly.io** (Sydney region in `fly.toml`):
```sh
cd relay
# edit fly.toml: app = "your-unique-name"
fly launch --no-deploy   # or: fly apps create your-unique-name
fly deploy
```
Note: free machines auto-stop; first poll after idle wakes it (few seconds).
For persistent queue across restarts add a volume and point `SOVEREIGN_DB=/data/sovereign.db`
(already the Dockerfile default); without a volume the DB resets on redeploy —
undelivered messages are lost, identities/contacts live on phones so nothing else breaks.

**Render**: New → Blueprint, point at this folder (`render.yaml` included),
or New Web Service → Docker. Free tier sleeps when idle; `SOVEREIGN_DB=:memory:`.

**Railway**: New Project → Deploy from repo/folder, it picks up the Dockerfile.
Set `PORT` is automatic (relay reads `$PORT`).

Then in the Sovereign Secrets app, paste `https://your-relay-url` as the Relay URL.
HTTPS matters: it protects metadata in transit from network observers
(the relay operator still sees IDs/timing/size — see main README).

## Endpoints

- `GET /health`
- `POST /register {"id"}`
- `POST /send {"from","to","blob"}` → `{"ok":true,"mid":n}`
- `GET /poll?id=<sov id>` → `{"messages":[{mid,from,blob,ts}]}`
- `POST /ack {"id","mids":[...]}` → deletes delivered

Blob cap 64 KB. No auth by design (IDs are public keys; anyone can queue a
blob to an ID — same spam caveat as the app README).
