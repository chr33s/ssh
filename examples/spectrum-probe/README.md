# Spectrum idle-session probe

Measures how long SSH sessions survive in production on the path Spectrum → Worker `connect(socket)` → Durable Object → `SshServer`, with and without keepalives, and across a deploy. Cloudflare does not document idle timeouts or connection lifetime for inbound TCP held by a Durable Object, so this probe measures them.

Each test session runs `idle <n>` on the server. Nothing crosses the wire until `n` seconds have passed, then the server prints `alive after <n>s`. The Durable Object records every session (start, end, command, outcome) in SQLite and serves the records at `GET /sessions`.

## Setup

```sh
cd examples/spectrum-probe
ssh-keygen -t ed25519 -N "" -f host_key     # server identity (keep it stable)
ssh-keygen -t ed25519 -N "" -f probe_key    # client identity

npx wrangler secret put HOST_KEY < host_key
npx wrangler secret put AUTHORIZED_KEY < probe_key.pub
openssl rand -hex 16 | tee probe_token | npx wrangler secret put PROBE_TOKEN
npx wrangler deploy
```

Then create a Spectrum application with **Worker origin** `ssh-spectrum-probe`, for example `probe.example.com:22` ([docs](https://developers.cloudflare.com/workers/runtime-apis/handlers/connect/)). Spectrum TLS termination must be off, because SSH is not TLS.

To try it locally first, put the three secrets in `.dev.vars` (wrap `HOST_KEY` in double quotes; multi-line values are allowed), run `npx wrangler dev`, then `./probe.sh 127.0.0.1 8788 probe_key idle 5`.

## Test plan

Run each phase for at least an hour. Sessions in a phase run concurrently. Use `TCPKeepAlive=no` so only SSH-level traffic counts (the script sets it).

| Phase | Deploy with                                                               | Command                                               | Measures                                                   |
| ----- | ------------------------------------------------------------------------- | ----------------------------------------------------- | ---------------------------------------------------------- |
| A1    | `npx wrangler deploy --var SERVER_KEEPALIVE_MS:0`                         | `./probe.sh probe.example.com 22 probe_key idle`      | Idle limit of a fully silent connection                    |
| A2    | (same)                                                                    | `./probe.sh probe.example.com 22 probe_key client-ka` | Client keepalives (`ServerAliveInterval=30`) keep it alive |
| B     | `npx wrangler deploy --var SERVER_KEEPALIVE_MS:30000`                     | `./probe.sh probe.example.com 22 probe_key idle`      | `SshServer` keepalives keep it alive                       |
| C     | B, then start `./probe.sh … idle 1800` and redeploy after about 2 minutes | (same)                                                | Whether open sessions survive a deploy (expected: no)      |

Default idle durations are 60, 300, 900, 1800, and 3600 seconds. Pass your own as extra arguments, for example `… idle 120 600 7200`. If A1 drops, rerun it with durations around the elapsed time it reported to narrow down the limit.

## Reading results

`probe.sh` prints one row per session:

```
idle_s   result    elapsed  detail
60       survived  60s
900      DROPPED   412s     exit=255 Connection closed by 203.0.113.7 port 22
```

The server side, including sessions that never reported back:

```sh
curl -s -H "authorization: Bearer $(cat probe_token)" https://<worker-host>/sessions | jq
```

`outcome` is one of `completed`, `dropped after <n>s idle` (the DO saw the socket close), or `instance restarted` (the DO itself was replaced mid-session, such as by a deploy or eviction). The rows also appear live in `npx wrangler tail`.

Please record:

1. The A1 drop time, or "none up to 3600s". This is the idle limit to beat.
2. Whether A2 and B survive past that limit. A keepalive interval under the limit is then enough; set `keepaliveIntervalMs` on `SshServer` accordingly.
3. The C outcome, plus any `instance restarted` rows you see outside of deploys (unexpected eviction).
