#!/usr/bin/env bash
# Measure how long idle SSH sessions survive through Spectrum → Worker → Durable Object.
#
#   ./probe.sh <host> <port> <private-key> <mode> [durations...]
#
# mode:
#   idle       no keepalives from the client (pair with SERVER_KEEPALIVE_MS=0 for a fully
#              silent connection, or with server keepalives on to test them)
#   client-ka  OpenSSH ServerAliveInterval=30 (client keepalives)
# durations: idle seconds per session, run concurrently (default: 60 300 900 1800 3600)
#
# Each session runs `idle <n>` on the server: no bytes flow until n seconds pass.
# A session that prints "alive after <n>s" survived; anything else dropped.
set -u

host=${1:?host}
port=${2:?port}
key=${3:?private key}
mode=${4:?mode: idle | client-ka}
shift 4
durations=("${@:-60 300 900 1800 3600}")
read -r -a durations <<<"${durations[*]}"

case "$mode" in
  idle) alive=0 ;;
  client-ka) alive=30 ;;
  *) echo "unknown mode: $mode" >&2; exit 2 ;;
esac

known_hosts=$(mktemp)
out_dir=$(mktemp -d)
trap 'rm -rf "$known_hosts" "$out_dir"' EXIT

run() {
  local n=$1 start end rc
  start=$(date +%s)
  ssh -F /dev/null -T -i "$key" -p "$port" \
    -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=15 -o LogLevel=ERROR \
    -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known_hosts" \
    -o ServerAliveInterval="$alive" -o ServerAliveCountMax=3 -o TCPKeepAlive=no \
    "probe@$host" "idle $n" >"$out_dir/$n.out" 2>"$out_dir/$n.err"
  rc=$?
  end=$(date +%s)
  echo "$n $rc $((end - start))" >"$out_dir/$n.res"
}

# Accept the host key once before fanning out, so concurrent sessions agree on it.
ssh -F /dev/null -T -i "$key" -p "$port" -o BatchMode=yes -o IdentitiesOnly=yes -o LogLevel=ERROR \
  -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile="$known_hosts" \
  "probe@$host" "hello" >/dev/null || { echo "cannot connect to $host:$port" >&2; exit 1; }

echo "mode=$mode  ServerAliveInterval=$alive  started $(date -u +%FT%TZ)"
for n in "${durations[@]}"; do run "$n" & done
wait

printf '%-8s %-9s %-8s %s\n' idle_s result elapsed detail
for n in "${durations[@]}"; do
  read -r _ rc elapsed <"$out_dir/$n.res"
  if grep -q "alive after ${n}s" "$out_dir/$n.out"; then
    printf '%-8s %-9s %-8s\n' "$n" survived "${elapsed}s"
  else
    printf '%-8s %-9s %-8s %s\n' "$n" DROPPED "${elapsed}s" \
      "exit=$rc $(tr '\n' ' ' <"$out_dir/$n.err" | cut -c1-120)"
  fi
done
