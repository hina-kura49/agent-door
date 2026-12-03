#!/bin/bash
# Smoke test for a built (and possibly signed) agent-door binary.
#
#   scripts/smoke-test.sh path/to/agent-door [expected-version]
#
# Runs under a throwaway HOME so nothing on this machine is touched:
#   - `--version` (and the expected version, if given)
#   - `guard scan --strict` finds a Co-Authored-By trailer and passes a clean commit
#   - `init` + `serve` on a spare port answers on 127.0.0.1 (the proxy works under
#     the hardened runtime)
set -euo pipefail
bin="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
want="${2:-}"

tmp="$(mktemp -d)"
pid=""
cleanup() {
  [ -n "$pid" ] && kill "$pid" 2>/dev/null || true
  rm -rf "$tmp"
}
trap cleanup EXIT
export HOME="$tmp/home"
mkdir -p "$HOME"
export GIT_CONFIG_NOSYSTEM=1 GIT_AUTHOR_NAME=smoke GIT_AUTHOR_EMAIL=smoke@example.invalid
export GIT_COMMITTER_NAME=smoke GIT_COMMITTER_EMAIL=smoke@example.invalid

ver="$("$bin" --version)"
echo "$ver"
if [ -n "$want" ] && [ "$ver" != "agent-door $want" ]; then
  echo "expected 'agent-door $want', got '$ver'" >&2
  exit 1
fi

repo="$tmp/repo"
git init -q "$repo"
git -C "$repo" commit -q --allow-empty -m "clean commit"
(cd "$repo" && "$bin" guard scan --strict HEAD)
git -C "$repo" commit -q --allow-empty -m "signed commit

Co-Authored-By: Claude <noreply@anthropic.com>"
if (cd "$repo" && "$bin" guard scan --strict HEAD); then
  echo "guard scan --strict should have failed on a Co-Authored-By trailer" >&2
  exit 1
fi
(cd "$repo" && "$bin" guard scan --json HEAD) | grep -q '"rule_id":"claude-coauthor"'
echo "guard scan: ok"

"$bin" init >/dev/null

# With AGENT_DOOR_EXIT_WITH_PARENT=1 (what AgentDoor.app sets), `serve` must
# exit when its parent dies, even by SIGKILL.
AGENT_DOOR_EXIT_WITH_PARENT=1 sh -c '"$1" serve --port 18878 >/dev/null 2>&1 & echo $! >"$2"; wait' \
  _ "$bin" "$tmp/child.pid" &
parent=$!
for _ in $(seq 1 50); do [ -s "$tmp/child.pid" ] && break; sleep 0.1; done
child="$(cat "$tmp/child.pid")"
sleep 0.5
kill -0 "$child" || { echo "serve child did not start" >&2; exit 1; }
kill -9 "$parent"
wait "$parent" 2>/dev/null || true
for _ in $(seq 1 50); do kill -0 "$child" 2>/dev/null || break; sleep 0.1; done
if kill -0 "$child" 2>/dev/null; then
  kill "$child"
  echo "serve kept running after its parent died" >&2
  exit 1
fi
echo "exit with parent: ok"

port=18877
"$bin" serve --port "$port" >"$tmp/serve.log" 2>&1 &
pid=$!
for _ in $(seq 1 50); do
  if curl -s --noproxy '*' -m 1 "http://127.0.0.1:$port/" | grep -q "agent-door is running"; then
    echo "serve: ok"
    exit 0
  fi
  sleep 0.2
done
echo "serve did not answer on 127.0.0.1:$port" >&2
cat "$tmp/serve.log" >&2
exit 1
