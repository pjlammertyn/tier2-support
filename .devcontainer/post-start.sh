#!/usr/bin/env bash
set -euo pipefail

export GORTEX_DAEMON_SOCKET="${GORTEX_DAEMON_SOCKET:-$HOME/.gortex/cache/daemon.sock}"
gortex_cache_dir="$HOME/.gortex/cache"
pid_file="$gortex_cache_dir/daemon.pid"
state_file="$gortex_cache_dir/daemon.state.json"

mkdir -p "$(dirname "$GORTEX_DAEMON_SOCKET")" "$gortex_cache_dir"

is_live_gortex_daemon() {
  local pid="$1"
  [ -n "$pid" ] && [[ "$pid" =~ ^[0-9]+$ ]] || return 1
  [ -r "/proc/$pid/cmdline" ] || return 1
  tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null | grep -Eq '(^|/)gortex[[:space:]]+daemon[[:space:]]+start([[:space:]]|$)'
}

if ! gortex daemon status >/dev/null 2>&1; then
  existing_pid=""
  if [ -r "$pid_file" ]; then
    existing_pid="$(tr -d '[:space:]' < "$pid_file" 2>/dev/null || true)"
  fi

  if ! is_live_gortex_daemon "$existing_pid"; then
    rm -f "$GORTEX_DAEMON_SOCKET" "$pid_file" "$state_file"
    if ! gortex daemon start --detach </dev/null >/tmp/gortex-daemon.log 2>&1; then
      cat /tmp/gortex-daemon.log >&2 || true
      exit 1
    fi
  fi

  for ((i = 0; i < 20; i++)); do
    gortex daemon status >/dev/null 2>&1 && break
    sleep 0.5
  done
fi

if [ -d /workspace/.git ]; then
  repos_out="$(gortex repos 2>/dev/null || true)"
  if ! grep -Fq "/workspace" <<<"$repos_out"; then
    setsid -f gortex track /workspace </dev/null >/tmp/gortex-track.log 2>&1
  fi
fi
