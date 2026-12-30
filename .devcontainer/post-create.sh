#!/usr/bin/env bash
set -e

# 1. Ensure ~/.gemini and ~/.config/varlock exist with strict permissions
mkdir -p "$HOME/.gemini"
mkdir -p "$HOME/.config/varlock" && chmod 700 "$HOME/.config/varlock"

# 2. User-level Gortex & RTK wiring (runs once per mounted ~/.gemini config)
export RTK_TELEMETRY_DISABLED=1
export DO_NOT_TRACK=1

if [ ! -f "$HOME/.gemini/.sandbox_tools_wired" ]; then
  gortex install || true
  rtk init -g --gemini --auto-patch < /dev/null || true
  touch "$HOME/.gemini/.sandbox_tools_wired"
fi

# 3. Per-repo wiring in /workspace
if [ -d /workspace/.git ]; then
  if [ ! -f /workspace/.git/.gortex_initialized ]; then
    (cd /workspace && gortex init && touch /workspace/.git/.gortex_initialized) || true
  fi
  if [ ! -f /workspace/.git/.rtk_initialized ]; then
    (cd /workspace && rtk init --agent antigravity --auto-patch < /dev/null && touch /workspace/.git/.rtk_initialized) || true
  fi
fi

# 4. Web dependencies & optional Playwright Chromium browser (matched to web/package-lock.json)
if [ -d /workspace/web ]; then
  (cd /workspace/web && ([ -d node_modules ] || npm ci --ignore-scripts)) \
    || echo "Warning: web npm ci failed; run 'npm --prefix web ci --ignore-scripts' manually." >&2
  if [ -x /workspace/web/node_modules/.bin/playwright ]; then
    (cd /workspace/web && npx playwright install chromium) \
      || echo "Warning: Playwright Chromium install failed; run 'cd /workspace/web && npx playwright install chromium' manually." >&2
  fi
fi
