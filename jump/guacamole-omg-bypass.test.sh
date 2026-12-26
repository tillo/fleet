#!/usr/bin/env bash
# Behaviour check for the OpenMobileGuac User-Agent bypass on jump.mdapi.ch
# (auth-snippet on the guacamole Ingress). Run against production after Fleet applies it.
# A "gate" result is the oauth2-proxy 302 to auth.mdapi.ch; "pass" is anything Guacamole answers.
set -u
BASE=${BASE:-https://jump.mdapi.ch}
PHONE='Dalvik/2.1.0 (Linux; U; Android 17; tenant-2 Build/CP2A.260605.016)'
OTHER='Dalvik/2.1.0 (Linux; U; Android 14; Pixel 8 Build/AP2A.240805.005)'
fails=0

probe() { # want ua method path [extra curl args...]
  local want=$1 ua=$2 method=$3 path=$4; shift 4
  local loc got
  loc=$(curl -sS -m 10 -o /dev/null -w '%{redirect_url}' -A "$ua" -X "$method" "$@" "$BASE$path")
  case $loc in https://auth.mdapi.ch/*) got=gate ;; *) got=pass ;; esac
  if [ "$got" = "$want" ]; then echo "ok   $want  $method $path [${ua%% (*}${ua:+ …}] $*"
  else echo "FAIL want=$want got=$got  $method $path ua=$ua $*"; fails=$((fails + 1)); fi
}

# The phone, before login: only the three sign-in endpoints get through.
probe pass "$PHONE" GET  /api/languages
probe pass "$PHONE" GET  /api/patches
probe pass "$PHONE" POST /api/tokens
probe pass "$PHONE" GET  /guacamole/api/languages
# The phone, after login: anything carrying a Guacamole token reaches Guacamole (which checks it).
probe pass "$PHONE" GET  /api/session/data/postgresql/connectionGroups/ROOT/tree -H 'Guacamole-Token: bogus'
probe pass "$PHONE" GET  '/websocket-tunnel?token=bogus&GUAC_ID=1'
# The phone without a token, off the sign-in endpoints: still gated.
probe gate "$PHONE" GET  /
probe gate "$PHONE" GET  /api/session/data/postgresql/connectionGroups/ROOT/tree
probe gate "$PHONE" GET  /api/patchesX
probe gate "$PHONE" GET  /api/patches/..%2Fsession
probe gate "$PHONE" GET  //api/tokens
probe gate "$PHONE" GET  / -H 'Guacamole-Token: bogus'
probe gate "$PHONE" GET  '/index.html?token=bogus'
# Everyone else: gated exactly as before.
probe gate "$OTHER" GET  /api/patches
probe gate "$OTHER" POST /api/tokens
probe gate curl/8   GET  /api/session/data/postgresql/connectionGroups/ROOT/tree -H 'Guacamole-Token: bogus'
probe gate curl/8   GET  '/websocket-tunnel?token=bogus'
probe gate ""       GET  /api/patches

echo "failures: $fails"
[ "$fails" -eq 0 ]
