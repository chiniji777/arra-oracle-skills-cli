#!/usr/bin/env bash
# Application runtime gate. Manual route/authorization tests remain mandatory.
# `check` always returns success; the compact condition form cannot fall through to both branches.
# shellcheck disable=SC2015
set +e

PASS=0
FAIL=0
WARN=0

check() {
  local name="$1" result="$2" detail="${3:-}"
  case "$result" in
    pass) printf '  PASS %-42s %s\n' "$name" "$detail"; PASS=$((PASS+1)) ;;
    warn) printf '  WARN %-42s %s\n' "$name" "$detail"; WARN=$((WARN+1)) ;;
    *)    printf '  FAIL %-42s %s\n' "$name" "$detail"; FAIL=$((FAIL+1)) ;;
  esac
}

for required_name in SERVICE_UNIT SERVICE_DIR APP_PORT PUBLIC_URL; do
  if [ -z "${!required_name:-}" ]; then
    echo "Missing required environment variable: $required_name" >&2
    exit 2
  fi
done
if [[ ! "$APP_PORT" =~ ^[0-9]{1,5}$ ]] || [ "$APP_PORT" -lt 1 ] || [ "$APP_PORT" -gt 65535 ]; then
  echo "APP_PORT must be 1..65535" >&2
  exit 2
fi
if [[ "$PUBLIC_URL" != https://* ]]; then
  echo "PUBLIC_URL must start with https://" >&2
  exit 2
fi

echo "=== deploy-vps application verify: $SERVICE_UNIT ==="

[ "$(systemctl is-active "$SERVICE_UNIT" 2>/dev/null)" = active ] \
  && check "service active" pass || check "service active" fail
RUN_ACCOUNT=$(systemctl show "$SERVICE_UNIT" -p User --value 2>/dev/null)
if [ -n "$RUN_ACCOUNT" ] && [ "$RUN_ACCOUNT" != root ]; then
  check "dedicated non-root service account" pass "$RUN_ACCOUNT"
else
  check "dedicated non-root service account" fail "current=${RUN_ACCOUNT:-root}"
fi
ACCOUNT_SHELL=$(getent passwd "$RUN_ACCOUNT" 2>/dev/null | cut -d: -f7)
case "$ACCOUNT_SHELL" in
  */nologin|*/false) check "service account has no login shell" pass "$ACCOUNT_SHELL" ;;
  *) check "service account has no login shell" fail "current=${ACCOUNT_SHELL:-unknown}" ;;
esac

unit_prop() { systemctl show "$SERVICE_UNIT" -p "$1" --value 2>/dev/null; }
[ "$(unit_prop NoNewPrivileges)" = yes ] && check "NoNewPrivileges=yes" pass || check "NoNewPrivileges=yes" fail
[ "$(unit_prop PrivateTmp)" = yes ] && check "PrivateTmp=yes" pass || check "PrivateTmp=yes" fail
case "$(unit_prop ProtectSystem)" in strict|full) check "ProtectSystem enabled" pass "$(unit_prop ProtectSystem)" ;; *) check "ProtectSystem enabled" fail "$(unit_prop ProtectSystem)" ;; esac
case "$(unit_prop ProtectHome)" in yes|read-only|tmpfs) check "ProtectHome enabled" pass "$(unit_prop ProtectHome)" ;; *) check "ProtectHome enabled" fail "$(unit_prop ProtectHome)" ;; esac
[ "$(unit_prop ProtectKernelTunables)" = yes ] && check "ProtectKernelTunables=yes" pass || check "ProtectKernelTunables=yes" fail
[ "$(unit_prop ProtectKernelModules)" = yes ] && check "ProtectKernelModules=yes" pass || check "ProtectKernelModules=yes" fail
[ "$(unit_prop ProtectControlGroups)" = yes ] && check "ProtectControlGroups=yes" pass || check "ProtectControlGroups=yes" fail
[ "$(unit_prop RestrictSUIDSGID)" = yes ] && check "RestrictSUIDSGID=yes" pass || check "RestrictSUIDSGID=yes" fail
[ "$(unit_prop LockPersonality)" = yes ] && check "LockPersonality=yes" pass || check "LockPersonality=yes" fail
case "$(unit_prop UMask)" in
  0027|0077) check "restrictive service UMask" pass "$(unit_prop UMask)" ;;
  *) check "restrictive service UMask" fail "current=$(unit_prop UMask)" ;;
esac

if [ -d "$SERVICE_DIR" ]; then
  check "service directory exists" pass "$SERVICE_DIR"
else
  check "service directory exists" fail "$SERVICE_DIR"
fi

BROAD_SECRET_COUNT=0
while IFS= read -r secret_file; do
  mode=$(stat -c %a "$secret_file" 2>/dev/null)
  file_owner=$(stat -c %U "$secret_file" 2>/dev/null)
  file_group=$(stat -c %G "$secret_file" 2>/dev/null)
  bad_mode=0
  if (( (8#$mode & 0007) != 0 || (8#$mode & 0030) != 0 )); then
    bad_mode=1
  fi
  if [ "$file_owner" != root ] && [ "$file_owner" != "$RUN_ACCOUNT" ]; then
    bad_mode=1
  fi
  if (( (8#$mode & 0040) != 0 )) && ! id -Gn "$RUN_ACCOUNT" 2>/dev/null | tr ' ' '\n' | grep -Fxq "$file_group"; then
    bad_mode=1
  fi
  if [ "$bad_mode" -ne 0 ]; then
    echo "  broad secret mode=$mode path=$secret_file"
    BROAD_SECRET_COUNT=$((BROAD_SECRET_COUNT+1))
  fi
done < <(find "$SERVICE_DIR" -maxdepth 4 -type f \( -name '.env' -o -name '.env.*' -o -name '*credentials*.json' -o -name '*.pem' -o -name '*.key' \) ! -name '.env.example' 2>/dev/null)
[ "$BROAD_SECRET_COUNT" -eq 0 ] && check "secret files restricted" pass || check "secret files restricted" fail "$BROAD_SECRET_COUNT file(s)"

WORLD_WRITABLE_COUNT=$(find "$SERVICE_DIR" -xdev -perm -0002 -print 2>/dev/null | head -20 | tee /dev/stderr | wc -l)
[ "$WORLD_WRITABLE_COUNT" -eq 0 ] && check "service tree not world-writable" pass || check "service tree not world-writable" fail "$WORLD_WRITABLE_COUNT path(s)"

PORT_LINES=$(ss -H -ltn "sport = :$APP_PORT" 2>/dev/null)
if [ -z "$PORT_LINES" ]; then
  check "application listener exists" fail "port=$APP_PORT"
elif awk '{print $4}' <<< "$PORT_LINES" | grep -Evq '^(127\.0\.0\.1|\[::1\]|localhost):'; then
  check "application binds loopback only" fail "port=$APP_PORT"
else
  check "application binds loopback only" pass "port=$APP_PORT"
fi

PLAIN_URL="http://${PUBLIC_URL#https://}"
PLAIN_RESULT=$(curl -sS -o /dev/null -w '%{http_code} %{redirect_url}' --max-time 15 "$PLAIN_URL" 2>/dev/null)
PLAIN_STATUS=${PLAIN_RESULT%% *}
PLAIN_REDIRECT=${PLAIN_RESULT#* }
if [[ "$PLAIN_STATUS" =~ ^30[178]$ ]] && [[ "$PLAIN_REDIRECT" == https://* ]]; then
  check "HTTP redirects to HTTPS" pass "$PLAIN_STATUS"
else
  check "HTTP redirects to HTTPS" fail "status=$PLAIN_STATUS redirect=$PLAIN_REDIRECT"
fi

HEADER_TEXT=$(curl -sS -D - -o /dev/null --max-time 15 "$PUBLIC_URL" 2>/dev/null | tr -d '\r')
STATUS_CODE=$(awk 'NR==1 {print $2}' <<< "$HEADER_TEXT")
[[ "$STATUS_CODE" =~ ^[123][0-9][0-9]$ ]] && check "HTTPS responds" pass "status=$STATUS_CODE" || check "HTTPS responds" fail "status=$STATUS_CODE"
grep -qi '^strict-transport-security:' <<< "$HEADER_TEXT" && check "HSTS present" pass || check "HSTS present" fail
grep -qi '^x-content-type-options:[[:space:]]*nosniff' <<< "$HEADER_TEXT" && check "X-Content-Type-Options present" pass || check "X-Content-Type-Options present" fail
grep -qi '^referrer-policy:' <<< "$HEADER_TEXT" && check "Referrer-Policy present" pass || check "Referrer-Policy present" fail
if grep -qi '^x-frame-options:' <<< "$HEADER_TEXT" || grep -qi '^content-security-policy:.*frame-ancestors' <<< "$HEADER_TEXT"; then
  check "frame embedding restricted" pass
else
  check "frame embedding restricted" fail
fi
grep -qi '^content-security-policy:' <<< "$HEADER_TEXT" && check "Content-Security-Policy present" pass || check "Content-Security-Policy present" warn "build a route-compatible policy"
grep -qi '^x-powered-by:' <<< "$HEADER_TEXT" && check "framework header hidden" warn "X-Powered-By disclosed" || check "framework header hidden" pass

AUTHORITY=${PUBLIC_URL#https://}
AUTHORITY=${AUTHORITY%%/*}
TLS_HOST=${AUTHORITY%%:*}
TLS_PORT=${AUTHORITY##*:}
[ "$TLS_PORT" = "$AUTHORITY" ] && TLS_PORT=443
for old_flag in -tls1 -tls1_1; do
  if timeout 8 openssl s_client -connect "${TLS_HOST}:${TLS_PORT}" -servername "$TLS_HOST" "$old_flag" -cipher 'DEFAULT:@SECLEVEL=0' -brief </dev/null 2>&1 | grep -q 'CONNECTION ESTABLISHED'; then
    check "$old_flag rejected" fail "legacy TLS accepted"
  else
    check "$old_flag rejected" pass
  fi
done

if [ -f "$SERVICE_DIR/package-lock.json" ]; then
  if command -v npm >/dev/null 2>&1; then
    if (cd "$SERVICE_DIR" && npm ls --omit=dev >/dev/null 2>&1); then
      check "production dependency tree coherent" pass
    else
      check "production dependency tree coherent" fail
    fi
    if (cd "$SERVICE_DIR" && npm audit --omit=dev --audit-level=high >/dev/null 2>&1); then
      check "no high production npm advisory" pass
    else
      check "no high production npm advisory" fail
    fi
  else
    check "npm dependency verification" fail "npm missing"
  fi
  if [ -d "$SERVICE_DIR/.git" ]; then
    if git -C "$SERVICE_DIR" diff --quiet -- package-lock.json; then
      check "lockfile has no worktree drift" pass
    else
      check "lockfile has no worktree drift" fail
    fi
  else
    check "deployed lockfile matches release" warn "record and compare the approved hash externally"
  fi
fi

echo
echo "MANUAL REQUIRED: route matrix, object-ID substitution, GET side effects, durable rate limits, session revocation, CSRF/origin, webhook replay, upload authorization, source maps, and synthetic end-to-end tests."
echo "=== summary: $PASS pass, $WARN warn, $FAIL fail ==="
[ "$FAIL" -eq 0 ]
