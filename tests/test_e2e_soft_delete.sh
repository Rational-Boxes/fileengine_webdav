#!/usr/bin/env bash
# Copyright (C) 2026 James Hickman
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published by
# the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
#
# E2E: a WebDAV DELETE is the platform's SOFT delete, undone from the web UI.
#
#  * a folder DELETE is ONE soft delete: its children keep their own state,
#    disappear from WebDAV while the folder is deleted (cached paths too), and
#    come back when the folder is undeleted (before: every child was deleted on
#    its own and the folder came back empty);
#  * hrefs are percent-encoded, so a client that deletes by the href it was given
#    reaches the file — a LibreOffice lock file ".~lock.x.odt#" was a 404 in
#    GVFS/Thunar because the raw '#' read as a fragment;
#  * a MOVEd folder's old child paths stop resolving.
#
# Needs the dev stack (bridge :8090, ldap_manager :8093, WebDAV :8088, MailHog).
#   FE_PASS=… tests/test_e2e_soft_delete.sh
set -u
API=${API:-http://localhost:8090}; IDM=${IDM:-http://localhost:8093}
DAV=${DAV:-http://localhost:8088}; MAILHOG=${MAILHOG:-http://localhost:8025}
USER=${FE_USER:-testuser@rationalboxes.com}; PASS=${FE_PASS:?set FE_PASS}
pass=0; fail=0
ok()  { echo "  ✓ $1"; pass=$((pass+1)); }
bad() { echo "  ✗ $1 — $2"; fail=$((fail+1)); }
check() { [ "$2" = "$3" ] && ok "$1" || bad "$1" "expected $2, got $3"; }
jget() { python3 -c "import sys,json;print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }

login() {   # password, then the email second factor if the tenant asks for one
  local first tok mfatok code
  curl -s -X DELETE "$MAILHOG/api/v1/messages" >/dev/null
  first=$(curl -s -u "$USER:$PASS" -X POST "$API/v1/auth/token")
  tok=$(jget token <<<"$first"); [ -n "$tok" ] && { echo "$tok"; return; }
  mfatok=$(jget mfa_token <<<"$first")
  curl -s -X POST "$API/v1/auth/2fa" -H 'Content-Type: application/json' \
    -d "{\"mfa_token\":\"$mfatok\",\"action\":\"send\",\"method\":\"email\"}" >/dev/null
  for _ in 1 2 3 4 5 6 7 8; do
    sleep 1
    code=$(curl -s "$MAILHOG/api/v2/messages" | python3 -c "
import sys,json,re,quopri
items=json.load(sys.stdin).get('items',[])
b=quopri.decodestring(items[0]['Content']['Body']).decode('utf-8','ignore') if items else ''
print((re.findall(r'\b(\d{6})\b', b) or [''])[0])")
    [ -n "$code" ] && break
  done
  curl -s -X POST "$API/v1/auth/2fa" -H 'Content-Type: application/json' \
    -d "{\"mfa_token\":\"$mfatok\",\"method\":\"email\",\"code\":\"$code\"}" | jget token
}

TOKEN=$(login); [ -n "$TOKEN" ] || { echo "login failed"; exit 1; }
B=(-H "Authorization: Bearer $TOKEN")
CRED=$(curl -s "${B[@]}" -H 'Content-Type: application/json' \
       -d '{"label":"e2e-soft-delete","scopes":["webdav"]}' "$IDM/v1/me/service-credentials")
KEY=$(jget key_id <<<"$CRED"); SEC=$(jget secret <<<"$CRED")
[ -n "$KEY" ] || { echo "no WebDAV credential: $CRED"; exit 1; }
trap 'curl -s "${B[@]}" -X DELETE "$IDM/v1/me/service-credentials/$KEY" -o /dev/null' EXIT
D=(-s -u "$KEY:$SEC")
dav() { curl "${D[@]}" -o /dev/null -w '%{http_code}' "$@"; }
WORK=$(mktemp -d); trap 'rm -rf "$WORK"; curl -s "${B[@]}" -X DELETE "$IDM/v1/me/service-credentials/$KEY" -o /dev/null' EXIT
echo hello > "$WORK/f"
T="e2e-softdel-$$"

# name -> uid among $1's children, deleted ones included
uid_in() { curl -s "${B[@]}" "$API/v1/dirs/$1?deleted=true" | python3 -c "
import sys,json; d=json.load(sys.stdin); e=d.get('entries',d if isinstance(d,list) else [])
print(next((x['uid'] for x in e if x['name']==sys.argv[1]),''))" "$2"; }
names() { curl -s "${B[@]}" "$API/v1/dirs/$1$2" | python3 -c "
import sys,json; d=json.load(sys.stdin); e=d.get('entries',d if isinstance(d,list) else [])
print(' '.join(sorted(x['name']+('(deleted)' if x.get('deleted') else '') for x in e)))"; }

echo "[a folder DELETE is one soft delete, undone in one step]"
dav -X MKCOL "$DAV/$T/" >/dev/null; dav -X MKCOL "$DAV/$T/sub/" >/dev/null
dav -T "$WORK/f" "$DAV/$T/a.txt" >/dev/null; dav -T "$WORK/f" "$DAV/$T/sub/c.txt" >/dev/null
check "a child is reachable (and now cached)" 207 "$(dav -X PROPFIND -H 'Depth: 0' "$DAV/$T/sub/c.txt")"
TOPU=$(uid_in root "$T")
check "DELETE the folder" 204 "$(dav -X DELETE "$DAV/$T/")"
check "the folder is gone from WebDAV" 404 "$(dav -X PROPFIND -H 'Depth: 0' "$DAV/$T/")"
check "so is a child whose path was cached" 404 "$(dav -X PROPFIND -H 'Depth: 0' "$DAV/$T/sub/c.txt")"
check "the folder shows as deleted in the web UI's listing" "$T(deleted)" "$(names root '?deleted=true' | tr ' ' '\n' | grep -x "$T(deleted)")"
check "its children were NOT deleted one by one" "a.txt sub" "$(names "$TOPU" '?deleted=true')"
check "Undelete the folder (web UI)" 204 "$(curl -s "${B[@]}" -o /dev/null -w '%{http_code}' -X POST "$API/v1/files/$TOPU/undelete")"
check "everything that was in it is back" "a.txt sub" "$(names "$TOPU" '')"
check "and reachable over WebDAV again" 207 "$(dav -X PROPFIND -H 'Depth: 0' "$DAV/$T/sub/c.txt")"

echo "[a file DELETE is a soft delete too]"
check "DELETE a file" 204 "$(dav -X DELETE "$DAV/$T/a.txt")"
AU=$(uid_in "$TOPU" a.txt)
check "Undelete it" 204 "$(curl -s "${B[@]}" -o /dev/null -w '%{http_code}' -X POST "$API/v1/files/$AU/undelete")"
check "it is back" 200 "$(dav "$DAV/$T/a.txt")"

echo "[hrefs are percent-encoded, so deleting by the href works]"
check "PUT a LibreOffice lock file" 201 "$(dav -T "$WORK/f" "$DAV/$T/.~lock.report.odt%23")"
check "PUT a name with space, % and ?" 201 "$(dav -T "$WORK/f" "$DAV/$T/50%25%20off%3F.txt")"
hrefs=$(curl "${D[@]}" -X PROPFIND -H 'Depth: 1' "$DAV/$T/" | grep -o '<D:href>[^<]*' | sed 's/<D:href>//')
grep -qx "/$T/.~lock.report.odt%23" <<<"$hrefs" && ok "the lock file's href carries %23, not a raw #" || bad "lock href" "$hrefs"
grep -qx "/$T/50%25%20off%3F.txt" <<<"$hrefs" && ok "space, % and ? are encoded" || bad "encoded href" "$hrefs"
for h in "/$T/.~lock.report.odt%23" "/$T/50%25%20off%3F.txt"; do
  check "DELETE by the href it was given ($h)" 204 "$(dav -X DELETE "$DAV$h")"
done

echo "[a MOVEd folder's old paths stop resolving]"
check "MOVE the folder" 201 "$(dav -X MOVE -H "Destination: $DAV/$T-moved/" "$DAV/$T/")"
check "the old child path is gone" 404 "$(dav -X PROPFIND -H 'Depth: 0' "$DAV/$T/sub/c.txt")"
check "the new one works" 207 "$(dav -X PROPFIND -H 'Depth: 0' "$DAV/$T-moved/sub/c.txt")"
dav -X DELETE "$DAV/$T-moved/" >/dev/null

echo
echo "RESULT: $pass passed, $fail failed"
[ "$fail" -eq 0 ]
