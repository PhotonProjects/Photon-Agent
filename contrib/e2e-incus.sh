#!/bin/bash
# End to end exercise of the Incus driver, run on a host where both the agent
# and an Incus daemon are installed. Everything it makes is named `photon-e2e`
# and removed again at the end; it never touches an instance it did not make.
#
#   ./e2e-incus.sh
#
# Needs: curl, python3, incus, and an image aliased `alpine` in the local
# store (`incus image copy images:alpine/3.21 local: --alias alpine`).
set -u

BASE=${BASE:-http://127.0.0.1:8090}
T=$(photon-agent config get token)
STATUS_FILE=/run/photon-e2e.status
PASSED=0
FAILED=0

api() {
  local method=$1 path=$2 body=${3:-} out
  if [ -n "$body" ]; then
    out=$(curl -s -X "$method" -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
      -w '\n%{http_code}' --data-binary "$body" "$BASE$path")
  else
    out=$(curl -s -X "$method" -H "Authorization: Bearer $T" -w '\n%{http_code}' "$BASE$path")
  fi
  printf '%s' "${out##*$'\n'}" > "$STATUS_FILE"
  printf '%s' "${out%$'\n'*}"
}
status() { cat "$STATUS_FILE"; }
# check NAME EXPECTED ACTUAL
check() {
  if [ "$2" = "$3" ]; then PASSED=$((PASSED+1)); echo "  PASS  $1"
  else FAILED=$((FAILED+1)); echo "  FAIL  $1 — expected [$2] got [$3]"; fi
}
# J EXPRESSION <<< JSON. `d` is the payload: the `data` field when there
# is one, the whole document otherwise. An expression starting with [ or . is
# read as a path into it.
J() { python3 -c "import sys,json;j=json.load(sys.stdin);d=j['data'] if isinstance(j,dict) and 'data' in j else j;e='''$1''';print(eval(('d'+e) if e[:1] in '[.' else e, {'d': d}))"; }
# `incus list` reads a name as a prefix, so asking it about `photon-e2e` also
# finds `photon-e2e-adopted`. These two answer about one instance and no other.
named() { incus list -c n -f csv 2>/dev/null | grep -Fx -- "$1"; }
state_of() { incus list -c ns -f csv 2>/dev/null | awk -F, -v n="$1" '$1 == n { print $2 }'; }

UUID_A=33333333-3333-4333-8333-000000000001
UUID_B=33333333-3333-4333-8333-000000000002
UUID_C=33333333-3333-4333-8333-000000000003

cleanup() {
  for name in photon-e2e photon-e2e-copy photon-e2e-adopted; do
    incus delete --force "$name" >/dev/null 2>&1
  done
}
trap cleanup EXIT

echo "== the build says which driver it carries =="
out=$(api GET /api/system)
check "GET /api/system" 200 "$(status)"
check "driver" "incus" "$(J "['hypervisor']['driver']" <<<"$out")"
check "drivers carried" "['incus']" "$(J "['drivers']" <<<"$out")"
check "no templates" "False" "$(J "['capabilities']['templates']" <<<"$out")"
check "no restore in place" "False" "$(J "['capabilities']['restore']" <<<"$out")"
check "import offered" "True" "$(J "['capabilities']['import']" <<<"$out")"
check "consoles" "['spice', 'serial']" "$(J "['capabilities']['consoles']" <<<"$out")"

echo "== the node reports itself =="
NODE=$(api GET /api/nodes | J "[0]")
check "GET /api/nodes" 200 "$(status)"
echo "  node: $NODE"
out=$(api GET "/api/nodes/$NODE/status")
check "GET node status" 200 "$(status)"
check "processors counted" "True" "$(J "['cpu_count'] > 0" <<<"$out")"
check "memory counted" "True" "$(J "['memory_total'] > 0" <<<"$out")"
check "uptime read" "True" "$(J "['uptime'] > 0" <<<"$out")"

out=$(api GET "/api/nodes/$NODE/storages")
check "GET storages" 200 "$(status)"
check "the default pool is there" "True" "$(J "any(s['name'] == 'default' for s in d)" <<<"$out")"
out=$(api GET "/api/nodes/$NODE/bridges")
check "GET bridges" 200 "$(status)"
check "incusbr0 is there" "True" "$(J "any(b['name'] == 'incusbr0' for b in d)" <<<"$out")"
out=$(api GET "/api/nodes/$NODE/storages/default/volumes?content=vztmpl")
check "GET images" 200 "$(status)"
check "the alpine image is offered" "True" "$(J "any('alpine' in str(v['id']) for v in d)" <<<"$out")"

echo "== create a container from an image =="
body=$(cat <<EOF
{
  "uuid": "$UUID_A",
  "kind": "container",
  "id": "photon-e2e",
  "source": {"type": "image", "volume": "alpine"},
  "start": false,
  "spec": {
    "name": "photon-e2e",
    "cpu": {"cores": 2, "sockets": 1},
    "memory": {"size": 512},
    "disks": [{"bus": "rootfs", "index": 0, "storage": "default", "size": 2147483648}],
    "networks": [{"index": 0, "bridge": "incusbr0"}],
    "description": "made by the end to end test",
    "tags": ["e2e", "keepme"],
    "start_on_boot": true
  }
}
EOF
)
out=$(api POST /api/machines "$body")
check "POST /api/machines" 200 "$(status)"
sleep 2

echo "  what incus actually holds:"
incus config show photon-e2e | sed 's/^/    /' | head -20

check "the instance exists" "photon-e2e" "$(named photon-e2e)"
check "the identifier was written" "$UUID_A" "$(incus config get photon-e2e user.photon.uuid 2>&1)"
check "two processors" "2" "$(incus config get photon-e2e limits.cpu 2>&1)"
check "512 MiB" "512MiB" "$(incus config get photon-e2e limits.memory 2>&1)"
check "autostart" "true" "$(incus config get photon-e2e boot.autostart 2>&1)"
check "a tag became a key" "true" "$(incus config get photon-e2e user.photon.tag.e2e 2>&1)"

echo "== read it back through the agent =="
out=$(api GET "/api/machines/$UUID_A")
check "GET the machine" 200 "$(status)"
check "name" "photon-e2e" "$(J "['name']" <<<"$out")"
check "identifier is a name" "photon-e2e" "$(J "['id']" <<<"$out")"
check "kind" "container" "$(J "['kind']" <<<"$out")"
check "state" "stopped" "$(J "['state']" <<<"$out")"
check "processors round trip" "2" "$(J "['spec']['cpu']['cores']" <<<"$out")"
check "memory round trips" "512" "$(J "['spec']['memory']['size']" <<<"$out")"
check "the root disk is first" "rootfs" "$(J "['spec']['disks'][0]['bus']" <<<"$out")"
check "the disk kept its pool" "default" "$(J "['spec']['disks'][0]['storage']" <<<"$out")"
check "the interface kept its network" "incusbr0" "$(J "['spec']['networks'][0]['bridge']" <<<"$out")"
check "the interface has an address" "True" "$(J "d['spec']['networks'][0]['mac'] is not None" <<<"$out")"
check "tags round trip" "['e2e', 'keepme']" "$(J "sorted(d['spec']['tags'])" <<<"$out")"

MAC=$(J "['spec']['networks'][0]['mac']" <<<"$out")

echo "== reconfigure it =="
body='{"cpu":{"cores":1,"sockets":1},"memory":{"size":256},"description":"changed"}'
out=$(api PATCH "/api/machines/$UUID_A" "$body")
check "PATCH the machine" 200 "$(status)"
check "the daemon took the change" "256MiB" "$(incus config get photon-e2e limits.memory 2>&1)"
check "and the processor count" "1" "$(incus config get photon-e2e limits.cpu 2>&1)"
out=$(api GET "/api/machines/$UUID_A")
check "the address was not handed out again" "$MAC" "$(J "['spec']['networks'][0]['mac']" <<<"$out")"
# A specification replaces the lists it names, and this one named an empty
# one, so the tags are gone on purpose. The Proxmox driver does the same.
check "a change that names no tags clears them" "[]" "$(J "sorted(d['spec']['tags'])" <<<"$out")"
body='{"cpu":{"cores":1,"sockets":1},"memory":{"size":256},"description":"changed","tags":["e2e","keepme"]}'
out=$(api PATCH "/api/machines/$UUID_A" "$body")
check "PATCH the tags back" 200 "$(status)"
out=$(api GET "/api/machines/$UUID_A")
check "the tags came back" "['e2e', 'keepme']" "$(J "sorted(d['spec']['tags'])" <<<"$out")"
check "the rest of the specification is untouched" "256" "$(J "['spec']['memory']['size']" <<<"$out")"

echo "== a setting the agent knows nothing about is left alone =="
incus config set photon-e2e security.nesting true
body='{"memory":{"size":384}}'
api PATCH "/api/machines/$UUID_A" "$body" > /dev/null
check "PATCH again" 200 "$(status)"
check "someone else's setting survived" "true" "$(incus config get photon-e2e security.nesting 2>&1)"

echo "== power =="
out=$(api POST "/api/machines/$UUID_A/power" '{"action":"start"}')
check "POST start" 200 "$(status)"
sleep 3
check "the daemon says running" "RUNNING" "$(state_of photon-e2e)"
out=$(api GET "/api/machines/$UUID_A")
check "the agent says running" "running" "$(J "['state']" <<<"$out")"
check "uptime is counted" "True" "$(J "['uptime'] >= 0" <<<"$out")"

out=$(api GET "/api/machines/$UUID_A/interfaces")
check "GET the guest's own addresses" 200 "$(status)"
check "the guest reports an interface" "True" "$(J "len(d) > 0" <<<"$out")"

echo "== statistics =="
api GET /api/machines/stats > /dev/null 2>&1
sleep 2
out=$(api GET "/api/machines/$UUID_A/stats")
check "GET stats" 200 "$(status)"
check "memory in use" "True" "$(J "['memory'] > 0" <<<"$out")"
check "processors counted" "True" "$(J "['cpu_count'] > 0" <<<"$out")"

echo "== snapshots =="
out=$(api POST "/api/machines/$UUID_A/snapshots" '{"name":"before","description":"e2e"}')
check "POST a snapshot" 200 "$(status)"
out=$(api GET "/api/machines/$UUID_A/snapshots")
check "GET snapshots" 200 "$(status)"
check "the snapshot is listed" "True" "$(J "any(s['name'] == 'before' for s in d)" <<<"$out")"
check "the daemon agrees" "1" "$(incus info photon-e2e | grep -c 'before' || true)"

out=$(api POST "/api/machines/$UUID_A/power" '{"action":"stop"}')
check "POST stop" 200 "$(status)"
sleep 2
out=$(api POST "/api/machines/$UUID_A/snapshots/before/rollback" '{}')
check "POST rollback" 200 "$(status)"
out=$(api DELETE "/api/machines/$UUID_A/snapshots/before")
check "DELETE the snapshot" 200 "$(status)"
out=$(api GET "/api/machines/$UUID_A/snapshots")
check "and it is gone" "0" "$(J "len(d)" <<<"$out")"

echo "== backups =="
out=$(api POST "/api/machines/$UUID_A/backups" '{"compression":"gzip"}')
check "POST a backup" 200 "$(status)"
out=$(api GET "/api/machines/$UUID_A/backups")
check "GET backups" 200 "$(status)"
check "one archive" "True" "$(J "len(d) >= 1" <<<"$out")"
ARCHIVE=$(J "[0]['id']" <<<"$out")
echo "  archive: $ARCHIVE"
check "it names its instance" "True" "$(python3 -c "print('$ARCHIVE'.startswith('photon-e2e/'))")"
out=$(api POST "/api/machines/$UUID_A/backups/$(python3 -c "import urllib.parse;print(urllib.parse.quote('$ARCHIVE', safe=''))")/restore" '{"backup":"'"$ARCHIVE"'"}')
check "restoring in place is refused, not attempted" 501 "$(status)"
out=$(api DELETE "/api/machines/$UUID_A/backups/$(python3 -c "import urllib.parse;print(urllib.parse.quote('$ARCHIVE', safe=''))")")
check "DELETE the archive" 200 "$(status)"

echo "== what this hypervisor cannot do, it says so =="
out=$(api POST "/api/machines/$UUID_A/template" '{}')
check "making a template is refused" 501 "$(status)"
out=$(api POST "/api/machines/$UUID_A/disks/rootfs/move" '{"storage":"default"}')
check "moving one disk is refused" 501 "$(status)"

echo "== copy =="
body="{\"uuid\":\"$UUID_B\",\"name\":\"photon-e2e-copy\",\"full\":true}"
out=$(api POST "/api/machines/$UUID_A/clone" "$body")
check "POST a copy" 200 "$(status)"
sleep 3
check "the copy exists" "photon-e2e-copy" "$(named photon-e2e-copy)"
check "the copy answers to its own identifier" "$UUID_B" "$(incus config get photon-e2e-copy user.photon.uuid 2>&1)"
out=$(api GET "/api/machines/$UUID_B")
check "GET the copy" 200 "$(status)"
out=$(api DELETE "/api/machines/$UUID_B" '{"force":true}')
check "DELETE the copy" 200 "$(status)"
sleep 2
check "and it is gone" "" "$(named photon-e2e-copy)"

echo "== link an instance that was already there =="
# Without a stdin of its own the client fails with "read /dev/stdin: bad file
# descriptor" when this script runs detached from a terminal.
incus launch alpine photon-e2e-adopted < /dev/null 2>&1 | sed 's/^/  launch: /'
sleep 3
BEFORE=$(incus config show photon-e2e-adopted --expanded)
out=$(api GET /api/machines/importable)
check "GET importable" 200 "$(status)"
check "the instance is offered" "True" "$(J "any(m['id'] == 'photon-e2e-adopted' for m in d)" <<<"$out")"
check "the Panel's own are not" "False" "$(J "any(m['id'] == 'photon-e2e' for m in d)" <<<"$out")"
check "it is read whole" "True" "$(J "any(m['id'] == 'photon-e2e-adopted' and m['spec']['disks'] and m['spec']['networks'][0]['mac'] for m in d)" <<<"$out")"
# An instance nobody limited has no limits, and must not be given any by
# being read.
check "no limits are invented for it" "True" \
  "$(J "any(m['id'] == 'photon-e2e-adopted' and m['spec']['cpu']['cores'] == 0 and m['spec']['memory']['size'] == 0 for m in d)" <<<"$out")"

out=$(api POST /api/machines/import "{\"uuid\":\"$UUID_C\",\"id\":\"photon-e2e-adopted\"}")
check "POST import" 200 "$(status)"
check "the identifier was written" "$UUID_C" "$(incus config get photon-e2e-adopted user.photon.uuid 2>&1)"
check "it is still running" "RUNNING" "$(state_of photon-e2e-adopted)"
AFTER=$(incus config show photon-e2e-adopted --expanded)
check "nothing else changed" "user.photon.uuid" \
  "$(diff <(echo "$BEFORE") <(echo "$AFTER") | grep '^>' | sed 's/^> *//' | cut -d: -f1 | tr -d ' ' | sort -u | tr '\n' ' ' | sed 's/ $//')"

out=$(api POST "/api/machines/$UUID_C/release" '{}')
check "POST release" 200 "$(status)"
check "the identifier is gone" "" "$(incus config get photon-e2e-adopted user.photon.uuid 2>&1)"
check "the instance is not" "RUNNING" "$(state_of photon-e2e-adopted)"
out=$(api GET /api/machines/importable)
check "and it is offered again" "True" "$(J "any(m['id'] == 'photon-e2e-adopted' for m in d)" <<<"$out")"

echo "== the serial console is proxied by the agent =="
api POST "/api/machines/$UUID_A/power" '{"action":"start"}' > /dev/null
sleep 4
CONSOLE=${CONSOLE:-$(dirname "$0")/e2e-console.py}
python3 "$CONSOLE" "$UUID_A" serial
check "a serial console opens and answers" 0 "$?"
check "a console token signed with the wrong secret is refused" 401 "$(python3 "$CONSOLE" "$UUID_A" serial bad)"
api POST "/api/machines/$UUID_A/power" '{"action":"stop"}' > /dev/null
sleep 2

echo "== delete =="
out=$(api DELETE "/api/machines/$UUID_A" '{"force":true}')
check "DELETE the machine" 200 "$(status)"
sleep 2
check "and it is gone from the daemon" "" "$(named photon-e2e)"

echo "== $PASSED passed, $FAILED failed =="
[ "$FAILED" -eq 0 ]
