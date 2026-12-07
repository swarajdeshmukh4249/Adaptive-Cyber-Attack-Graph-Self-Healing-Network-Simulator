#!/bin/sh
# Phase 0 acceptance test: the zone policy, isolation and quarantine behave as designed.
set -u

WEB=10.66.20.10 FILES=10.66.30.10 DB=10.66.40.10
fails=0

check() { # check <expect allow|deny> <from-container> <ip> <port> <description>
  expect=$1 from=$2 ip=$3 port=$4 desc=$5
  if docker exec "$from" nc -z -w 2 "$ip" "$port" >/dev/null 2>&1; then got=allow; else got=deny; fi
  if [ "$got" = "$expect" ]; then mark=PASS; else mark=FAIL; fails=$((fails + 1)); fi
  printf '%s  %-6s %-46s (got %s)\n' "$mark" "$expect" "$desc" "$got"
}

echo "== zone policy =="
check allow lab-attacker $WEB   80   "attacker -> dmz web:80"
check allow lab-attacker $WEB   2222 "attacker -> dmz web:2222 (any port)"
check deny  lab-attacker $FILES 22   "attacker -> internal files:22"
check deny  lab-attacker $DB    5432 "attacker -> secure db:5432"
check allow lab-web      $FILES 22   "dmz -> internal files:22"
check allow lab-web      $FILES 8080 "dmz -> internal files:8080"
check deny  lab-web      $FILES 445  "dmz -> internal files:445 (not allowed)"
check deny  lab-web      $DB    5432 "dmz -> secure db:5432 (must pivot)"
check allow lab-files    $DB    5432 "internal -> secure db:5432"
check deny  lab-files    $DB    22   "internal -> secure db:22"

echo "== isolation =="
check deny lab-attacker 1.1.1.1 443 "attacker -> internet"
check deny lab-db       1.1.1.1 443 "db -> internet"
if docker exec lab-web ip route replace default via 10.66.20.1 >/dev/null 2>&1; then
  echo "FAIL  host can rewrite its own route (bypass router)"; fails=$((fails + 1))
else
  echo "PASS  host cannot rewrite its own route"
fi

echo "== quarantine =="
docker exec lab-router nft add element inet lab quarantine "{ $WEB }"
check deny  lab-attacker $WEB   80 "attacker -> web while web quarantined"
check deny  lab-web      $FILES 22 "web -> files while web quarantined"
docker exec lab-router nft delete element inet lab quarantine "{ $WEB }"
check allow lab-attacker $WEB   80 "attacker -> web after release"

echo
if [ $fails -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$fails CHECK(S) FAILED"; exit 1; fi
