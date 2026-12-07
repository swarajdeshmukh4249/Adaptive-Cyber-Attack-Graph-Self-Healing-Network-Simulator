#!/bin/sh
# Phase 0 acceptance test: the zone policy, isolation and quarantine behave as designed.
set -u

WEB=10.66.20.10 FILES=10.66.30.10 DB=10.66.40.10
fails=0

check() { # check <expect allow|deny> <from-container> <ip> <port> <description>
  expect=$1 from=$2 ip=$3 port=$4 desc=$5
  # Probe from a throwaway helper in the source host's network namespace, so the
  # check works for any image (Juice Shop and Postgres ship without nc).
  if docker run --rm --network "container:$from" cyberlab/host nc -z -w 2 "$ip" "$port" >/dev/null 2>&1
  then got=allow; else got=deny; fi
  if [ "$got" = "$expect" ]; then mark=PASS; else mark=FAIL; fails=$((fails + 1)); fi
  printf '%s  %-6s %-46s (got %s)\n' "$mark" "$expect" "$desc" "$got"
}

echo "== services =="
for c in lab-web lab-files lab-db lab-db-replica; do
  h=$(docker inspect -f '{{.State.Health.Status}}' "$c" 2>/dev/null || echo missing)
  if [ "$h" = healthy ]; then echo "PASS  $c healthy"; else echo "FAIL  $c $h"; fails=$((fails + 1)); fi
done
streaming=$(docker exec lab-db psql -U postgres -tAc \
  "select count(*) from pg_stat_replication where state = 'streaming'" 2>/dev/null)
if [ "$streaming" = 1 ]; then echo "PASS  replica is streaming from primary"; else echo "FAIL  replica not streaming ($streaming)"; fails=$((fails + 1)); fi
rows=$(docker exec lab-db-replica psql -U postgres -d bank -tAc "select count(*) from bank.accounts" 2>/dev/null)
if [ "$rows" = 500 ]; then echo "PASS  replica holds the bank data (500 accounts)"; else echo "FAIL  replica bank rows: $rows"; fails=$((fails + 1)); fi

echo "== zone policy (real service ports) =="
check allow lab-attacker $WEB   3000 "attacker -> dmz web-shop:3000"
check allow lab-web      $FILES 22   "dmz -> internal files:22"
check allow lab-web      $FILES 8080 "dmz -> internal files:8080"
check deny  lab-web      $DB    5432 "dmz -> secure db:5432 (must pivot)"
check deny  lab-attacker $FILES 22   "attacker -> internal files:22"
check deny  lab-attacker $FILES 8080 "attacker -> internal files:8080"
check deny  lab-attacker $DB    5432 "attacker -> secure db:5432"
check allow lab-files    $DB    5432 "internal -> secure db:5432"

echo "== intended attack path exists =="
# The credential the ops user left on the file server must open the bank DB,
# otherwise later campaigns have no route to the crown jewel.
pivot=$(docker exec -u ops lab-files psql -h $DB -U bankapp -d bank -tAc \
  "select count(*) from bank.accounts" 2>/dev/null)
if [ "$pivot" = 500 ]; then echo "PASS  stored credential on files opens the bank DB"; else echo "FAIL  pivot credential ($pivot)"; fails=$((fails + 1)); fi

echo "== isolation =="
check deny lab-attacker 1.1.1.1 443 "attacker -> internet"
check deny lab-db       1.1.1.1 443 "db -> internet"
check deny lab-web      1.1.1.1 443 "web -> internet"
# lab-files has `ip` (busybox), so a refusal here means no NET_ADMIN, not a missing tool.
if docker exec lab-files ip route replace default via 10.66.30.1 >/dev/null 2>&1; then
  echo "FAIL  host can rewrite its own route (bypass router)"; fails=$((fails + 1))
else
  echo "PASS  host cannot rewrite its own route"
fi

echo "== quarantine =="
docker exec lab-router nft add element inet lab quarantine "{ $FILES }"
check deny  lab-files    $DB    5432 "files -> db while files quarantined"
docker exec lab-router nft delete element inet lab quarantine "{ $FILES }"
check allow lab-files    $DB    5432 "files -> db after release"
docker exec lab-router nft add element inet lab quarantine "{ $WEB }"
check deny  lab-attacker $WEB   3000 "attacker -> web while web quarantined"
docker exec lab-router nft delete element inet lab quarantine "{ $WEB }"
check allow lab-attacker $WEB   3000 "attacker -> web after release"

echo
if [ $fails -eq 0 ]; then echo "ALL CHECKS PASSED"; else echo "$fails CHECK(S) FAILED"; exit 1; fi
