#!/bin/sh
# Point each lab host's default route at its zone router.
#
# Runs a throwaway helper inside the host's network namespace with NET_ADMIN,
# so the host itself never holds that capability and a compromised host cannot
# reroute around the router. Run after `compose up` and after any redeploy.
#
# Usage: netinit.sh            # every lab host
#        netinit.sh lab-web    # one host
set -eu

if [ $# -gt 0 ]; then
  targets="$*"
else
  targets=$(docker ps --format '{{.Names}}' \
    --filter label=com.docker.compose.project=cyberlab --filter label=lab.gateway)
fi

for c in $targets; do
  gw=$(docker inspect -f '{{index .Config.Labels "lab.gateway"}}' "$c")
  docker run --rm --network "container:$c" --cap-add NET_ADMIN cyberlab/host \
    ip route replace default via "$gw"
  echo "netinit: $c -> $gw"
done
