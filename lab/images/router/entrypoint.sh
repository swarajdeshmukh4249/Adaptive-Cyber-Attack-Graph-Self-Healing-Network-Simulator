#!/bin/sh
# Zone router: forwards between the lab bridges and enforces the zone policy.
set -eu

# The router itself must not reach the internet either.
ip route del default 2>/dev/null || true

nft -f /etc/lab/ruleset.nft
echo "router: ruleset loaded"

exec sleep infinity
