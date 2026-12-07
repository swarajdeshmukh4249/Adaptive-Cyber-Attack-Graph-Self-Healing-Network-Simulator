#!/bin/sh
# Network sensor: capture every inter-zone packet at the router to a pcap.
#
# Runs tcpdump in the router's network namespace (a leg in every zone, and the
# forwarding point for all cross-zone traffic), so one capture sees the whole
# lab. The controller turns the pcap into labelled flow features (Phase 4).
#
# Usage: sensor.sh start | stop | status
set -eu

cd "$(dirname "$0")/../.."
OUT="$(pwd)/lab/out"
PCAP="$OUT/capture.pcap"
NAME=lab-sensor

case "${1:-}" in
  start)
    mkdir -p "$OUT"
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    : > "$PCAP"
    docker run -d --name "$NAME" --network "container:lab-router" \
      -v "$OUT:/out" --entrypoint tcpdump cyberlab/redteam \
      -i any -n -U -s 200 -w /out/capture.pcap \
      'ip and (tcp or udp)' >/dev/null
    echo "sensor: capturing to $PCAP"
    ;;
  stop)
    docker rm -f "$NAME" >/dev/null 2>&1 || true
    echo "sensor: stopped ($(wc -c < "$PCAP" 2>/dev/null || echo 0) bytes captured)"
    ;;
  status)
    docker ps --filter "name=$NAME" --format '{{.Names}} {{.Status}}' || true
    ;;
  *)
    echo "usage: $0 start|stop|status" >&2; exit 2;;
esac
