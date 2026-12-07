#!/bin/sh
# Collect a labelled dataset: run the sensor while several benign campaigns and
# one attack campaign execute, so the pcap contains both classes with the
# campaign logs as ground truth. Repeat with ROUNDS for more data.
#
# Usage: capture.sh [rounds]   (default 3)
set -eu

cd "$(dirname "$0")/../.."
PY=.venv/bin/python
ROUNDS="${1:-3}"

# Keep only the campaign logs from this capture window, so labelling is unambiguous.
mkdir -p lab/out
rm -f lab/out/campaign_attack_*.jsonl lab/out/campaign_benign_*.jsonl

lab/scripts/sensor.sh start
sleep 2
trap 'lab/scripts/sensor.sh stop' EXIT INT TERM

i=1
while [ "$i" -le "$ROUNDS" ]; do
  echo "== round $i/$ROUNDS =="
  $PY -m controller campaign benign
  $PY -m controller campaign attack
  i=$((i + 1))
done

sleep 2
lab/scripts/sensor.sh stop
trap - EXIT INT TERM
echo "capture complete: lab/out/capture.pcap + campaign_*.jsonl"
