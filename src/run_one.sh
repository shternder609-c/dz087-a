#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$(realpath "$0")")"
ver=${1:?v1/v2}; rate=${2:?1/2/6}; rep=${3:?rep}
mode=${4:-trace}
[[ $ver =~ ^v[12]$ && $rate =~ ^(1|2|6)$ && $rep =~ ^[0-9]+$ ]]
[[ $mode == trace || $mode == perf ]]
[[ $(id -u) == 0 ]] || { echo 'Run as root'; exit 1; }
name=${ver}_r${rate}_n${rep}_${mode}
d=results/$name
mkdir -p results
mkdir "$d"  # never overwrite a previous experiment
cap=''; srv=''
cleanup() {
  if [[ -n $cap ]]; then kill -INT "$cap" 2>/dev/null || true; wait "$cap" || true; fi
  if [[ -n $srv ]]; then kill "$srv" 2>/dev/null || true; wait "$srv" || true; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
sha256sum server.py common.py "app_${ver}.py" > "$d/source.sha256"
python3 -u server.py > "$d/server.jsonl" 2> "$d/server.err" & srv=$!
for i in {1..30}; do
  if grep -q '^READY ' "$d/server.jsonl"; then break; fi
  kill -0 "$srv"; sleep 0.1
done
grep -q '^READY ' "$d/server.jsonl"
ss -ltnp 'sport = :18087' > "$d/listener.txt"
if [[ $mode == trace ]]; then
  LC_ALL=C tcpdump --immediate-mode -i lo -nn -s 0 -U \
    -w - 'ip and tcp port 18087' \
    > "$d/traffic.pcap" 2> "$d/capture.log" & cap=$!
  for i in {1..30}; do
    if grep -q 'listening on' "$d/capture.log"; then break; fi
    kill -0 "$cap"; sleep 0.1
  done
  grep -q 'listening on' "$d/capture.log"
  strace -ttt -e trace=connect -o "$d/connect.log" \
    python3 "app_${ver}.py" --rate "$rate" --run "$name" \
    > "$d/app.jsonl" 2> "$d/app.err"
  sleep 0.3
  kill -INT "$cap"; wait "$cap"; cap=''
  LC_ALL=C tshark -n -r "$d/traffic.pcap" \
    -Y 'ip && tcp.port == 18087' -T fields \
    -E header=y -E separator=/t -E occurrence=f \
    -e frame.time_epoch -e tcp.stream -e ip.src -e ip.dst \
    -e tcp.srcport -e tcp.dstport -e tcp.flags.syn \
    -e tcp.flags.ack -e tcp.flags.fin -e tcp.flags.reset \
    -e ip.len -e tcp.len > "$d/packets.tsv" 2> "$d/tshark.err"
else
  python3 "app_${ver}.py" --rate "$rate" --run "$name" \
    > "$d/app.jsonl" 2> "$d/app.err"
fi
kill "$srv"; wait "$srv" || true; srv=''
python3 analyze.py "$d"
