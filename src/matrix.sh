#!/bin/bash
set -euo pipefail
cd "$(dirname "$(realpath "$0")")"
mode=${1:-trace}
[[ $mode == trace || $mode == perf ]]
for rep in 1 2 3; do
  if [[ $rep == 2 ]]; then versions=(v2 v1); rates=(6 2 1)
  else versions=(v1 v2); rates=(1 2 6); fi
  for rate in "${rates[@]}"; do
    for ver in "${versions[@]}"; do
      bash run_one.sh "$ver" "$rate" "$rep" "$mode"
      sleep 1
    done
  done
done
python3 summary.py
