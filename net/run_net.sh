#!/usr/bin/env bash
# N = 128...2048, 5 rounds each -> net_results_local.jsonl (Sec. 9.4). The committed net_results.jsonl is the run
# reported in the paper and is left as it is. Needs `timeout` from GNU coreutils.
set -euo pipefail
cd "$(dirname "$0")"
OUT="${OUT:-net_results_local.jsonl}"; : > "$OUT"
# a size that fails or runs into the timeout does not stop the larger ones
for n in 128 512 1024 2048; do timeout 1500 python3 netexp.py "$n" 5 >> "$OUT" || echo "N=$n: exit $?, no result" >&2; done
echo DONE
