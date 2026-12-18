#!/bin/bash
# FIPS 204 ML-DSA-44 (M44, RustCrypto ml-dsa) vs round-3 Dilithium2 (D2, crystals-dilithium), same harness and machine.
# -> results/fips204_crosscheck_local.jsonl and results/fips204_crosscheck_machine_local.txt. The committed
# results/fips204_crosscheck* files are the run reported in the paper and are left as they are.
set -euo pipefail
cd "$(dirname "$0")"
B=./target/release/bench
mkdir -p results
OUT="${OUT:-results/fips204_crosscheck_local.jsonl}"; : > "$OUT"
MACHINE="${OUT%.jsonl}"; MACHINE="${MACHINE%_local}_machine_local.txt"   # x.jsonl and x_local.jsonl -> x_machine_local.txt
{ echo "date: $(date -u +%FT%TZ)"; echo "uname: $(uname -srm)"; lscpu 2>/dev/null | grep -E "Model name|^CPU\(s\)|Thread|Core|Socket|MHz|L3" || true; echo "nproc: $(nproc 2>/dev/null || sysctl -n hw.ncpu)"; echo "rustc: $(rustc --version)"; } > "$MACHINE"
for n in 256 1024 4096 16384 65536; do for s in D2 M44; do $B $s $n 0.85 lognormal 1/3 qrom 5 >> "$OUT"; done; done
for s in D2 M44; do $B $s 65536 0.85 lognormal 1/3 classical 5 >> "$OUT"; done
