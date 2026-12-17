#!/usr/bin/env bash
set -u
HOST=${HOST:-http://localhost:8080}
N=${1:-50}
PAR=${2:-20}
W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
mkdir "$W/src" "$W/dst"

for i in $(seq 1 "$N"); do
  size=$(( (RANDOM * 32768 + RANDOM) % 5000000 ))
  head -c "$size" /dev/urandom > "$W/src/f$i.bin"
done
: > "$W/src/empty.bin"
total=$(ls "$W/src" | wc -l)

codes=$(ls "$W/src" | xargs -P "$PAR" -I{} curl -s -o /dev/null -w "%{http_code}\n" -T "$W/src/{}" "$HOST/files/stress-{}")
bad=$(echo "$codes" | grep -vc '^201$')

ls "$W/src" | xargs -P "$PAR" -I{} curl -s -o "$W/dst/{}" "$HOST/files/stress-{}"

mismatch=0
for f in "$W"/src/*; do
  b=$(basename "$f")
  cmp -s "$f" "$W/dst/$b" || { echo "MISMATCH $b"; mismatch=$((mismatch + 1)); }
done

echo "files=$total parallel=$PAR upload_errors=$bad mismatches=$mismatch"
if [ "$bad" -eq 0 ] && [ "$mismatch" -eq 0 ]; then echo PASS; else echo FAIL; exit 1; fi
