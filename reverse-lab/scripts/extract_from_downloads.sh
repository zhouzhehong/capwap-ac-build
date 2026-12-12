#!/usr/bin/env bash
set -euo pipefail
OUT="${GITHUB_WORKSPACE:-$(pwd)}/reverse-lab/output"
for model in H100 H200; do
  image="$OUT/firmware/$model"V100R0*.bin
  [[ -f "$image" ]] || { echo "Missing firmware for $model" >&2; exit 2; }
  offset=$((0x160000))
  magic="$(dd if="$image" bs=1 skip="$offset" count=4 status=none | od -An -tx1 | tr -d ' \n')"
  [[ "$magic" == "68737173" ]] || { echo "SquashFS magic mismatch for $model at 0x160000: $magic" >&2; exit 3; }
  mkdir -p "$OUT/rootfs/$model" "$OUT/elf"
  dd if="$image" of="$OUT/rootfs/$model.squashfs" bs=1 skip="$offset" status=none
  unsquashfs -no-progress -d "$OUT/rootfs/$model" "$OUT/rootfs/$model.squashfs"
  test -s "$OUT/rootfs/$model/bin/AC"
  cp "$OUT/rootfs/$model/bin/AC" "$OUT/elf/$model-AC"
done
sha256sum "$OUT/elf/"* | tee "$OUT/ac-elf.sha256"
file "$OUT/elf/"* | tee "$OUT/ac-elf-file.txt"
readelf -h "$OUT/elf/H100-AC" > "$OUT/H100-AC-elf-header.txt"
readelf -h "$OUT/elf/H200-AC" > "$OUT/H200-AC-elf-header.txt"
