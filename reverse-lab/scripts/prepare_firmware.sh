#!/usr/bin/env bash
set -euo pipefail
ROOT="${GITHUB_WORKSPACE:-$(pwd)}"
OUT="$ROOT/reverse-lab/output"
mkdir -p "$OUT/firmware" "$OUT/rootfs" "$OUT/elf" "$OUT/logs"
: "${H100_FIRMWARE_B64:?Missing H100_FIRMWARE_B64 secret}"
: "${H200_FIRMWARE_B64:?Missing H200_FIRMWARE_B64 secret}"
printf '%s' "$H100_FIRMWARE_B64" | base64 --decode > "$OUT/firmware/H100V100R016.bin"
printf '%s' "$H200_FIRMWARE_B64" | base64 --decode > "$OUT/firmware/H200V100R006.bin"
sha256sum "$OUT/firmware/"*.bin | tee "$OUT/logs/firmware.sha256"
for model in H100 H200; do
  if [[ "$model" == H100 ]]; then image="$OUT/firmware/H100V100R016.bin"; else image="$OUT/firmware/H200V100R006.bin"; fi
  offset=$((0x160000))
  magic="$(dd if="$image" bs=1 skip="$offset" count=4 status=none | od -An -tx1 | tr -d ' \n')"
  [[ "$magic" == "68737173" ]] || { echo "Unexpected SquashFS magic for $model: $magic" >&2; exit 2; }
  dd if="$image" of="$OUT/rootfs/$model.squashfs" bs=1 skip="$offset" status=none
  unsquashfs -no-progress -d "$OUT/rootfs/$model" "$OUT/rootfs/$model.squashfs"
  test -s "$OUT/rootfs/$model/bin/AC"
  cp "$OUT/rootfs/$model/bin/AC" "$OUT/elf/$model-AC"
done
sha256sum "$OUT/elf/"* | tee "$OUT/logs/ac-elf.sha256"
file "$OUT/elf/"* | tee "$OUT/logs/ac-elf-file.txt"
readelf -h "$OUT/elf/H100-AC" | tee "$OUT/logs/H100-AC-elf-header.txt"
readelf -h "$OUT/elf/H200-AC" | tee "$OUT/logs/H200-AC-elf-header.txt"
