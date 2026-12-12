#!/usr/bin/env bash
set -euo pipefail
ROOT="$GITHUB_WORKSPACE"
OUT="$ROOT/reverse-lab/output"
mkdir -p "$OUT/rootfs" "$OUT/elf" "$OUT/reports"

for model in H100 H200; do
  case "$model" in
    H100) image="$OUT/firmware/H100V100R016.bin" ;;
    H200) image="$OUT/firmware/H200V100R006.bin" ;;
  esac
  [[ -s "$image" ]] || { echo "Missing firmware: $image" >&2; exit 2; }
  offset=$((0x160000))
  magic="$(dd if="$image" bs=1 skip="$offset" count=4 status=none | od -An -tx1 | tr -d ' \n')"
  [[ "$magic" == "68737173" ]] || { echo "SquashFS magic mismatch for $model: $magic" >&2; exit 3; }
  dd if="$image" of="$OUT/rootfs/$model.squashfs" bs=1 skip="$offset" status=none
  unsquashfs -no-progress -d "$OUT/rootfs/$model" "$OUT/rootfs/$model.squashfs"
  [[ -s "$OUT/rootfs/$model/bin/AC" ]] || { echo "$model /bin/AC missing" >&2; exit 4; }
  install -m 0644 "$OUT/rootfs/$model/bin/AC" "$OUT/elf/$model-AC"
done

{
  echo "Firmware input hashes:"
  sha256sum "$OUT/firmware/"*.bin
  echo
  echo "Extracted AC hashes:"
  sha256sum "$OUT/elf/"*
  echo
  echo "ELF identification:"
  file "$OUT/elf/"*
} > "$OUT/reports/input-integrity.txt"
readelf -h "$OUT/elf/H100-AC" > "$OUT/reports/H100-AC-elf-header.txt"
readelf -h "$OUT/elf/H200-AC" > "$OUT/reports/H200-AC-elf-header.txt"
