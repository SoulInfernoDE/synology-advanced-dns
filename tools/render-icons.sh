#!/bin/bash
# Render the PNG icons DSM needs from assets/icon.svg.
# Uses Inkscape or rsvg-convert when available, else ImageMagick.
set -euo pipefail
cd "$(dirname "$0")/.."
out=src/ui/images
mkdir -p "$out" package
render() {
  if command -v inkscape >/dev/null; then
    inkscape assets/icon.svg --export-type=png --export-filename="$2" -w "$1" -h "$1" >/dev/null 2>&1
  elif command -v rsvg-convert >/dev/null; then
    rsvg-convert -w "$1" -h "$1" assets/icon.svg -o "$2"
  else
    convert -background none -density 384 assets/icon.svg -resize "${1}x${1}" "PNG32:$2"
  fi
}
for s in 16 24 32 48 64 72 90 120 128 256; do
  render "$s" "$out/icon_$s.png"
done
cp "$out/icon_64.png" package/PACKAGE_ICON.PNG
cp "$out/icon_256.png" package/PACKAGE_ICON_256.PNG
echo "icons written to $out"
