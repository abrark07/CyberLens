#!/usr/bin/env bash
# Film the 2-minute demo from the running app (http://localhost:8000) -> docs/CyberLens_demo.mp4
# needs: pip install playwright && playwright install chromium; ffmpeg
set -euo pipefail
cd "$(dirname "$0")"; W=$(mktemp -d); mkdir -p "$W/shots" "$W/seg"
python shoot.py "$W/shots"
: > "$W/list.txt"
for f in "$W"/shots/s*.jpg; do
  n=$(basename "$f" .jpg); case $n in s00|s13) d=6;; *) d=8.6;; esac
  fo=$(python -c "print($d-0.4)")
  ffmpeg -y -loglevel error -framerate 30 -i "$f" -vf "scale=1920:1080,format=yuv420p,loop=-1:1,trim=duration=$d,fade=t=in:st=0:d=0.4,fade=t=out:st=$fo:d=0.4" \
    -c:v libx264 -crf 18 -preset veryfast -pix_fmt yuv420p -r 30 "$W/seg/tmp_$n.mp4" && mv "$W/seg/tmp_$n.mp4" "$W/seg/$n.mp4"
  echo "file '$W/seg/$n.mp4'" >> "$W/list.txt"
done
ffmpeg -y -loglevel error -f concat -safe 0 -i "$W/list.txt" -c copy ../../docs/CyberLens_demo.mp4
echo "wrote docs/CyberLens_demo.mp4"
