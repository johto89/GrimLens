#!/usr/bin/env bash
# Download DeepHat-V1-7B (GGUF) next to this script and verify it.
# The app scans its own folder (and local/ or models/) for *.gguf files.
#
# Usage:
#   ./download-deephat-model.sh [Q4_K_M|Q3_K_M|IQ4_XS|Q2_K] [destination-folder]
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
QUANT="${1:-Q4_K_M}"
OUTDIR="${2:-$SCRIPT_DIR}"

case "$QUANT" in
  Q4_K_M)
    SHA="42e0c2cf595cd9fa93d723b416d33a3a0ccb9b87866067d0f152a97e053a2419"
    SIZE="4683075200"
    ;;
  Q3_K_M)
    SHA="ac152881a9dfa27e9fa6de216ab0ff0f171cb346b6bdff76b240d85d685fc0c3"
    SIZE="3808392832"
    ;;
  IQ4_XS)
    SHA="813c424a137819e2148ac71ecd87c0b8c7e4664d701d5554310e9ae79e69a062"
    SIZE="4250300032"
    ;;
  Q2_K)
    SHA="98e5b4d1215ecd3f4c7e11e5e7a93f1f4660bc6cbb57549f2eb1da4f768eefce"
    SIZE="3015941760"
    ;;
  *)
    echo "Unknown quantization: $QUANT" >&2
    echo "Use one of: Q4_K_M, Q3_K_M, IQ4_XS, Q2_K" >&2
    exit 2
    ;;
esac

URL="https://huggingface.co/mradermacher/DeepHat-V1-7B-GGUF/resolve/main/DeepHat-V1-7B.${QUANT}.gguf"
OUT="$OUTDIR/DeepHat-V1-7B.${QUANT}.gguf"

if ! command -v curl >/dev/null 2>&1; then
  echo "curl is required but was not found." >&2
  exit 3
fi

mkdir -p "$OUTDIR"

echo "DeepHat-V1-7B ($QUANT) -> $OUT"
if [ -f "$OUT" ]; then
  if command -v sha256sum >/dev/null 2>&1; then
    if echo "$SHA  $OUT" | sha256sum -c - >/dev/null 2>&1; then
      echo "Already downloaded and verified."
      exit 0
    fi
  else
    if echo "$SHA  $OUT" | shasum -a 256 -c - >/dev/null 2>&1; then
      echo "Already downloaded and verified."
      exit 0
    fi
  fi
  echo "Existing file found; resuming the download."
fi

# Resume when possible; if the server refuses the range or the partial file is broken,
# restart once from zero.
if ! curl -L --fail --retry 3 --retry-delay 5 -C - -o "$OUT" "$URL"; then
  echo "Resume failed; restarting the download…" >&2
  rm -f "$OUT"
  curl -L --fail --retry 3 --retry-delay 5 -o "$OUT" "$URL"
fi

if command -v sha256sum >/dev/null 2>&1; then
  echo "$SHA  $OUT" | sha256sum -c -
else
  echo "$SHA  $OUT" | shasum -a 256 -c -
fi

echo
echo "Downloaded and verified: $OUT ($SIZE bytes expected)"
echo
echo "Next steps:"
echo "  1. Run the app from this folder."
echo "  2. Open Members -> Local GGUF models -> Refresh models -> Use as default."
echo
echo "The app scans its own folder and the local/ folder for .gguf files."
