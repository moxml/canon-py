#!/usr/bin/env bash
# Fetch conformance artifacts from moxml/conformance at the pinned
# CONFORMANCE_REF with sha256 pins:
#
#   1. the generated cross-runtime parity matrix
#      (registry/parity-matrix.json + registry/versions.json,
#      moxml/conformance#3) -> tests/data/parity_matrix.json;
#   2. the legacy corpus views (conformance.json + html_conformance.json)
#      reconstructed from the pinned corpus by tools/export_legacy_views.py
#      (moxml/conformance#2) -> tests/data/conformance.json and
#      tests/data/html_conformance.json.
#
# All outputs are gitignored; the hand-maintained copies are gone and must
# not be committed again. The canonical parity pin values are listed in
# moxml/conformance dist/pins.json.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
CONFORMANCE_REF="${CONFORMANCE_REF:-c260220490df450f05d5379a3f0995c0564f5fd5}"
PARITY_MATRIX_SHA256="${PARITY_MATRIX_SHA256:-5988ca13c9d219912c77bebe9fe11c64f931f2a86a83cf0c857402dfcfaa2659}"
LEGACY_CONFORMANCE_SHA256="${LEGACY_CONFORMANCE_SHA256:-c896ebe436c8cc17cd4247679e685764b36c4883cf3308347359cb777d47a0ca}"
LEGACY_HTML_SHA256="${LEGACY_HTML_SHA256:-c5c9e4dd6f50a02f7367e02e168cfa5e3bdc7ccc82bc26db821e0e761c1f63bf}"
data_dir="$here/tests/data"
target="$data_dir/parity_matrix.json"
pin="$data_dir/.pin-parity_matrix.json"
views_pin="$data_dir/.pin-legacy-views.json"

sha256_of() {
  if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | cut -d' ' -f1
  else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

fetch_parity_matrix() {
  if [ -f "$pin" ] && [ "$(cat "$pin")" = "$CONFORMANCE_REF" ] && [ -f "$target" ]; then
    return 0
  fi
  mkdir -p "$data_dir"
  tmp="$(mktemp)"
  curl -fsSL --retry 8 --retry-delay 5 --retry-all-errors --connect-timeout 20 -o "$tmp" \
    "https://raw.githubusercontent.com/moxml/conformance/${CONFORMANCE_REF}/dist/parity-matrix.json"
  actual="$(sha256_of "$tmp")"
  if [ "$actual" != "$PARITY_MATRIX_SHA256" ]; then
    echo "checksum mismatch for parity-matrix.json: expected ${PARITY_MATRIX_SHA256}, got ${actual}" >&2
    rm -f "$tmp"
    exit 1
  fi
  mv "$tmp" "$target"
  printf '%s\n' "$CONFORMANCE_REF" > "$pin"
  echo "tests/data/parity_matrix.json fetched from moxml/conformance at $CONFORMANCE_REF"
}

fetch_legacy_views() {
  if [ -f "$views_pin" ] && [ "$(cat "$views_pin")" = "$CONFORMANCE_REF" ] \
    && [ -f "$data_dir/conformance.json" ] \
    && [ -f "$data_dir/html_conformance.json" ]; then
    return 0
  fi
  mkdir -p "$data_dir"
  tmpdir="$(mktemp -d)"
  trap 'rm -rf "$tmpdir"' RETURN
  mkdir -p "$tmpdir/corpus"
  curl -fsSL --retry 8 --retry-delay 5 --retry-all-errors --connect-timeout 20 \
    -o "$tmpdir/corpus.tar.gz" \
    "https://github.com/moxml/conformance/archive/${CONFORMANCE_REF}.tar.gz"
  tar -xzf "$tmpdir/corpus.tar.gz" -C "$tmpdir/corpus" --strip-components=1
  python3 "$tmpdir/corpus/tools/export_legacy_views.py" \
    --corpus "$tmpdir/corpus" --out-dir "$data_dir"
  actual="$(sha256_of "$data_dir/conformance.json")"
  if [ "$actual" != "$LEGACY_CONFORMANCE_SHA256" ]; then
    echo "checksum mismatch for conformance.json: expected ${LEGACY_CONFORMANCE_SHA256}, got ${actual}" >&2
    exit 1
  fi
  actual="$(sha256_of "$data_dir/html_conformance.json")"
  if [ "$actual" != "$LEGACY_HTML_SHA256" ]; then
    echo "checksum mismatch for html_conformance.json: expected ${LEGACY_HTML_SHA256}, got ${actual}" >&2
    exit 1
  fi
  printf '%s\n' "$CONFORMANCE_REF" > "$views_pin"
  echo "tests/data/{conformance,html_conformance}.json derived from moxml/conformance at $CONFORMANCE_REF"
}

fetch_parity_matrix
fetch_legacy_views
