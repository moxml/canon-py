#!/usr/bin/env bash
# Fetch the pinned moxml/conformance corpus into vendor/conformance for the
# corpus report gate (moxml/conformance#2).
#
# The corpus tarball at CONFORMANCE_REF is extracted, validated with the
# corpus runner (which checks every manifest/vector hash and prints the
# corpus digest), and kept only when the digest matches the pinned value.
set -euo pipefail

here="$(cd "$(dirname "$0")/.." && pwd)"
CONFORMANCE_REF="${CONFORMANCE_REF:-2675f7f9797ecdb214548ffad895b87fc228bf19}"
CORPUS_DIGEST="${CORPUS_DIGEST:-sha256:5d802a81a0cf26956d6036c81c46abfafc75cc6b635346721df3f32b20556a11}"
target="$here/vendor/conformance"
pin="$here/vendor/.pin-conformance-corpus.json"

if [ -f "$pin" ] && [ "$(cat "$pin")" = "$CONFORMANCE_REF" ] \
  && [ -f "$target/corpus.json" ]; then
  exit 0
fi

tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
mkdir -p "$tmpdir/corpus"
curl -fsSL --retry 8 --retry-delay 5 --retry-all-errors --connect-timeout 20 \
  -o "$tmpdir/corpus.tar.gz" \
  "https://github.com/moxml/conformance/archive/${CONFORMANCE_REF}.tar.gz"
tar -xzf "$tmpdir/corpus.tar.gz" -C "$tmpdir/corpus" --strip-components=1
out="$(python3 "$tmpdir/corpus/tools/conformance_runner.py" \
  --corpus "$tmpdir/corpus" validate)"
if ! printf '%s\n' "$out" | grep -q "digest ${CORPUS_DIGEST}"; then
  echo "corpus digest mismatch: expected ${CORPUS_DIGEST}" >&2
  echo "$out" >&2
  exit 1
fi
mkdir -p "$here/vendor"
rm -rf "$target"
mv "$tmpdir/corpus" "$target"
printf '%s\n' "$CONFORMANCE_REF" > "$pin"
echo "vendor/conformance fetched at $CONFORMANCE_REF (${CORPUS_DIGEST})"
