#!/bin/sh
# aegis is a leaf: std only. It must never reach HTTP, DI, SQL or auth.
set -eu
root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
nimony=${NIMONY:-nimony}
tmp=$(mktemp -d /tmp/aegis-check.XXXXXX)
trap 'rm -rf "$tmp"' EXIT

cat > "$tmp/probe.nim" <<'PROBE'
import std/assertions
import aegis
let acl = newAcl()
discard acl.defineRole("user", permissions = @["posts.read"])
discard acl.seal()
let p = newPrincipal("u1").withRoles(acl.rolesFor("u1"))
if acl.can(p, "posts.read"): raiseAssert("unexpected allow")
PROBE

cd "$root"
if ! "$nimony" c -p:"$root/src" --depfile:"$tmp/dep.nif" "$tmp/probe.nim" >/dev/null 2>&1; then
  echo "aegis-layering: FAIL (probe did not compile)"
  exit 1
fi

if grep -Eq 'stratus|vessel|siphon|breeze|anchor|helm|sigil|jot' "$tmp/dep.nif"; then
  echo "aegis-layering: FAIL (leaf reaches another package)"
  grep -E 'stratus|vessel|siphon|breeze|anchor|helm|sigil|jot' "$tmp/dep.nif" | head -20
  exit 1
fi

echo "aegis-layering: ok"
# Tests live in run-tests.sh, a separate CI job (test stage).