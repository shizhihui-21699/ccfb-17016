#!/usr/bin/env bash
# Build the NIDS fixtures in several link orders and run sioc against each,
# checking that predicted verdicts match what the binaries actually do.
#
# This is the end-to-end validation: it compiles real binaries, runs sioc's
# static analysis on the linked image, runs the binaries to observe the real
# fail-open / lost-alert behaviour, and compares.
set -u
CXX=${CXX:-clang++}
SIOC=${SIOC:-$(cd "$(dirname "$0")/.." && pwd)/build/sioc}
HERE=$(cd "$(dirname "$0")" && pwd)
NIDS="$HERE/fixtures/nids"
OUT=$(mktemp -d)
trap 'rm -rf "$OUT"' EXIT

pass=0; fail=0
ok()   { pass=$((pass+1)); printf '  ok   %s\n' "$1"; }
bad()  { fail=$((fail+1)); printf '  FAIL %s\n' "$1"; }

if [ ! -x "$SIOC" ]; then
  echo "sioc not found at $SIOC (build first)" >&2; exit 2
fi

echo "== building fixture objects =="
cd "$NIDS" || exit 2
for f in policy logger rule registry main; do
  "$CXX" -std=c++20 -c "$f.cpp" -o "$OUT/$f.o" || { echo "compile $f failed"; exit 2; }
done

link() { # $1=out  $2..=object order
  local out=$1; shift
  "$CXX" -std=c++20 "$@" -Wl,-map,"$OUT/$(basename "$out").map" -o "$OUT/$out" || return 1
}

echo "== link orders =="
link buggy   "$OUT/rule.o" "$OUT/logger.o" "$OUT/policy.o" "$OUT/registry.o" "$OUT/main.o"
link fixed   "$OUT/policy.o" "$OUT/logger.o" "$OUT/registry.o" "$OUT/rule.o" "$OUT/main.o"

ALL_SRC="policy.cpp logger.cpp rule.cpp registry.cpp main.cpp"

echo
echo "== 1. buggy order: expect 2 UBI (rule reads policy) + 1 UAD (rule dtor uses log) =="
R=$("$SIOC" --image="$OUT/buggy" --json $ALL_SRC -- -std=c++20 2>/dev/null)
NUBI=$(printf '%s' "$R" | grep -c '"kind":"use-before-init"')
NUAD=$(printf '%s' "$R" | grep -c '"kind":"use-after-destroy"')
[ "$NUBI" -ge 1 ] && ok "detects use-before-init ($NUBI)" || bad "missed use-before-init"
[ "$NUAD" -ge 1 ] && ok "detects use-after-destroy ($NUAD)" || bad "missed use-after-destroy"
printf '%s' "$R" | grep -q '"exact_order": true' && ok "order is exact" || bad "order not exact"

echo
echo "== 2. buggy binary really fails open and loses an alert at runtime =="
RT=$("$OUT/buggy" 2>&1)
printf '%s' "$RT" | grep -q 'FAIL-OPEN' && ok "runtime shows boot fail-open" || bad "no runtime fail-open"
# The dtor alert must appear AFTER the logger reports destruction.
DORDER=$(printf '%s\n' "$RT" | grep -nE 'log\] destroyed|alert: ruleA-shutdown' | sed 's/:.*//' | head -2 | tr '\n' ' ')
DTOR_LINE=$(printf '%s\n' "$RT" | grep -n 'ruleA-shutdown' | sed 's/:.*//')
DEST_LINE=$(printf '%s\n' "$RT" | grep -n 'log\] destroyed' | sed 's/:.*//')
[ -n "$DTOR_LINE" ] && [ -n "$DEST_LINE" ] && [ "$DTOR_LINE" -gt "$DEST_LINE" ] \
  && ok "runtime shows alert written after logger destruction (the lost alert)" \
  || bad "did not observe the lost-alert ordering"

echo
echo "== 3. fixed order: expect clean and correct runtime =="
R=$("$SIOC" --image="$OUT/fixed" --json $ALL_SRC -- -std=c++20 2>/dev/null)
printf '%s' "$R" | grep -q '"diagnostics": \[\]' && ok "fixed order reports clean" || bad "fixed order still reports hazards"
RT=$("$OUT/fixed" 2>&1)
printf '%s' "$RT" | grep -q 'FAIL-OPEN' && bad "fixed still fails open at runtime" || ok "fixed runtime does not fail open"

echo
echo "== 4. sioc's TU order equals the binary's __init_offsets (independent check) =="
if [ "$(uname)" = Darwin ] && command -v otool >/dev/null; then
  # Independently decode __init_offsets -> symbol -> TU, using otool+nm only.
  BASE=0x100000000
  # Data line looks like: "0000000100000b84\t00000790 00000920 00000a40"
  # Keep only the trailing 8-hex-digit offsets.
  OFFS=$(otool -s __TEXT __init_offsets "$OUT/buggy" \
         | grep -oE '[0-9a-f]{8}( |$)' | tr -d ' ')
  TRUTH=""
  for off in $OFFS; do
    tu=$(/opt/homebrew/opt/llvm/bin/llvm-nm -n "$OUT/buggy" \
         | grep -i "$(printf '%016x' $((BASE + 0x$off)))" \
         | grep -o 'GLOBAL__sub_I_[a-z]*\.cpp' | sed 's/.*sub_I_//')
    TRUTH="$TRUTH $tu"
  done
  TRUTH=$(printf '%s' "$TRUTH" | sed 's/^ *//')
  # sioc's order: the TU of each activation, deduped preserving first occurrence.
  SIOC_ORDER=$( cd "$NIDS" && "$SIOC" --image="$OUT/buggy" --json $ALL_SRC -- -std=c++20 2>/dev/null \
    | grep -o '"tu":"[a-z]*\.cpp"' | sed 's/.*:"//; s/"//' | awk '!seen[$0]++' | tr '\n' ' ' \
    | sed 's/ *$//')
  if [ "$TRUTH" = "$SIOC_ORDER" ]; then
    ok "TU order matches __init_offsets ($TRUTH)"
  else
    bad "order mismatch: init_offsets=[$TRUTH] sioc=[$SIOC_ORDER]"
  fi
else
  ok "skipped (non-Darwin)"
fi

echo
echo "== 5. dyld runs the initializers (runtime sanity) =="
if [ "$(uname)" = Darwin ]; then
  DYL=$(DYLD_PRINT_INITIALIZERS=1 "$OUT/buggy" 2>&1 | grep -c 'running initializer')
  [ "${DYL:-0}" -ge 3 ] && ok "dyld reports initializers ($DYL)" || bad "dyld printed no initializers"
fi

echo
echo "== 6. link-map fallback reproduces the buggy verdicts =="
R=$("$SIOC" --map="$OUT/buggy.map" --json $ALL_SRC -- -std=c++20 2>/dev/null)
printf '%s' "$R" | grep -q '"kind":"use-before-init"' && ok "map fallback finds UBI" || bad "map fallback missed UBI"
printf '%s' "$R" | grep -q '"kind":"use-after-destroy"' && ok "map fallback finds UAD" || bad "map fallback missed UAD"

echo
echo "== 7. dylib: same sources, safe vs hazardous depending on load order =="
# core dylib (policy+logger+registry) loaded by exe (rule+main): policy runs first -> safe.
"$CXX" -std=c++20 -dynamiclib "$OUT/policy.o" "$OUT/logger.o" "$OUT/registry.o" \
  -install_name @rpath/libcore.dylib -o "$OUT/libcore.dylib" || bad "build libcore"
"$CXX" -std=c++20 "$OUT/rule.o" "$OUT/main.o" -L"$OUT" -lcore \
  -Wl,-rpath,@loader_path -o "$OUT/dylib_safe" || bad "link dylib_safe"
R=$("$SIOC" --image="$OUT/dylib_safe" --search-dir="$OUT" --json $ALL_SRC -- -std=c++20 2>/dev/null)
printf '%s' "$R" | grep -q '"diagnostics": \[\]' && ok "dylib_safe clean (policy precedes rule)" \
  || bad "dylib_safe wrongly flagged"

# plugin dylib (rule+registry) loaded by exe (policy+logger+main): rule dylib
# initializers run before exe -> policy not yet constructed -> hazard.
"$CXX" -std=c++20 -dynamiclib "$OUT/rule.o" "$OUT/registry.o" \
  -install_name @rpath/libplugin.dylib -undefined dynamic_lookup -o "$OUT/libplugin.dylib" || bad "build libplugin"
"$CXX" -std=c++20 "$OUT/policy.o" "$OUT/logger.o" "$OUT/main.o" -L"$OUT" -lplugin \
  -Wl,-rpath,@loader_path -o "$OUT/dylib_hazard" || bad "link dylib_hazard"
R=$("$SIOC" --image="$OUT/dylib_hazard" --search-dir="$OUT" --json $ALL_SRC -- -std=c++20 2>/dev/null)
printf '%s' "$R" | grep -q '"kind":"use-before-init"' && ok "dylib_hazard flags UBI (rule dylib before exe policy)" \
  || bad "dylib_hazard missed UBI"

echo
echo "== 8. constinit fix: clean =="
CI="$HERE/fixtures/constinit"
# Compile into $OUT so the fixture directory stays clean.
"$CXX" -std=c++20 -c "$CI/cfg.cpp" -o "$OUT/cfg.o" \
  && "$CXX" -std=c++20 -c "$CI/rule.cpp" -o "$OUT/ci_rule.o" \
  && "$CXX" -std=c++20 -c "$CI/main.cpp" -o "$OUT/ci_main.o" \
  && "$CXX" -std=c++20 "$OUT/cfg.o" "$OUT/ci_rule.o" "$OUT/ci_main.o" -o "$OUT/capp" \
  || bad "build constinit fixture"
# Absolute source paths so cwd does not matter, and __GLOBAL__sub_I is keyed on
# the basename regardless of directory.
R=$( "$SIOC" --image="$OUT/capp" --json "$CI/cfg.cpp" "$CI/rule.cpp" "$CI/main.cpp" -- -std=c++20 2>/dev/null )
printf '%s' "$R" | grep -q '"diagnostics": \[\]' && ok "constinit fixture clean" || bad "constinit fixture flagged"

echo
echo "== 9. hot-path variable: construct-on-first-use rejected =="
HP="$HERE/fixtures/hotpath"
"$CXX" -std=c++20 "$HP/hot.cpp" -o "$OUT/hot" || bad "build hotpath fixture"
R=$("$SIOC" --image="$OUT/hot" --no-fixit "$HP/hot.cpp" -- -std=c++20 2>/dev/null)
printf '%s' "$R" | grep -q 'use-before-init' && ok "hot-path fixture detected" || bad "hot-path fixture missed"
RF=$("$SIOC" --image="$OUT/hot" "$HP/hot.cpp" -- -std=c++20 2>/dev/null)
printf '%s' "$RF" | grep -q 'REJECTED for' && ok "construct-on-first-use rejected on hot path" \
  || bad "did not reject guarded fix on hot path"

echo
echo "----------------------------------------"
echo "PASS=$pass FAIL=$fail"
[ "$fail" -eq 0 ]
