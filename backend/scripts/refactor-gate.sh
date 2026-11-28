#!/usr/bin/env bash
# ─── Backend refactor gate ──────────────────────────────────────────────────
# Proves a structural refactor changed no behavior. Run before the first
# refactor commit (`snapshot`) and after each one (`check`).
#
#   backend/scripts/refactor-gate.sh snapshot <out-dir>   record the baseline
#   backend/scripts/refactor-gate.sh check    <base-dir>  compare to baseline
#
# For each edition (EE = pro ON, CE = pro OFF) it:
#   1. configures + builds in <work>/build-{ee,ce} (never touches backend/build)
#   2. runs ctest (must be 100% green)
#   3. snapshots every Crow route + handler hash (route_snapshot.py)
#   4. snapshots the demangled defined-symbol list of the backend binary,
#      minus anonymous-namespace and compiler-generated noise
# `check` fails on any difference. A pure move keeps routes.txt byte-identical;
# symbols.txt may only differ for anonymous-namespace helpers (filtered out).
#
# Env: GATE_WORK (default: $TMPDIR/ef-gate), GATE_JOBS (default: 4),
#      GATE_NORMALIZE=1 collapses `register_x(...)::$_N` lambda symbols to one
#      neutral form (and `sort -u`s them) for refactors that split a register_*
#      function: lambda symbol names embed the enclosing function, so every
#      lambda is renamed by such a split. Use it for BOTH snapshot and check (a
#      baseline taken without it must be passed through the same sed + sort -u).
set -euo pipefail

MODE="${1:-}" DIR="${2:-}"
[[ "$MODE" == snapshot || "$MODE" == check ]] && [[ -n "$DIR" ]] || {
	grep '^#' "$0" | sed 's/^# \{0,1\}//' | sed -n 2,17p
	exit 2
}

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
WORK="${GATE_WORK:-${TMPDIR:-/tmp}/ef-gate}"
JOBS="${GATE_JOBS:-4}"
OUT="$DIR"
[[ "$MODE" == check ]] && OUT="$WORK/current"
mkdir -p "$OUT" "$WORK"

normalize() {
	if [[ "${GATE_NORMALIZE:-0}" == 1 ]]; then
		# shellcheck disable=SC2016 # the $ are regex/literal text, not expansions
		sed -E 's/register_[A-Za-z0-9_]+\(crow::Crow<SecurityHeadersMiddleware>&, AppContext&\)::\$_[0-9]+/REGFN::$_N/g; s/\$_[0-9]+/$_N/g' | sort -u
	else
		cat
	fi
}

symbols() { # <binary>
	if command -v llvm-nm >/dev/null; then NM="llvm-nm"; else NM="nm"; fi
	"$NM" --defined-only -C "$1" 2>/dev/null |
		awk '$2 ~ /^[TtWwVvDdBbRr]$/ { $1=""; $2=""; sub(/^ +/, ""); print }' |
		grep -v -e '(anonymous namespace)' -e '^_GLOBAL__' -e 'guard variable' \
			-e '^typeinfo' -e '^vtable' -e '^non-virtual thunk' -e '^std::' \
			-e '^__' -e '^void std::' -e '^crow::' -e '^asio::' |
		sort -u | normalize
}

for ED in ee ce; do
	PRO=ON
	[[ $ED == ce ]] && PRO=OFF
	B="$WORK/build-$ED"
	echo "── $ED: configure + build ──" >&2
	cmake -S "$ROOT/backend" -B "$B" -DBUILD_TESTING=ON -DENDORIUMFORT_PRO="$PRO" >"$WORK/cfg-$ED.log" 2>&1
	cmake --build "$B" -j"$JOBS" >"$WORK/build-$ED.log" 2>&1 || {
		echo "BUILD FAILED ($ED): $WORK/build-$ED.log" >&2
		exit 1
	}
	echo "── $ED: ctest ──" >&2
	ctest --test-dir "$B" --output-on-failure >"$OUT/ctest-$ED.log" 2>&1 || {
		echo "TESTS FAILED ($ED): $OUT/ctest-$ED.log" >&2
		exit 1
	}
	grep -E "tests passed" "$OUT/ctest-$ED.log" >&2
	symbols "$B/endoriumfort_backend" >"$OUT/symbols-$ED.txt"
done

# Route table is edition-independent (reads source); EE tree is a superset.
python3 -I "$ROOT/backend/scripts/route_snapshot.py" "$ROOT/backend/src" >"$OUT/routes.txt"

if [[ "$MODE" == snapshot ]]; then
	echo "baseline written to $OUT" >&2
	exit 0
fi

rc=0
for f in routes.txt symbols-ee.txt symbols-ce.txt; do
	if diff -u "$DIR/$f" "$OUT/$f" >"$OUT/$f.diff"; then
		echo "OK   $f" >&2
	else
		echo "DIFF $f  (see $OUT/$f.diff)" >&2
		rc=1
	fi
done
exit "$rc"
