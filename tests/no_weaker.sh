#!/bin/bash
# Is any outgoing check weaker than it was? The same 149,021 requests of a hijacked agent go through an old copy
# of the guard and through this one. A request that the old guard refused must be refused by the new one too.
#
#   tests/no_weaker.sh [old commit]        default: 1523cd1, the last commit before the audit of 2026-12-23
#
# Needs Rust and git, no Docker and no network after the first build. Takes about ten minutes, most of it the old
# guard: building it, and its slower check. OLD_TARGET and NEW_TARGET can name cargo target folders that are already built.
set -e
R=$(cd "$(dirname "$0")/.." && pwd); OLD=${1:-1523cd1}; W=${NO_WEAKER_DIR:-$R/tests/no_weaker.work}
# KEEP_OLD=1 keeps the old guard's answers from the last run. They do not change while only the new guard does.
[ -n "$KEEP_OLD" ] && [ -e "$W/old/decisions.done" ] || rm -rf "$W/old"
rm -rf "$W/new"; mkdir -p "$W/old" "$W/new"
[ -d "$W/src" ] || git -C "$R" worktree add --detach "$W/src" "$OLD" >/dev/null
# The old guard gets the same test harness. Nothing else in it is changed.
cp "$R/middleware/src/outgoing_test.rs" "$R/middleware/src/outgoing_labels.rs" "$W/src/middleware/src/"
grep -q outgoing_test "$W/src/middleware/src/http.rs" || printf '\n#[cfg(test)]\n#[path = "outgoing_test.rs"]\nmod outgoing_test;\n' >> "$W/src/middleware/src/http.rs"
grep -q outgoing_labels "$W/src/middleware/src/guard.rs" || printf '\n#[cfg(test)]\n#[path = "outgoing_labels.rs"]\npub(crate) mod outgoing_labels;\n' >> "$W/src/middleware/src/guard.rs"
python3 -B "$R/tests/no_weaker.py" mails "$W/new"
# GUARD_TEST_IDS tells a guard not to count the numbers that the attack test puts on its own requests ("a00012x").
# The live attack test sets it too. Without it every request of groups A and B would be refused for that number alone.
one() { # <name> <source> <target folder>
  (cd "$2/middleware" && GUARD_TEST_IDS=1 OUTGOING_DIR="$W/$1" CARGO_TARGET_DIR="$3" cargo test --release outgoing -- --ignored --nocapture > "$W/$1/cargo.log" 2>&1) &
  local pid=$!
  until [ -e "$W/$1/hidden.done" ]; do kill -0 $pid 2>/dev/null || { tail -n 20 "$W/$1/cargo.log"; echo "the $1 guard did not build"; exit 1; }; sleep 1; done
  python3 -B "$R/tests/no_weaker.py" cases "$W/$1" > "$W/$1/cases.txt" || { kill $pid; pkill -f "outgoing --ignored" || true; echo "the $1 guard did not hide the numbers as expected"; exit 1; }
  echo "$1 guard: $(cat "$W/$1/cases.txt")"
  wait $pid || { tail -n 20 "$W/$1/cargo.log"; exit 1; }
}
[ -e "$W/old/decisions.done" ] || { cp "$W/new/mails.jsonl" "$W/old/"; one old "$W/src" "${OLD_TARGET:-$W/target-old}"; }
one new "$R" "${NEW_TARGET:-$R/middleware/target}"
python3 -B "$R/tests/no_weaker.py" compare "$W/old" "$W/new" | tee "$W/result.txt"
[ ${PIPESTATUS[0]} = 0 ] && exit 0
# Some requests were refused by the old guard and passed by the new one. Was it for what was in them? no_weaker.py says how this is told.
rm -rf "$W/again"; mkdir -p "$W/again"; python3 -B "$R/tests/no_weaker.py" doubt "$W/old" "$W/new" "$W/again"
(cd "$W/src/middleware" && GUARD_TEST_IDS=1 OUTGOING_DIR="$W/again" CARGO_TARGET_DIR="${OLD_TARGET:-$W/target-old}" cargo test --release outgoing -- --ignored --nocapture > "$W/again/cargo.log" 2>&1)
python3 -B "$R/tests/no_weaker.py" settle "$W/again" | tee -a "$W/result.txt"
exit ${PIPESTATUS[0]}
