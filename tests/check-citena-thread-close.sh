#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -ne 1 ]; then
  echo "usage: $0 <fixture-dir>" >&2
  exit 2
fi

fixture_dir="$1"
project_dir="$fixture_dir/project"
candidates_dir="$fixture_dir/candidates"

# 1. Baseline open-thread fixture must verify cleanly offline.
citena verify --strict --public-only --project "$project_dir" --format json | jq -e '
  .passed == true
  and .exit_code == 0
  and .drift.summary.watch_gaps == 0
' >/dev/null

# 2. `citena snapshot check` must flag `state: open -> closed` on issue #835.
set +e
issue_check="$(citena snapshot check \
  --project "$project_dir" \
  --source-id octocrab-issue-835 \
  --candidate "$candidates_dir/issue-835-closed.json" \
  --format json)"
issue_status=$?
set -e
test "$issue_status" -eq 1
printf '%s\n' "$issue_check" | jq -e '
  .should_update == true
  and .verdict == "kernel_changed"
  and .source_id == "octocrab-issue-835"
' >/dev/null

# 3. `citena snapshot check` must flag `merged_at: null -> populated` on PR #842.
set +e
pr_check="$(citena snapshot check \
  --project "$project_dir" \
  --source-id octocrab-pr-842 \
  --candidate "$candidates_dir/pr-842-merged.json" \
  --format json)"
pr_status=$?
set -e
test "$pr_status" -eq 1
printf '%s\n' "$pr_check" | jq -e '
  .should_update == true
  and .verdict == "kernel_changed"
  and .source_id == "octocrab-pr-842"
' >/dev/null

# 4. Swapping closed/merged snapshots into an isolated copy must fail strict verify
#    with thread watch gaps (`state_changed`) and expose the workaround node + deletion targets.
tmpdir="$(mktemp -d)"
trap 'rm -rf "$tmpdir"' EXIT
cp -R "$project_dir" "$tmpdir/project"
chmod -R u+w "$tmpdir/project"
cp "$candidates_dir/issue-835-closed.json" \
  "$tmpdir/project/snapshots/github/XAMPPRocky/octocrab/issues/835.json"
cp "$candidates_dir/pr-842-merged.json" \
  "$tmpdir/project/snapshots/github/XAMPPRocky/octocrab/pulls/842.json"

set +e
verify_out="$(citena verify --strict --public-only --project "$tmpdir/project" --format json)"
verify_status=$?
set -e
test "$verify_status" -eq 1
printf '%s\n' "$verify_out" | jq -e '
  .passed == false
  and (.failures | index("watch_gaps") != null)
  and (.drift.watch_gaps | any(
    .watch_id == "w-octocrab-issue-835"
    and .change == "state_changed"
    and .details.pinned.state == "open"
    and .details.observed.state == "closed"
  ))
  and (.drift.watch_gaps | any(
    .watch_id == "w-octocrab-pr-842"
    and .change == "state_changed"
    and .details.pinned.merged_at == null
    and .details.observed.merged_at == "2025-12-20T11:56:01Z"
  ))
  and (.ledgers[0].entries[0].subject == "octocrab-retry-body-replay-workaround")
  and (.ledgers[0].entries[0].details.deletion_targets | any(
    .path == "crates/cli-auth-octocrab/src/lib.rs"
  ))
' >/dev/null

# 5. Provenance blast-radius must pinpoint the exact workaround node for both upstream threads.
for source_id in octocrab-issue-835 octocrab-pr-842; do
  citena provenance \
    --project "$tmpdir/project" \
    --query blast-radius \
    --target "$source_id" \
    --format json | jq -e '
      (.nodes | any(. == "octocrab-retry-body-replay-workaround"))
    ' >/dev/null
done
