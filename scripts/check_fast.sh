#!/bin/sh
# Fast pre-handback check for a patch: one command before handing work back.
#
#   scripts/check_fast.sh [FILE ...]
#
# The files to check are the arguments (paths relative to the repository
# root). With no arguments, and git available inside a work tree, the files
# changed against `git merge-base HEAD origin/master` plus staged, unstaged
# and untracked files are checked. With neither, print usage and exit 2.
#
# Steps (each prints one PASS/FAIL/SKIP line, details on the lines above it):
#   python-tests        selects test modules via scripts/affected.py (impact
#                       map controlled by MYFLAMES_CHECK_FAST_IMPACT below) and
#                       runs them with ./run-tests.sh --only-from (exporting
#                       MYFLAMES_CHECK_FAST_ACTIVE=1 and MYFLAMES_LIVE_DOCKER=0
#                       unless already set). When full_python is
#                       true, runs only name-matched modules (test/test_<m>.py
#                       for changed myflames/<m>.py and changed test/test_*.py
#                       that exist), prints a NOTE pointing to ./run-tests.sh,
#                       and skips when none match. When
#                       MYFLAMES_CHECK_FAST_ACTIVE is already set, skips
#                       python-tests to prevent nested recursion.
#   typescript          tsc --noEmit -p . in apps/workspace when anything
#                       under apps/workspace/src or apps/workspace/test
#                       changed (skipped with a message when node_modules
#                       is missing).
#   shell               sh -n on each changed .sh file.
#   workflow-yaml       ruby -ryaml parse of each changed .github/workflows
#                       file (skipped with a message when ruby is missing).
#
# Environment:
#   MYFLAMES_CHECK_FAST_IMPACT  selects the impact map for scripts/affected.py:
#                               unset (or empty) uses local/test_impact.json
#                               when present; "none" disables the map; any
#                               other value is passed to --impact as a path to
#                               a map file.
#
# Exit status: 0 when every step passes, 1 when any step fails, 2 on usage
# errors.

set -u

script_dir=${0%/*}
[ "$script_dir" = "$0" ] && script_dir=.
ROOT=$(CDPATH= cd "$script_dir/.." && pwd) || exit 2
cd "$ROOT" || exit 2

failed=0
failed_steps=""
mark_failed() {
  failed=1
  case " $failed_steps " in
    *" $1 "*) ;;
    *) failed_steps="$failed_steps $1" ;;
  esac
}

has_args=0
if [ "$#" -gt 0 ]; then
  has_args=1
  files="$*"
else
  if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
    base=$(git merge-base HEAD origin/master 2>/dev/null || true)
    files=$(
      {
        if [ -n "$base" ]; then git diff --name-only "$base" --; fi
        git diff --name-only --cached --
        git diff --name-only --
        git ls-files --others --exclude-standard
      } | sort -u
    )
    if [ -z "$files" ]; then
      echo "check_fast: no changed files against ${base:-origin/master}; nothing to check"
      exit 0
    fi
  else
    echo "usage: scripts/check_fast.sh [FILE ...]" >&2
    exit 2
  fi
fi

# Normalize: absolute paths under the root become relative; anything outside
# the root or no longer on disk is reported and skipped.
checked=""
for f in $files; do
  case "$f" in
    /*)
      case "$f" in
        "$ROOT"/*) f=${f#"$ROOT"/} ;;
        *) echo "note: $f is outside the repository root; skipped"; continue ;;
      esac ;;
  esac
  if [ -f "$f" ]; then
    checked="$checked $f"
  else
    echo "note: $f does not exist; skipped"
  fi
done
files=$checked

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# --- python-tests --------------------------------------------------------
run_affected() {
  set -- scripts/affected.py --python-out "$tmp/selected" --github-output "$tmp/affected-gh" --json-out "$tmp/affected.json"
  if [ "$has_args" -eq 1 ]; then
    set -- "$@" --files-from "$tmp/files-from"
  fi
  case "${MYFLAMES_CHECK_FAST_IMPACT:-}" in
    "")
      if [ -f local/test_impact.json ]; then
        set -- "$@" --impact local/test_impact.json
      fi
      ;;
    none)
      ;;
    *)
      set -- "$@" --impact "$MYFLAMES_CHECK_FAST_IMPACT"
      ;;
  esac
  python3 "$@" > "$tmp/affected-out" 2> "$tmp/affected-err"
}

if [ -n "${MYFLAMES_CHECK_FAST_ACTIVE:-}" ]; then
  echo "SKIP python-tests (nested check_fast run)"
elif command -v python3 >/dev/null 2>&1; then
  if [ "$has_args" -eq 1 ]; then
    : > "$tmp/files-from"
    for f in "$@"; do
      case "$f" in
        /*)
          case "$f" in
            "$ROOT"/*) f=${f#"$ROOT"/} ;;
            *) continue ;;
          esac ;;
      esac
      printf '%s\n' "$f" >> "$tmp/files-from"
    done
  fi
  : > "$tmp/affected-gh"
  if run_affected; then
    if python3 -I -c '
import json, os, sys

with open(sys.argv[1], encoding="utf-8") as fh:
    data = json.load(fh)
root = sys.argv[2]
out_path = sys.argv[3]
full_python = bool(data.get("full_python"))
py_items = data.get("python") or []
reason = "full selection"
if py_items:
    reasons = py_items[0].get("reasons") or []
    if reasons and reasons[0]:
        reason = str(reasons[0]).replace("\r", " ").replace("\n", " ")
matched = []
if full_python:
    seen = set()
    for raw in data.get("changed") or []:
        if not isinstance(raw, str):
            continue
        rel = raw.replace("\\", "/")
        while rel.startswith("./"):
            rel = rel[2:]
        cand = None
        if rel.startswith("myflames/") and rel.endswith(".py") and "/" not in rel[9:]:
            mod = rel[9:-3]
            if mod:
                cand = "test/test_" + mod + ".py"
        elif rel.startswith("test/test_") and rel.endswith(".py") and "/" not in rel[5:]:
            cand = rel
        if cand and cand not in seen and os.path.isfile(os.path.join(root, cand)):
            seen.add(cand)
            matched.append(cand)
    matched.sort()
with open(out_path, "w", encoding="utf-8") as out:
    if matched:
        out.write("\n".join(matched) + "\n")
print("true" if full_python else "false")
print(len(py_items))
print(len(matched))
print(reason)
' "$tmp/affected.json" "$ROOT" "$tmp/name-matched" > "$tmp/py-meta"; then
      py_full="false"
      py_count=0
      matched_count=0
      py_reason="full selection"
      {
        IFS= read -r py_full
        IFS= read -r py_count
        IFS= read -r matched_count
        IFS= read -r py_reason
      } < "$tmp/py-meta"
      if [ "$py_full" = "true" ]; then
        py_scope="full"
      else
        py_scope="partial"
      fi
      echo "python-tests selection: $py_count modules ($py_scope)"
      if [ "$py_full" = "true" ]; then
        printf '%s\n' "NOTE python-tests: the change reaches the full Python suite ($py_reason); run ./run-tests.sh before handback"
        if [ -s "$tmp/name-matched" ]; then
          if MYFLAMES_CHECK_FAST_ACTIVE=1 MYFLAMES_LIVE_DOCKER="${MYFLAMES_LIVE_DOCKER:-0}" ./run-tests.sh --only-from "$tmp/name-matched"; then
            echo "PASS python-tests ($matched_count name-matched modules)"
          else
            echo "FAIL python-tests"
            mark_failed python-tests
          fi
        else
          echo "SKIP python-tests (no name-matched modules)"
        fi
      elif [ -s "$tmp/selected" ]; then
        if MYFLAMES_CHECK_FAST_ACTIVE=1 MYFLAMES_LIVE_DOCKER="${MYFLAMES_LIVE_DOCKER:-0}" ./run-tests.sh --only-from "$tmp/selected"; then
          echo "PASS python-tests ($py_count modules)"
        else
          echo "FAIL python-tests"
          mark_failed python-tests
        fi
      else
        echo "PASS python-tests (no test modules to run)"
      fi
    else
      echo "FAIL python-tests"
      mark_failed python-tests
    fi
  else
    if [ -s "$tmp/affected-err" ]; then
      cat "$tmp/affected-err"
    fi
    echo "FAIL python-tests"
    mark_failed python-tests
  fi
else
  echo "FAIL python-tests (python3 not found)"
  mark_failed python-tests
fi

# --- typescript ----------------------------------------------------------
ts=0
for f in $files; do
  case "$f" in
    apps/workspace/src/*|apps/workspace/test/*) ts=1; break ;;
  esac
done
if [ "$ts" -eq 1 ]; then
  if [ ! -d apps/workspace/node_modules ]; then
    echo "SKIP typescript (apps/workspace/node_modules missing; run npm ci in apps/workspace)"
  elif [ ! -x apps/workspace/node_modules/.bin/tsc ]; then
    echo "SKIP typescript (tsc not installed in apps/workspace)"
  else
    if (cd apps/workspace && ./node_modules/.bin/tsc --noEmit -p .); then
      echo "PASS typescript"
    else
      echo "FAIL typescript"
      mark_failed typescript
    fi
  fi
else
  echo "PASS typescript (no workspace files changed)"
fi

# --- shell ---------------------------------------------------------------
sh_files=""
for f in $files; do
  case "$f" in
    *.sh) sh_files="$sh_files $f" ;;
  esac
done
if [ -n "$sh_files" ]; then
  step_failed=0
  for f in $sh_files; do
    if sh -n "$f" 2> "$tmp/sh-err"; then
      echo "PASS shell $f"
    else
      echo "FAIL shell $f: $(cat "$tmp/sh-err")"
      step_failed=1
    fi
  done
  if [ "$step_failed" -ne 0 ]; then
    echo "FAIL shell"
    mark_failed shell
  fi
else
  echo "PASS shell (no shell files changed)"
fi

# --- workflow-yaml -------------------------------------------------------
yaml_files=""
for f in $files; do
  case "$f" in
    .github/workflows/*.yml|.github/workflows/*.yaml) yaml_files="$yaml_files $f" ;;
  esac
done
if [ -n "$yaml_files" ]; then
  if command -v ruby >/dev/null 2>&1; then
    step_failed=0
    for f in $yaml_files; do
      if ruby -ryaml -e 'YAML.parse_file(ARGV[0])' "$f" 2> "$tmp/yaml-err"; then
        echo "PASS workflow-yaml $f"
      else
        echo "FAIL workflow-yaml $f: $(cat "$tmp/yaml-err")"
        step_failed=1
      fi
    done
    if [ "$step_failed" -ne 0 ]; then
      echo "FAIL workflow-yaml"
      mark_failed workflow-yaml
    fi
  else
    echo "SKIP workflow-yaml (ruby not found; workflows not parsed)"
  fi
fi

# --- summary -------------------------------------------------------------
echo
if [ "$failed" -eq 0 ]; then
  echo "check_fast: PASS"
  exit 0
fi
echo "check_fast: FAIL (failed steps:$failed_steps)"
exit 1
