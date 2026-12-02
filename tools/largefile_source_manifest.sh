#!/bin/sh

# Emit a deterministic content manifest for the source revision used by the
# large-file build/evidence gates.  Git metadata is preferred when available;
# the fallback deliberately hashes the source snapshot itself so a Git-less
# delivery cannot silently use an unbound or moving revision.
#
# Usage: tools/largefile_source_manifest.sh SOURCE_ROOT OUTPUT_FILE

set -eu

if [ "$#" -ne 2 ]; then
    echo "usage: $0 SOURCE_ROOT OUTPUT_FILE" >&2
    exit 2
fi

root=$(CDPATH= cd -- "$1" && pwd)
output=$2

case "$output" in
    /*) ;;
    *) output=$(pwd)/$output ;;
esac

if command -v sha256sum >/dev/null 2>&1; then
    hash_file()
    {
        digest=$(sha256sum "$1") || return $?
        printf '%s\n' "${digest%% *}"
    }
else
    hash_file()
    {
        digest=$(shasum -a 256 "$1") || return $?
        printf '%s\n' "${digest%% *}"
    }
fi

mkdir -p "$(dirname "$output")"
output=$(CDPATH= cd -- "$(dirname "$output")" && pwd)/$(basename "$output")
temporary="$output.tmp.$$"
trap 'rm -f "$temporary" "$temporary.unsorted" "$temporary.list"' EXIT HUP INT TERM

is_git_checkout=no
if command -v git >/dev/null 2>&1 &&
    [ "$(git -C "$root" rev-parse --is-inside-work-tree 2>/dev/null || true)" = true ]; then
    is_git_checkout=yes
fi

if [ "$is_git_checkout" = yes ]; then
    # Include reviewed and untracked candidate files. A dirty checkout is not
    # a qualification candidate, but excluding an untracked source/helper from
    # the content identity would let a build use code the evidence manifest
    # never named. The output and its temporary file are the only local files
    # excluded here; generated dashboards remain narrowly excluded below.
    git -C "$root" ls-files --cached --others --exclude-standard > "$temporary.list" || exit 1
    while IFS= read -r relative; do
        [ -n "$relative" ] || continue
        # Generated status dashboards, the coordinator's task ledger, and
        # bounded task receipts are external run metadata. Keeping them out of
        # the immutable source identity prevents evidence bookkeeping from
        # participating in a source-manifest fixed point. Retained development
        # fixture payloads are external evidence too. Executable code, build
        # settings, source fixtures, verifiers, and the capability manifest
        # remain included.
        case "$relative" in
            32gb-current-snapshot.md|docs/largefile-task-ledger.md|docs/largefile-task-receipts/*|pcre-scale-development-*/*|provenance/*|evidence/*|largefile-evidence-*/*)
                continue
                ;;
            __pycache__/*|*/__pycache__/*|*/.pytest_cache/*|.pytest_cache/*|*.pyc|*.pyo|*.tar.gz|libnull.a)
                # Python preflight helpers may materialize bytecode in the
                # audited tree.  It is generated from the source and can
                # embed an extraction-specific path, so it must not alter
                # the immutable source identity. Archived transport packages
                # and libnull.a are likewise excluded by the Git-less path;
                # keep both manifest modes on the same file set.
                continue
                ;;
        esac
        file="$root/$relative"
        [ "$file" = "$output" ] && continue
        [ "$file" = "$temporary" ] && continue
        [ "$file" = "$temporary.list" ] && continue
        [ "$file" = "$temporary.unsorted" ] && continue
        [ -f "$file" ] || continue
        digest=$(hash_file "$file") || exit 1
        printf '%s  %s\n' "$digest" "$relative"
    done < "$temporary.list" > "$temporary.unsorted" || exit 1
else
    # The fallback is for source snapshots without .git.  Exclude generated
    # build/dependency payloads, retained development fixtures, and the large
    # source archive that may be used to transport a snapshot to Sonic1;
    # source files and audit controls stay in the immutable manifest.
    find "$root" -type f \
        -not -path "$root/.git/*" \
        -not -path "$root/.codex/*" \
        -not -path "$root/build*/*" \
        -not -path "$root/target/*" \
        -not -path "$root/pcre-scale-development-*/*" \
        -not -path "$root/provenance/*" \
        -not -path "$root/evidence/*" \
        -not -path "$root/largefile-evidence-*/*" \
        -not -path "$root/32gb-current-snapshot.md" \
        -not -path "$root/docs/largefile-task-ledger.md" \
        -not -path "$root/docs/largefile-task-receipts/*" \
        -not -path '*/__pycache__/*' \
        -not -path '*/.pytest_cache/*' \
        -not -name '*.pyc' \
        -not -name '*.pyo' \
        -not -name '*.tar.gz' \
        -not -name 'libnull.a' \
        -print > "$temporary.list" || exit 1
    while IFS= read -r file; do
            [ "$file" = "$output" ] && continue
            [ "$file" = "$temporary" ] && continue
            [ "$file" = "$temporary.list" ] && continue
            [ "$file" = "$temporary.unsorted" ] && continue
            relative=${file#"$root"/}
            digest=$(hash_file "$file") || exit 1
            printf '%s  %s\n' "$digest" "$relative"
    done < "$temporary.list" > "$temporary.unsorted" || exit 1
fi

LC_ALL=C sort "$temporary.unsorted" > "$temporary"
rm -f "$temporary.unsorted" "$temporary.list"

mv "$temporary" "$output"
trap - EXIT HUP INT TERM
