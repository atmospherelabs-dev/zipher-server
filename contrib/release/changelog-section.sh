#!/usr/bin/env bash
# Print the body of a version's section in CHANGELOG.md, or nothing.
#
#   contrib/release/changelog-section.sh <version> [changelog]
#
# A section starts at a heading "## [X.Y.Z]" or "## X.Y.Z" (anything may
# follow, such as " - 2026-12-20") and runs to the next "## " heading.
set -euo pipefail

version=${1:?usage: $0 <version> [changelog]}
file=${2:-CHANGELOG.md}
[ -f "$file" ] || exit 0

awk -v v="$version" '
    /^## / {
        if (found) exit
        h = $0
        sub(/^## +\[?/, "", h)
        if (index(h, v) == 1) {
            rest = substr(h, length(v) + 1)
            if (rest == "" || rest ~ /^[] \t]/) { found = 1; next }
        }
    }
    found { line[++n] = $0; if ($0 ~ /[^ \t]/) { if (!first) first = n; last = n } }
    END { for (i = first; first && i <= last; i++) print line[i] }
' "$file"
