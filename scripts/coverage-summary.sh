#!/usr/bin/env bash
set -euo pipefail

profile=${1:-coverage.out}

awk '
NR == 1 { next }                       # mode: line
{
  stmts[$1] = $2
  if ($3 > 0) hit[$1] = 1
}
END {
  for (key in stmts) {
    split(key, loc, ":"); pkg = loc[1]
    sub(/\/[^\/]*$/, "", pkg); sub(/^github\.com\/packstation\/packstation\//, "", pkg)
    total[pkg] += stmts[key]; if (key in hit) covered[pkg] += stmts[key]
  }
  n = asorti(total, pkgs)
  for (i = 1; i <= n; i++) {
    p = pkgs[i]; pct = 100 * covered[p] / total[p]
    allT += total[p]; allC += covered[p]
    printf "%-32s %6.1f%%\n", p, pct
  }
  pct = allT ? 100 * allC / allT : 0
  printf "%-32s %6.1f%%\n", "total", pct
}' "$profile"
