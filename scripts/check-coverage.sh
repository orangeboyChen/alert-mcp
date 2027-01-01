#!/usr/bin/env bash
set -euo pipefail
# A block can be exercised by multiple packages under -coverpkg.
awk '
  NR > 1 { weight[$1] = $2; if ($3 > 0) hit[$1] = 1 }
  END {
    for (key in weight) {
      total += weight[key]
      if (hit[key]) covered += weight[key]
    }
    if (!total) exit 1
    printf "Statement coverage: %.2f%% (%d/%d)\n", 100 * covered / total, covered, total
    if (covered * 10 <= total * 9) exit 1
  }
' "${1:-coverage.out}"
