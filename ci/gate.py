#!/usr/bin/env python3
"""Fail (exit 1) when the mutation score is below a threshold.

Usage: python ci/gate.py <metrics.json> <threshold-percent>
"""
import json
import sys


def main(path: str, threshold: str) -> int:
    score = json.load(open(path))["summary"]["mutation_score_percent"]
    thr = float(threshold)
    print(f"Mutation score: {score}% (threshold {thr}%)")
    if score < thr:
        print(f"::error::Mutation score {score}% is below threshold {thr}%")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
