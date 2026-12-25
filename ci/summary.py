#!/usr/bin/env python3
"""Render a MutPy metrics.json as a GitHub Actions step-summary markdown block.

Usage: python ci/summary.py <metrics.json>   (markdown is written to stdout)
"""
import json
import sys


def main(path: str) -> int:
    data = json.load(open(path))
    s = data["summary"]
    ocb = s.get("owasp_coverage_breadth", {})
    out = ["## OWASP API security mutation testing", ""]
    rows = [
        ("Total mutants", s["total_mutants"]),
        ("Killed", s["killed"]),
        ("Survived", s["survived"]),
        ("Mutation score", f"{s['mutation_score_percent']} %"),
        ("Weighted score (CVSS base scores)",
         f"{s.get('weighted_mutation_score_cvss_percent', '-')} %"),
        ("Weighted score (severity bands)",
         f"{s.get('weighted_mutation_score_percent', '-')} %"),
        ("OWASP coverage breadth",
         f"{ocb.get('ratio', '-')} "
         f"({ocb.get('covered_count', '-')}/{ocb.get('total_categories', '-')})"),
    ]
    out += ["| Metric | Value |", "| --- | --- |"]
    out += [f"| {k} | {v} |" for k, v in rows]

    surv = data.get("surviving_mutants", [])
    if surv:
        out += ["", "### Surviving mutants (test-suite gaps)", "",
                "| # | Operator(s) | Module | Line(s) |", "| --- | --- | --- | --- |"]
        for m in surv:
            ops = ", ".join(m.get("operators", [])) or "-"
            lines = ", ".join(str(x) for x in m.get("lines", [])) or "-"
            out.append(f"| {m.get('number', '-')} | {ops} | {m.get('module', '-')} | {lines} |")

    # A high score with low breadth is the false-security trap: uncovered OWASP
    # categories produce no mutant, so a vulnerability there can never show up as
    # a survivor. Surface that explicitly instead of letting "0 survived" read as
    # "secure".
    covered = set(ocb.get("covered_categories", []))
    if covered and len(covered) < ocb.get("total_categories", 10):
        uncovered = [n for n in range(1, ocb.get("total_categories", 10) + 1) if n not in covered]
        out += ["", "> **Coverage caveat.** This run exercised only OWASP API categories "
                + ", ".join(f"API{n}" for n in sorted(covered))
                + ". Categories " + ", ".join(f"API{n}" for n in uncovered)
                + " were not probed (no operator precondition matched), so a high "
                "mutation score is **not** evidence that those categories are safe."]
    print("\n".join(out))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
