#!/usr/bin/env python3
"""Render a dashboard-style HTML report from SonarQube API output.

Usage:
    sonar_html_report.py <sonar_dir> <out.html>

`sonar_dir` holds the JSON bodies fetched by the Quality workflow:
    measures.json     /api/measures/component
    qualitygate.json  /api/qualitygates/project_status
    issues.json       /api/issues/search
    hotspots.json     /api/hotspots/search
    tree.json         /api/measures/component_tree (per file)
    snippets.json     { issueKey: /api/sources/issue_snippets body }

The script never raises on malformed input: any missing file renders as an
empty section, so the artifact is always written.
"""
import html
import json
import os
import sys


def _load(path):
    try:
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)
    except (OSError, ValueError):
        return {}


def _esc(value):
    return html.escape(str(value), quote=True)


# ---------------------------------------------------------------- helpers ---

_SEV_COLOR = {
    "BLOCKER": "#d4333f", "CRITICAL": "#e8603c", "MAJOR": "#f0a330",
    "MINOR": "#4b9fd5", "INFO": "#9aa0a6",
}
_RATING = {"1.0": "A", "2.0": "B", "3.0": "C", "4.0": "D", "5.0": "E",
           "1": "A", "2": "B", "3": "C", "4": "D", "5": "E"}
_RATING_COLOR = {"A": "#00aa00", "B": "#6cbb3c", "C": "#eabe06",
                 "D": "#ed7d20", "E": "#d4333f"}
_PROB_COLOR = {"HIGH": "#d4333f", "MEDIUM": "#f0a330", "LOW": "#4b9fd5"}


def _badge(text, color):
    return (f'<span class="badge" style="background:{color}">'
            f'{_esc(text)}</span>')


def _rating_badge(value):
    letter = _RATING.get(str(value), "?")
    return _badge(letter, _RATING_COLOR.get(letter, "#9aa0a6"))


def _fmt_debt(minutes):
    try:
        minutes = int(float(minutes))
    except (TypeError, ValueError):
        return _esc(minutes)
    if minutes <= 0:
        return "0"
    days, rem = divmod(minutes, 8 * 60)   # SonarQube workday = 8h
    hours, mins = divmod(rem, 60)
    out = []
    if days:
        out.append(f"{days}d")
    if hours:
        out.append(f"{hours}h")
    if mins and not days:
        out.append(f"{mins}min")
    return " ".join(out) or "0"


def _measure_map(measures):
    component = measures.get("component", {}) or {}
    out = {}
    for item in component.get("measures", []):
        out[item.get("metric")] = item.get("value",
                                           (item.get("period") or {}).get("value"))
    return out


# ---------------------------------------------------------------- sections --

def _quality_gate(gate):
    status = (gate.get("projectStatus") or {}).get("status", "NONE")
    color = {"OK": "#00aa00", "ERROR": "#d4333f", "WARN": "#f0a330"}.get(
        status, "#9aa0a6")
    label = {"OK": "PASSED", "ERROR": "FAILED", "WARN": "WARN"}.get(
        status, "NOT COMPUTED")
    conditions = (gate.get("projectStatus") or {}).get("conditions", [])
    rows = []
    for cond in conditions:
        cstat = cond.get("status", "")
        ccolor = {"OK": "#00aa00", "ERROR": "#d4333f"}.get(cstat, "#9aa0a6")
        rows.append(
            "<tr>"
            f"<td>{_esc(cond.get('metricKey', ''))}</td>"
            f"<td>{_esc(cond.get('actualValue', ''))}</td>"
            f"<td>{_esc(cond.get('comparator', ''))} "
            f"{_esc(cond.get('errorThreshold', ''))}</td>"
            f"<td>{_badge(cstat, ccolor)}</td>"
            "</tr>"
        )
    table = ""
    if rows:
        table = (
            '<table><thead><tr><th>Condition</th><th>Actual</th>'
            '<th>Threshold</th><th>Status</th></tr></thead><tbody>'
            + "\n".join(rows) + "</tbody></table>"
        )
    return (
        f'<div class="gate" style="border-color:{color}">'
        f'<span class="gate-label" style="color:{color}">Quality Gate: '
        f'{label}</span></div>{table}'
    )


def _overview_cards(m):
    def card(title, value, sub=""):
        return (f'<div class="card"><div class="card-title">{title}</div>'
                f'<div class="card-value">{value}</div>'
                f'<div class="card-sub">{sub}</div></div>')

    cards = [
        card("Bugs", _esc(m.get("bugs", "0")),
             "Reliability " + _rating_badge(m.get("reliability_rating", ""))),
        card("Vulnerabilities", _esc(m.get("vulnerabilities", "0")),
             "Security " + _rating_badge(m.get("security_rating", ""))),
        card("Security Hotspots", _esc(m.get("security_hotspots", "0")),
             "Review " + _rating_badge(m.get("security_review_rating", ""))),
        card("Code Smells", _esc(m.get("code_smells", "0")),
             "Maintainability " + _rating_badge(m.get("sqale_rating", ""))),
        card("Technical Debt", _fmt_debt(m.get("sqale_index", "0")),
             "Debt ratio " + _esc(m.get("sqale_debt_ratio", "0")) + "%"),
        card("Coverage", _esc(m.get("coverage", "0")) + "%",
             "Line " + _esc(m.get("line_coverage", "0")) + "% · "
             "Branch " + _esc(m.get("branch_coverage", "0")) + "%"),
        card("Duplications", _esc(m.get("duplicated_lines_density", "0")) + "%",
             _esc(m.get("duplicated_blocks", "0")) + " blocks"),
        card("Lines of Code", _esc(m.get("ncloc", "0")),
             _esc(m.get("files", "0")) + " files · "
             "complexity " + _esc(m.get("complexity", "0"))),
    ]
    return '<div class="cards">' + "".join(cards) + "</div>"


def _issue_severity_summary(issues):
    counts = {}
    for issue in issues.get("issues", []):
        counts[issue.get("severity", "")] = counts.get(
            issue.get("severity", ""), 0) + 1
    chips = []
    for sev in ("BLOCKER", "CRITICAL", "MAJOR", "MINOR", "INFO"):
        if counts.get(sev):
            chips.append(_badge(f"{sev}: {counts[sev]}", _SEV_COLOR[sev]))
    return '<div class="chips">' + " ".join(chips) + "</div>" if chips else ""


def _rule_name(issues, rule_key):
    for rule in issues.get("rules", []):
        if rule.get("key") == rule_key:
            return rule.get("name", rule_key)
    return rule_key


def _snippet_html(snippets, issue):
    body = snippets.get(issue.get("key"))
    if not isinstance(body, dict):
        return ""
    line_no = issue.get("line")
    # issue_snippets returns {"<component>": {"sources":[{line,code}...]}}
    import re
    blocks = []
    for _comp, payload in body.items():
        if not isinstance(payload, dict):
            continue
        for src in payload.get("sources", []):
            ln = src.get("line")
            code = src.get("code", "")
            # SonarQube returns code as HTML already; strip tags for safety.
            code = re.sub("<[^>]+>", "", code)
            cls = "snip-hl" if ln == line_no else ""
            blocks.append(
                f'<tr class="{cls}"><td class="ln">{_esc(ln)}</td>'
                f'<td><pre>{_esc(code)}</pre></td></tr>'
            )
    if not blocks:
        return ""
    return ('<details><summary>code</summary><table class="snip">'
            + "".join(blocks) + "</table></details>")


def _issues_section(issues, snippets):
    rows = []
    for issue in issues.get("issues", []):
        sev = issue.get("severity", "")
        comp = issue.get("component", "").split(":", 1)[-1]
        rows.append(
            "<tr>"
            f"<td>{_badge(sev, _SEV_COLOR.get(sev, '#9aa0a6'))}</td>"
            f"<td>{_esc(issue.get('type', ''))}</td>"
            f"<td><code>{_esc(comp)}</code>"
            f"{(':' + _esc(issue.get('line'))) if issue.get('line') else ''}</td>"
            f"<td>{_esc(issue.get('message', ''))}"
            f"{_snippet_html(snippets, issue)}</td>"
            f"<td>{_esc(_fmt_debt(issue.get('effort', issue.get('debt', '0'))))}</td>"
            f"<td>{_esc(', '.join(issue.get('tags', [])))}</td>"
            f"<td title=\"{_esc(_rule_name(issues, issue.get('rule', '')))}\">"
            f"{_esc(issue.get('rule', ''))}</td>"
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="7">No open issues.</td></tr>')
    return (
        '<table><thead><tr><th>Severity</th><th>Type</th><th>Location</th>'
        '<th>Message</th><th>Effort</th><th>Tags</th><th>Rule</th></tr></thead>'
        '<tbody>' + "\n".join(rows) + "</tbody></table>"
    )


def _hotspots_section(hotspots):
    rows = []
    for hs in hotspots.get("hotspots", []):
        prob = hs.get("vulnerabilityProbability", "")
        comp = hs.get("component", "").split(":", 1)[-1]
        rows.append(
            "<tr>"
            f"<td>{_badge(prob, _PROB_COLOR.get(prob, '#9aa0a6'))}</td>"
            f"<td>{_esc(hs.get('securityCategory', ''))}</td>"
            f"<td><code>{_esc(comp)}</code>"
            f"{(':' + _esc(hs.get('line'))) if hs.get('line') else ''}</td>"
            f"<td>{_esc(hs.get('message', ''))}</td>"
            f"<td>{_esc(hs.get('status', ''))}</td>"
            "</tr>"
        )
    if not rows:
        return "<p class=\"meta\">No security hotspots.</p>"
    return (
        '<table><thead><tr><th>Probability</th><th>Category</th>'
        '<th>Location</th><th>Message</th><th>Status</th></tr></thead><tbody>'
        + "\n".join(rows) + "</tbody></table>"
    )


def _per_file_section(tree):
    metrics = ["ncloc", "bugs", "vulnerabilities", "code_smells",
               "security_hotspots", "coverage", "duplicated_lines_density",
               "complexity"]
    rows = []
    for comp in tree.get("components", []):
        mm = {item.get("metric"): item.get("value")
              for item in comp.get("measures", [])}
        path = comp.get("path", comp.get("name", ""))
        cells = "".join(f"<td>{_esc(mm.get(k, '0'))}</td>" for k in metrics)
        rows.append(f"<tr><td><code>{_esc(path)}</code></td>{cells}</tr>")
    if not rows:
        return "<p class=\"meta\">No per-file measures.</p>"
    head = "".join(f"<th>{_esc(k)}</th>" for k in metrics)
    return (
        f'<table><thead><tr><th>File</th>{head}</tr></thead><tbody>'
        + "\n".join(rows) + "</tbody></table>"
    )


# ------------------------------------------------------------------- main ---

_CSS = """
  body { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
         margin: 2rem; color: #1c1f23; background:#fff; }
  h1 { color: #8c1515; margin-bottom: .2rem; }
  h2 { color: #1c1f23; border-bottom: 2px solid #8c1515; padding-bottom: 4px;
       margin-top: 2.4rem; }
  .meta { color: #6b7177; font-size: 13px; }
  .cards { display:flex; flex-wrap:wrap; gap:14px; margin:1.2rem 0; }
  .card { flex:1 1 180px; border:1px solid #e1e4e8; border-radius:8px;
          padding:14px 16px; background:#fafbfc; }
  .card-title { font-size:12px; text-transform:uppercase; color:#6b7177;
                letter-spacing:.04em; }
  .card-value { font-size:28px; font-weight:700; margin:6px 0; }
  .card-sub { font-size:12px; color:#6b7177; }
  table { border-collapse: collapse; width: 100%; margin: 1rem 0 2rem; }
  th, td { border: 1px solid #d7dbe0; padding: 6px 10px; text-align: left;
           font-size: 13px; vertical-align: top; }
  th { background: #f4f6f8; position: sticky; top: 0; }
  tr:nth-child(even) td { background: #fafbfc; }
  code { font-size: 12px; }
  .badge { color:#fff; padding:2px 8px; border-radius:10px; font-size:12px;
           font-weight:600; display:inline-block; }
  .chips { margin:.6rem 0; display:flex; gap:8px; flex-wrap:wrap; }
  .gate { display:inline-block; border:2px solid; border-radius:8px;
          padding:8px 16px; margin:.6rem 0; }
  .gate-label { font-weight:700; font-size:16px; }
  details summary { cursor:pointer; color:#4b9fd5; font-size:12px; margin-top:4px; }
  table.snip { margin:.4rem 0; }
  table.snip td { border:none; padding:0 8px; }
  table.snip td.ln { color:#9aa0a6; text-align:right; user-select:none; width:1%; }
  table.snip pre { margin:0; font-size:12px; white-space:pre-wrap; }
  tr.snip-hl td { background:#fff3f3 !important; }
"""


def main(argv):
    base = argv[1]
    out_path = argv[2]

    measures = _load(os.path.join(base, "measures.json"))
    gate = _load(os.path.join(base, "qualitygate.json"))
    issues = _load(os.path.join(base, "issues.json"))
    hotspots = _load(os.path.join(base, "hotspots.json"))
    tree = _load(os.path.join(base, "tree.json"))
    snippets = _load(os.path.join(base, "snippets.json"))

    m = _measure_map(measures)
    total_issues = issues.get("total", len(issues.get("issues", [])))
    total_hotspots = hotspots.get("paging", {}).get(
        "total", len(hotspots.get("hotspots", [])))

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SonarQube dashboard — mutpy</title>
<style>{_CSS}</style>
</head>
<body>
<h1>SonarQube dashboard — mutpy</h1>
<p class="meta">Project key <code>mutpy</code> · {total_issues} open issue(s)
   · {total_hotspots} hotspot(s).</p>

{_quality_gate(gate)}

<h2>Overview</h2>
{_overview_cards(m)}

<h2>Issues ({total_issues})</h2>
{_issue_severity_summary(issues)}
{_issues_section(issues, snippets)}

<h2>Security Hotspots ({total_hotspots})</h2>
{_hotspots_section(hotspots)}

<h2>Measures per file</h2>
{_per_file_section(tree)}
</body>
</html>
"""
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write(document)
    print(f"Wrote {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
