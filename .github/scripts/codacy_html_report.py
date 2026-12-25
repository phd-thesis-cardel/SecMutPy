#!/usr/bin/env python3
"""Render a dashboard-style HTML report from Codacy Analysis CLI output.

Usage:
    codacy_html_report.py <codacy_dir> <result.txt> <out.html>

`codacy_dir` holds one `<tool>.json` file per analyzer (e.g. pylint.json,
bandit.json), each the `--format json` output of codacy-analysis-cli. The
text file is the `--format text` output kept as a fallback. The script is
tolerant of schema drift between CLI versions and always writes the
artifact.
"""
import html
import json
import os
import sys
from collections import Counter


def _esc(value):
    return html.escape(str(value), quote=True)


_LEVEL_COLOR = {
    "Error": "#d4333f", "Warning": "#f0a330", "Info": "#4b9fd5",
    "error": "#d4333f", "warning": "#f0a330", "info": "#4b9fd5",
}


def _flatten(data):
    """Yield issue dicts regardless of the top-level container shape."""
    if isinstance(data, dict):
        for key in ("results", "issues", "errors"):
            if isinstance(data.get(key), list):
                yield from data[key]
                return
        yield data
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and isinstance(item.get("results"), list):
                yield from item["results"]
            else:
                yield item


def _field(issue, *names):
    for name in names:
        if name in issue and issue[name] not in (None, ""):
            value = issue[name]
            if isinstance(value, dict):
                value = value.get("value") or value.get("id") or value
            return value
    return ""


def _normalize(issue, tool):
    return {
        "tool": tool,
        "level": str(_field(issue, "level", "severity") or "Info"),
        "category": str(_field(issue, "category") or ""),
        "file": str(_field(issue, "filename", "file") or ""),
        "line": _field(issue, "line", "lineNumber"),
        "message": str(_field(issue, "message") or ""),
        "pattern": str(_field(issue, "patternId", "patternIdentifier", "rule")
                       or ""),
    }


_PYLINT_LEVEL = {
    "fatal": "Error", "error": "Error", "warning": "Warning",
    "convention": "Info", "refactor": "Info", "info": "Info",
}


def _normalize_pylint_native(item):
    """Native `pylint --output-format=json` record."""
    kind = str(item.get("type", "")).lower()
    return {
        "tool": "pylint",
        "level": _PYLINT_LEVEL.get(kind, "Info"),
        "category": kind or "",
        "file": str(item.get("path", item.get("module", "")) or ""),
        "line": item.get("line", ""),
        "message": str(item.get("message", "") or ""),
        "pattern": str(item.get("symbol") or item.get("message-id") or ""),
    }


_BANDIT_LEVEL = {"HIGH": "Error", "MEDIUM": "Warning", "LOW": "Info"}


def _normalize_bandit_native(item):
    """Native `bandit -f json` result record."""
    sev = str(item.get("issue_severity", "")).upper()
    return {
        "tool": "bandit",
        "level": _BANDIT_LEVEL.get(sev, "Info"),
        "category": "Security",
        "file": str(item.get("filename", "") or ""),
        "line": item.get("line_number", ""),
        "message": str(item.get("issue_text", "") or ""),
        "pattern": str(item.get("test_id", "") or ""),
    }


def _records_from(data, tool):
    """Detect the producing tool's schema and yield normalized records."""
    # Native bandit: {"results": [{"issue_severity", "test_id", ...}]}
    if isinstance(data, dict) and isinstance(data.get("results"), list) \
            and data["results"] and isinstance(data["results"][0], dict) \
            and "issue_severity" in data["results"][0]:
        for item in data["results"]:
            yield _normalize_bandit_native(item)
        return
    # Native pylint: [{"type", "symbol"/"message-id", "path", ...}]
    if isinstance(data, list) and data and isinstance(data[0], dict) \
            and ("message-id" in data[0] or "symbol" in data[0]):
        for item in data:
            yield _normalize_pylint_native(item)
        return
    # Codacy CLI JSON (fallback).
    for raw in _flatten(data):
        if isinstance(raw, dict):
            yield _normalize(raw, tool)


def _badge(text, color):
    return (f'<span class="badge" style="background:{color}">'
            f'{_esc(text)}</span>')


def _collect(base):
    issues = []
    if os.path.isdir(base):
        for name in sorted(os.listdir(base)):
            if not name.endswith(".json"):
                continue
            tool = name[:-5]
            try:
                with open(os.path.join(base, name), encoding="utf-8") as fh:
                    data = json.load(fh)
            except (OSError, ValueError):
                continue
            issues.extend(_records_from(data, tool))
    return issues


def _cards(issues):
    by_level = Counter(i["level"].capitalize() for i in issues)
    by_tool = Counter(i["tool"] for i in issues)

    def card(title, value, sub=""):
        return (f'<div class="card"><div class="card-title">{title}</div>'
                f'<div class="card-value">{value}</div>'
                f'<div class="card-sub">{sub}</div></div>')

    cards = [card("Total issues", len(issues),
                  f"{len(by_tool)} tool(s)")]
    for level in ("Error", "Warning", "Info"):
        if by_level.get(level):
            cards.append(card(level, by_level[level]))
    for tool, n in by_tool.most_common():
        cards.append(card(f"Tool · {tool}", n))
    return '<div class="cards">' + "".join(cards) + "</div>"


def _summary_table(issues, key, title):
    counts = Counter(i[key] or "(none)" for i in issues)
    if not counts:
        return ""
    rows = "".join(
        f"<tr><td>{_esc(k)}</td><td>{v}</td></tr>"
        for k, v in counts.most_common()
    )
    return (f"<h3>{_esc(title)}</h3><table><thead><tr><th>{_esc(title)}</th>"
            f"<th>Count</th></tr></thead><tbody>{rows}</tbody></table>")


def _issues_table(issues):
    rows = []
    for i in sorted(issues, key=lambda x: (x["file"], _intline(x["line"]))):
        color = _LEVEL_COLOR.get(i["level"], "#9aa0a6")
        rows.append(
            "<tr>"
            f'<td>{_badge(i["level"].capitalize(), color)}</td>'
            f'<td>{_esc(i["tool"])}</td>'
            f'<td>{_esc(i["category"])}</td>'
            f'<td><code>{_esc(i["file"])}</code>'
            f'{(":" + _esc(i["line"])) if i["line"] not in ("", None) else ""}</td>'
            f'<td>{_esc(i["message"])}</td>'
            f'<td>{_esc(i["pattern"])}</td>'
            "</tr>"
        )
    if not rows:
        rows.append('<tr><td colspan="6">No issues parsed.</td></tr>')
    return (
        '<table><thead><tr><th>Level</th><th>Tool</th><th>Category</th>'
        '<th>Location</th><th>Message</th><th>Pattern</th></tr></thead>'
        '<tbody>' + "\n".join(rows) + "</tbody></table>"
    )


def _intline(value):
    try:
        return int(value)
    except (TypeError, ValueError):
        return 0


_CSS = """
  body { font-family: -apple-system, Segoe UI, Roboto, Helvetica, Arial, sans-serif;
         margin: 2rem; color: #1c1f23; }
  h1 { color: #8c1515; margin-bottom:.2rem; }
  h2 { color:#1c1f23; border-bottom:2px solid #8c1515; padding-bottom:4px;
       margin-top:2.2rem; }
  h3 { margin-top:1.4rem; }
  .meta { color:#6b7177; font-size:13px; }
  .cards { display:flex; flex-wrap:wrap; gap:14px; margin:1.2rem 0; }
  .card { flex:1 1 150px; border:1px solid #e1e4e8; border-radius:8px;
          padding:14px 16px; background:#fafbfc; }
  .card-title { font-size:12px; text-transform:uppercase; color:#6b7177;
                letter-spacing:.04em; }
  .card-value { font-size:26px; font-weight:700; margin:6px 0; }
  .card-sub { font-size:12px; color:#6b7177; }
  table { border-collapse:collapse; width:100%; margin:1rem 0 2rem; }
  th, td { border:1px solid #d7dbe0; padding:6px 10px; text-align:left;
           font-size:13px; vertical-align:top; }
  th { background:#f4f6f8; }
  tr:nth-child(even) td { background:#fafbfc; }
  code { font-size:12px; }
  .badge { color:#fff; padding:2px 8px; border-radius:10px; font-size:12px;
           font-weight:600; display:inline-block; }
  pre { background:#f4f6f8; padding:1rem; overflow:auto; font-size:13px; }
  .cols { display:flex; gap:24px; flex-wrap:wrap; }
  .cols > div { flex:1 1 320px; }
"""


def main(argv):
    base = argv[1]
    text_path = argv[2]
    out_path = argv[3]

    issues = _collect(base)

    if issues:
        body = f"""
{_cards(issues)}

<h2>Breakdown</h2>
<div class="cols">
  <div>{_summary_table(issues, "file", "By file")}</div>
  <div>{_summary_table(issues, "pattern", "By pattern")}</div>
  <div>{_summary_table(issues, "category", "By category")}</div>
</div>

<h2>All issues ({len(issues)})</h2>
{_issues_table(issues)}
"""
    else:
        text = ""
        try:
            with open(text_path, encoding="utf-8") as fh:
                text = fh.read()
        except OSError:
            pass
        body = ('<p class="meta">No structured results parsed; showing the raw '
                'CLI output.</p>\n<pre>' + _esc(text or "(no output)") + "</pre>")

    document = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Codacy dashboard — mutpy</title>
<style>{_CSS}</style>
</head>
<body>
<h1>Codacy dashboard — mutpy</h1>
<p class="meta">Static analysis: pylint + bandit (the analyzers Codacy runs for Python).</p>
{body}
</body>
</html>
"""
    with open(out_path, "w", encoding="utf-8") as handle:
        handle.write(document)
    print(f"Wrote {out_path} ({len(issues)} issues)")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
