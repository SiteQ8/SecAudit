"""Writes the reports of an assessment: a summary for managers, a technical report, JSON and CSV."""

import csv
import html
import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional

LEVELS = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO']
NOTICE = 'SecAudit, by Ali AlEnezi. Only for systems you own or have written permission to test.'

STYLE = """
:root {
  --ground: #ffffff; --panel: #ffffff; --line: #d7dde3; --ink: #10161c; --soft: #47535f; --accent: #2a3540;
  --critical: #a8241b; --high: #994500; --medium: #6c5500; --low: #1b6847; --info: #1d5aa0;
}
* { box-sizing: border-box; }
body { margin: 0; background: var(--ground); color: var(--ink); font: 16px/1.65 system-ui, -apple-system, 'Segoe UI', sans-serif; }
h1, h2, h3, p, ol, ul, dl, dd { margin: 0; }
h1 { font-size: 2rem; line-height: 1.25; }
h2 { font-size: 1.25rem; line-height: 1.35; }
h3 { font-size: 1.0625rem; line-height: 1.45; }
code { font: .9375em ui-monospace, Menlo, Consolas, 'DejaVu Sans Mono', monospace; overflow-wrap: anywhere; }
.page { max-width: 860px; margin: 0 auto; padding: 48px 24px 40px; }
.page.wide { max-width: 1080px; }
header { padding-bottom: 28px; border-bottom: 2px solid var(--accent); }
header p { margin-top: 6px; color: var(--soft); }
section { padding-top: 36px; }
section > h2 + * { margin-top: 14px; }
.critical { --c: var(--critical); } .high { --c: var(--high); } .medium { --c: var(--medium); } .low { --c: var(--low); } .info, .unknown { --c: var(--info); }
.score { display: flex; align-items: baseline; gap: 12px; font-size: 1.25rem; }
.score b { color: var(--c); font-size: 3.5rem; line-height: 1; }
.scale { position: relative; display: grid; grid-template-columns: 30fr 20fr 20fr 30fr; gap: 2px; margin-top: 26px; }
.scale span { padding: 8px 12px 0 0; border-top: 6px solid var(--line); color: var(--soft); font-size: .9375rem; }
.scale span.on { border-top-color: var(--c); color: var(--c); font-weight: 600; }
.scale i { position: absolute; top: -8px; width: 3px; height: 22px; margin-left: -1px; background: var(--ink); }
.first { padding-left: 1.4em; }
.first li { padding: 0 0 14px 6px; }
.first b { display: block; }
.plain { padding-left: 1.2em; }
.counts { display: grid; grid-template-columns: repeat(4, minmax(0, 1fr)); border-block: 1px solid var(--line); }
.counts div { display: flex; flex-direction: column-reverse; padding: 14px 20px; border-left: 1px solid var(--line); }
.counts div:first-child { padding-left: 0; border-left: 0; }
.counts dt { color: var(--soft); }
.counts dd { color: var(--c); font-weight: 600; font-size: 1.75rem; line-height: 1.2; }
.finding { padding: 20px 0; border-bottom: 1px solid var(--line); }
.finding:first-of-type { border-top: 1px solid var(--line); }
.finding h3 span { color: var(--c); }
.finding dl { display: grid; grid-template-columns: 9em minmax(0, 1fr); gap: 6px 20px; margin-top: 10px; }
.finding dt { color: var(--soft); }
table { width: 100%; border-collapse: collapse; }
th, td { padding: 12px 20px 12px 0; border-bottom: 1px solid var(--line); text-align: left; vertical-align: top; }
th { color: var(--soft); font-weight: 400; font-size: .875rem; }
td:first-child { width: 15em; font-weight: 600; }
.missing { color: var(--high); font-weight: 600; }
footer { margin-top: 44px; padding-top: 18px; border-top: 1px solid var(--line); color: var(--soft); font-size: .9375rem; }
@media (max-width: 700px) {
  .page { padding: 32px 18px; }
  .counts { grid-template-columns: repeat(2, minmax(0, 1fr)); }
  .counts div:nth-child(3) { border-left: 0; }
  .counts div:nth-child(n+3) { border-top: 1px solid var(--line); }
  .scale span { padding-inline: 4px; font-size: .8125rem; }
  .finding dl { grid-template-columns: minmax(0, 1fr); gap: 0; }
  .finding dd { margin-bottom: 8px; }
  thead { display: none; }
  tr { display: block; padding: 10px 0; border-bottom: 1px solid var(--line); }
  td, td:first-child { display: block; width: auto; padding: 1px 0; border: 0; }
}
@media print { body { background: #fff; } .finding, tr { break-inside: avoid; } }
"""


def esc(value: Any) -> str:
    """What a scanned site sends back is only ever printed as text"""
    return html.escape(str('' if value is None else value), quote=True)


def css(level: Any) -> str:
    level = str(level or '').upper()
    return level.lower() if level in LEVELS else 'unknown'


class SecurityReporter:
    """Writes the results of an assessment to files"""

    def __init__(self, config):
        self.config = config
        self.report_templates = {
            'executive': self._executive_summary,
            'technical': self._technical_report,
            'json': None,
            'csv': None
        }

    async def generate_report(self, results: Dict[str, Any],
                              format_type: str = 'all',
                              output_dir: str = 'reports') -> Optional[str]:
        """
        Write the reports

        Args:
            results: what the scans found
            format_type: 'executive', 'technical', 'json', 'csv' or 'all'
            output_dir: the folder to write in

        Returns:
            Path of the first file that was written
        """
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        stamp = datetime.now().strftime('%Y%m%d_%H%M%S')
        base = f"secaudit_{self._sanitize_filename(results['scan_info']['target'])}_{stamp}"
        formats = list(self.report_templates) if format_type == 'all' else [format_type]
        paths = [self._write(results, fmt, os.path.join(output_dir, base)) for fmt in formats if fmt in self.report_templates]
        paths = [p for p in paths if p]
        return paths[0] if paths else None

    def _write(self, results: Dict[str, Any], fmt: str, base: str) -> Optional[str]:
        path = f'{base}.{fmt}' if fmt in ('json', 'csv') else f'{base}_{fmt}.html'
        try:
            if fmt == 'csv':
                self._write_csv(results, path)
            else:
                with open(path, 'w', encoding='utf-8') as f:
                    if fmt == 'json':
                        json.dump(results, f, indent=2, default=str)
                    else:
                        f.write(self.report_templates[fmt](results))
            return path
        except Exception as e:
            print(f'The {fmt} report could not be written: {e}')
            return None

    # the parts both pages share

    def _page(self, results: Dict[str, Any], title: str, body: str, wide: bool = False) -> str:
        info = results.get('scan_info', {})
        try:
            date = datetime.fromisoformat(info.get('timestamp')).strftime('%d %B %Y, %H:%M').lstrip('0')
        except (TypeError, ValueError):
            date = 'date unknown'
        return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{esc(title)}: {esc(info.get('target', ''))}</title>
<style>{STYLE}</style>
</head>
<body>
<div class="page{' wide' if wide else ''}">
<header>
  <h1>{esc(title)}</h1>
  <p><code>{esc(info.get('target', ''))}</code>, {date}</p>
</header>
<main>
{body}
</main>
<footer>{NOTICE}</footer>
</div>
</body>
</html>
"""

    def _findings(self, results: Dict[str, Any]) -> List[Dict[str, Any]]:
        found = results.get('vulnerabilities') or results.get('web_security', {}).get('vulnerabilities', [])
        order = {level: i for i, level in enumerate(LEVELS)}
        return sorted(found, key=lambda v: order.get(str(v.get('severity', 'INFO')).upper(), len(order)))

    # the page for managers

    def _executive_summary(self, results: Dict[str, Any]) -> str:
        risk = results.get('risk_assessment', {})
        found = self._findings(results)
        count = {level: sum(1 for v in found if str(v.get('severity', '')).upper() == level) for level in LEVELS}
        # critical ones first, so that five missing headers never push one off the page
        urgent = [r for r in results.get('recommendations', []) if r.get('priority') in ('Critical', 'High')]
        first = sorted(urgent, key=lambda r: r['priority'] != 'Critical')[:5]
        parts = []

        if risk:
            score, level = float(risk.get('overall_score', 0)), str(risk.get('risk_level', 'UNKNOWN')).upper()
            steps = ''.join(f'<span class="{name.lower()}{" on" if name == level else ""}">{name.capitalize()}</span>'
                            for name in ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL'))
            parts.append(f'<section><p class="score {css(level)}"><b>{score:g}</b> of 100, {esc(level.lower())} risk</p>'
                         f'<div class="scale" aria-hidden="true">{steps}<i style="left: {min(100, max(0, score)):g}%"></i></div></section>')
            factors = ''.join(f"<li>{esc(f.get('description', ''))}</li>" for f in risk.get('risk_factors', [])[:5])
            parts.append(f'<section><h2>What the score comes from</h2>'
                         + (f'<ul class="plain">{factors}</ul>' if factors else '<p>The scans that ran found nothing that adds to it.</p>') + '</section>')

        todo = ''.join(f"<li><b>{esc(r.get('title', ''))}</b>{esc(r.get('description', ''))}</li>" for r in first)
        parts.append('<section><h2>What to do first</h2>' + (f'<ol class="first">{todo}</ol>' if todo else '<p>Nothing urgent came out of these scans.</p>') + '</section>')

        figures = ''.join(f'<div class="{level.lower()}"><dt>{level.capitalize()}</dt><dd>{count[level]}</dd></div>' for level in LEVELS[:4])
        parts.append(f'<section><h2>Findings by level</h2><dl class="counts">{figures}</dl></section>')
        return self._page(results, 'Security assessment', '\n'.join(parts))

    # the page for the people who fix things

    def _technical_report(self, results: Dict[str, Any]) -> str:
        parts = []
        blocks = []
        for v in self._findings(results):
            level = str(v.get('severity', 'INFO')).upper()
            rows = [('Address', f"<code>{esc(v.get('target'))}</code>" if v.get('target') else ''),
                    ('Parameter', f"<code>{esc(v.get('parameter'))}</code>" if v.get('parameter') else ''),
                    ('Evidence', esc(v.get('evidence') or (f"Status {v['status_code']}" if v.get('status_code') else ''))),
                    ('How to fix it', esc(v.get('recommendation'))),
                    ('Weakness', esc(v.get('cwe')))]
            blocks.append(f"<div class=\"finding {css(level)}\"><h3><span>{esc(level.capitalize())}</span> {esc(v.get('type', ''))}</h3>"
                          f"<p>{esc(v.get('description', ''))}</p><dl>" + ''.join(f'<dt>{t}</dt><dd>{d}</dd>' for t, d in rows if d) + '</dl></div>')
        parts.append(f"<section><h2>Findings</h2>{''.join(blocks) or '<p>The scans that ran found nothing. That does not prove that nothing is there.</p>'}</section>")

        web = results.get('web_security', {})
        rows = []
        for name, h in web.get('security_headers', {}).items():
            if h.get('status') == 'Present':
                note = '; '.join(h.get('analysis', {}).get('issues', []))
                rows.append(f"<tr><td>{esc(name)}</td><td><code>{esc(h.get('value'))}</code></td><td>{esc(note)}</td></tr>")
            else:
                rows.append(f"<tr><td>{esc(name)}</td><td><span class=\"missing\">Missing</span></td><td>{esc(h.get('recommendation', ''))}</td></tr>")
        if rows:
            parts.append(f"<section><h2>Security headers</h2><p>Web score {esc(web.get('security_score', 0))} of 100.</p>"
                         f"<table><thead><tr><th>Header</th><th>Value</th><th>Note</th></tr></thead><tbody>{''.join(rows)}</tbody></table></section>")

        threat = results.get('threat_intelligence', {})
        rows = [f"<tr><td>{esc(s.get('source', name))}</td><td>{esc(str(s.get('status', '')).replace('_', ' '))}</td>"
                f"<td>{esc('; '.join(i.get('description', '') for i in s.get('risk_indicators', [])) or s.get('error', ''))}</td></tr>"
                for name, s in threat.get('threat_sources', {}).items()]
        if rows:
            parts.append('<section><h2>What others know about it</h2>'
                         f"<table><thead><tr><th>Source</th><th>Answer</th><th>Note</th></tr></thead><tbody>{''.join(rows)}</tbody></table></section>")
        return self._page(results, 'Technical report', '\n'.join(parts), wide=True)

    # CSV

    def _write_csv(self, results: Dict[str, Any], path: str):
        fields = ['type', 'severity', 'target', 'description', 'recommendation', 'cwe', 'timestamp']
        with open(path, 'w', newline='', encoding='utf-8') as f:
            writer = csv.writer(f)
            writer.writerow(['Type', 'Severity', 'Target', 'Description', 'Recommendation', 'CWE', 'Timestamp'])
            for v in results.get('vulnerabilities', []):
                writer.writerow([v.get(k, '') for k in fields])

    def _sanitize_filename(self, name: str) -> str:
        """A name that is safe for a file"""
        name = re.sub(r'^https?://', '', name)
        return re.sub(r'[^\w-]+', '_', name).strip('_')[:50]
