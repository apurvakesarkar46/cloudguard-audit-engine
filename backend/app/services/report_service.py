"""Report export generators (JSON, CSV, and escaped standalone HTML)."""

from __future__ import annotations

import csv
import html
import io
import json
from datetime import UTC, datetime

from app.schemas.audit import AuditDetailResponse
from app.services.audit_service import SECURITY_DISCLAIMER


def _csv_safe(value: object) -> str:
    """Neutralize spreadsheet formula injection characters."""
    text = str(value) if value is not None else ""
    if text and text[0] in ("=", "+", "-", "@", "\t", "\r"):
        return f"'{text}"
    return text


def export_json(audit: AuditDetailResponse) -> bytes:
    payload = {
        "report_generated_at": datetime.now(UTC).isoformat(),
        "tool": "CloudGuard Audit",
        "scope": f"{audit.provider.upper()} / Account: {audit.account_id}",
        "limitations": [
            "Snapshot-based analysis reflects only the configuration fields present in the uploaded file.",
            "Missing fields are reported as 'not_evaluated' and must not be assumed secure.",
            "This report does not constitute security or compliance certification.",
        ],
        "disclaimer": SECURITY_DISCLAIMER,
        "audit": audit.model_dump(mode="json"),
    }
    return json.dumps(payload, indent=2).encode("utf-8")


def export_csv(audit: AuditDetailResponse) -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(
        [
            "scan_id",
            "generated_at",
            "fingerprint",
            "rule_id",
            "severity",
            "status",
            "provider",
            "category",
            "resource_type",
            "resource_id",
            "resource_name",
            "region",
            "title",
            "confidence",
            "description",
            "evidence",
            "impact",
            "remediation",
        ]
    )
    generated = datetime.now(UTC).isoformat()
    for f in audit.findings:
        evidence_str = "; ".join(
            f"{e.get('field')}={json.dumps(e.get('observed'))}" for e in f.evidence
        )
        remediation_str = " | ".join(f.remediation)
        writer.writerow(
            [
                _csv_safe(audit.id),
                _csv_safe(generated),
                _csv_safe(f.fingerprint),
                _csv_safe(f.rule_id),
                _csv_safe(f.severity),
                _csv_safe(f.status),
                _csv_safe(f.provider),
                _csv_safe(f.category),
                _csv_safe(f.resource_type),
                _csv_safe(f.resource_id),
                _csv_safe(f.resource_name),
                _csv_safe(f.region),
                _csv_safe(f.title),
                _csv_safe(f.confidence),
                _csv_safe(f.description),
                _csv_safe(evidence_str),
                _csv_safe(f.impact),
                _csv_safe(remediation_str),
            ]
        )
    return buffer.getvalue().encode("utf-8")


_SEV_COLORS = {
    "CRITICAL": ("#9f1239", "#ffe4e6"),
    "HIGH": ("#9a3412", "#ffedd5"),
    "MEDIUM": ("#854d0e", "#fef9c3"),
    "LOW": ("#075985", "#e0f2fe"),
    "INFO": ("#334155", "#f1f5f9"),
}


def export_html(audit: AuditDetailResponse) -> bytes:
    """Render a polished, print-friendly standalone HTML audit report.

    All user-controlled values are escaped via `html.escape` to prevent XSS.
    """
    esc = html.escape
    generated = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")
    sev = audit.severity_counts

    rows_html: list[str] = []
    for f in audit.findings:
        fg, bg = _SEV_COLORS.get(f.severity, ("#334155", "#f1f5f9"))
        evidence_items = "".join(
            f"<li><code>{esc(str(e.get('field', '')))}</code>: "
            f"<strong>{esc(json.dumps(e.get('observed')))}</strong></li>"
            for e in f.evidence
        )
        rem_items = "".join(f"<li>{esc(step)}</li>" for step in f.remediation)
        rows_html.append(
            f"""
            <article class="finding">
              <div class="finding-header">
                <span class="badge" style="color:{fg};background:{bg};">{esc(f.severity)}</span>
                <span class="rule-id">{esc(f.rule_id)}</span>
                <span class="finding-title">{esc(f.title)}</span>
              </div>
              <p class="meta">
                <strong>Resource:</strong> <code>{esc(f.resource_name)}</code> ({esc(f.resource_id)}) &bull;
                <strong>Type:</strong> {esc(f.resource_type)} &bull;
                <strong>Category:</strong> {esc(f.category)} &bull;
                <strong>Region:</strong> {esc(f.region)} &bull;
                <strong>Confidence:</strong> {esc(f.confidence)}
              </p>
              <p>{esc(f.description)}</p>
              <div class="grid">
                <div>
                  <h4>Evidence</h4>
                  <ul>{evidence_items or '<li>No structured evidence recorded.</li>'}</ul>
                </div>
                <div>
                  <h4>Impact</h4>
                  <p>{esc(f.impact)}</p>
                </div>
              </div>
              <h4>Recommended Remediation</h4>
              <ol>{rem_items}</ol>
            </article>
            """
        )

    findings_section = (
        "\n".join(rows_html)
        if rows_html
        else '<div class="empty">No security findings were detected for the evaluated rules in this snapshot.</div>'
    )

    notes_html = ""
    if audit.evaluation_notes:
        note_rows = "".join(
            f"<tr><td><code>{esc(n.rule_id)}</code></td><td>{esc(n.resource_name)}</td>"
            f"<td>{esc(n.outcome)}</td><td>{esc(n.reason)}</td></tr>"
            for n in audit.evaluation_notes
        )
        notes_html = f"""
        <section>
          <h2>Not Evaluated &amp; Evaluation Notes ({len(audit.evaluation_notes)})</h2>
          <p class="muted">Missing configuration fields are never silently treated as secure.</p>
          <table>
            <thead><tr><th>Rule</th><th>Resource</th><th>Outcome</th><th>Reason</th></tr></thead>
            <tbody>{note_rows}</tbody>
          </table>
        </section>
        """

    doc = f"""<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>CloudGuard Audit Report — {esc(audit.name)}</title>
  <style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #f8fafc; margin: 0; padding: 32px; line-height: 1.5; }}
    .container {{ max-width: 1020px; margin: 0 auto; background: #fff; border: 1px solid #cbd5e1; border-radius: 10px; padding: 36px; }}
    header {{ border-bottom: 2px solid #0f172a; padding-bottom: 18px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-start; gap: 16px; }}
    h1 {{ margin: 0 0 4px 0; font-size: 24px; }}
    h2 {{ font-size: 18px; margin-top: 28px; border-bottom: 1px solid #e2e8f0; padding-bottom: 6px; }}
    h4 {{ margin: 12px 0 6px; font-size: 13px; text-transform: uppercase; letter-spacing: 0.04em; color: #475569; }}
    .subtitle {{ color: #475569; margin: 0; font-size: 14px; }}
    .kpis {{ display: grid; grid-template-columns: repeat(5, 1fr); gap: 12px; margin: 20px 0; }}
    .kpi {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 12px; text-align: center; background: #f8fafc; }}
    .kpi .num {{ font-size: 24px; font-weight: 700; display: block; }}
    .kpi .lbl {{ font-size: 12px; color: #64748b; text-transform: uppercase; }}
    .meta-grid {{ display: grid; grid-template-columns: repeat(2, 1fr); gap: 8px 24px; font-size: 13px; background: #f1f5f9; padding: 14px 16px; border-radius: 8px; }}
    .finding {{ border: 1px solid #e2e8f0; border-radius: 8px; padding: 16px 20px; margin-bottom: 16px; page-break-inside: avoid; }}
    .finding-header {{ display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
    .badge {{ font-size: 11px; font-weight: 700; padding: 3px 8px; border-radius: 999px; letter-spacing: 0.04em; }}
    .rule-id {{ font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-weight: 700; font-size: 13px; color: #0369a1; }}
    .finding-title {{ font-weight: 600; font-size: 15px; }}
    .meta {{ font-size: 12px; color: #475569; margin: 8px 0; }}
    .grid {{ display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }}
    code {{ background: #f1f5f9; padding: 1px 5px; border-radius: 4px; font-size: 12px; font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }}
    table {{ width: 100%; border-collapse: collapse; font-size: 13px; margin-top: 10px; }}
    th, td {{ border: 1px solid #e2e8f0; padding: 8px 10px; text-align: left; vertical-align: top; }}
    th {{ background: #f1f5f9; font-size: 12px; text-transform: uppercase; color: #475569; }}
    .disclaimer {{ margin-top: 28px; padding: 14px 16px; border-left: 4px solid #0284c7; background: #f0f9ff; font-size: 12px; color: #0c4a6e; border-radius: 4px; }}
    .muted {{ color: #64748b; font-size: 13px; }}
    .empty {{ padding: 20px; border: 1px solid #bbf7d0; background: #f0fdf4; color: #166534; border-radius: 8px; }}
    @media print {{ body {{ padding: 0; background: #fff; }} .container {{ border: none; padding: 16px; }} }}
  </style>
</head>
<body>
  <div class="container">
    <header>
      <div>
        <h1>CloudGuard Audit Report</h1>
        <p class="subtitle">{esc(audit.name)}</p>
      </div>
      <div style="text-align:right;font-size:12px;color:#475569;">
        <div><strong>Scan ID:</strong> <code>{esc(audit.id)}</code></div>
        <div><strong>Generated:</strong> {esc(generated)}</div>
      </div>
    </header>

    <div class="meta-grid">
      <div><strong>Provider:</strong> {esc(audit.provider.upper())}</div>
      <div><strong>Account / Scope:</strong> {esc(audit.account_id)}</div>
      <div><strong>Source Type:</strong> {esc(audit.source_type)}</div>
      <div><strong>Source File:</strong> {esc(audit.source_filename or 'N/A')}</div>
      <div><strong>Resources Scanned:</strong> {audit.resources_evaluated} / {audit.resources_received}</div>
      <div><strong>Rules Evaluated:</strong> {audit.rules_evaluated}</div>
      <div><strong>Completed At:</strong> {esc(audit.completed_at.isoformat())}</div>
      <div><strong>Rule Outcomes:</strong> {audit.findings_count} findings, {audit.no_finding_count} pass, {audit.not_evaluated_count} not evaluated</div>
    </div>

    <div class="kpis">
      <div class="kpi"><span class="num" style="color:#9f1239;">{sev.get('CRITICAL', 0)}</span><span class="lbl">Critical</span></div>
      <div class="kpi"><span class="num" style="color:#9a3412;">{sev.get('HIGH', 0)}</span><span class="lbl">High</span></div>
      <div class="kpi"><span class="num" style="color:#854d0e;">{sev.get('MEDIUM', 0)}</span><span class="lbl">Medium</span></div>
      <div class="kpi"><span class="num" style="color:#075985;">{sev.get('LOW', 0)}</span><span class="lbl">Low</span></div>
      <div class="kpi"><span class="num" style="color:#334155;">{sev.get('INFO', 0)}</span><span class="lbl">Info</span></div>
    </div>

    <section>
      <h2>Findings ({audit.findings_count})</h2>
      {findings_section}
    </section>

    {notes_html}

    <div class="disclaimer">
      <strong>Limitations &amp; Disclaimer:</strong> {esc(SECURITY_DISCLAIMER)}
    </div>
  </div>
</body>
</html>
"""
    return doc.encode("utf-8")
