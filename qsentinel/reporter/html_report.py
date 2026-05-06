"""Render ScanReport to a self-contained HTML file."""

from datetime import datetime, timezone
from html import escape

from qsentinel.models import ScanReport, Severity

SEV_COLOR = {
    Severity.CRITICAL: "#b91c1c",
    Severity.HIGH:     "#c2410c",
    Severity.MEDIUM:   "#a16207",
    Severity.LOW:      "#15803d",
    Severity.INFO:     "#475569",
}


def render(report: ScanReport) -> str:
    counts = report.by_severity()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    rows = []
    for i, f in enumerate(report.findings, 1):
        refs = "".join(
            f'<li><a href="{escape(r)}" target="_blank" rel="noopener">{escape(r)}</a></li>'
            for r in f.references
        )
        rows.append(f"""
        <tr class="row-{f.severity.value.lower()}">
          <td class="num">{i}</td>
          <td><span class="badge" style="background:{SEV_COLOR[f.severity]}">{f.severity.value}</span></td>
          <td><code>{escape(f.algorithm)}</code></td>
          <td><code class="loc">{escape(f.location)}</code></td>
          <td>{escape(f.pqc_replacement)}</td>
        </tr>
        <tr class="detail">
          <td></td>
          <td colspan="4">
            <div class="detail-box">
              {"<pre>" + escape(f.snippet) + "</pre>" if f.snippet else ""}
              <p><strong>Migration:</strong> {escape(f.migration_notes)}</p>
              {f"<p><strong>CWE:</strong> {escape(f.cwe)}</p>" if f.cwe else ""}
              {f"<ul>{refs}</ul>" if refs else ""}
            </div>
          </td>
        </tr>
        """)

    summary_rows = "".join(
        f'<tr><td><span class="badge" style="background:{SEV_COLOR[s]}">{s.value}</span></td>'
        f'<td>{counts[s.value]}</td></tr>'
        for s in [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO]
    )

    return f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>QSentinel — PQC Migration Report</title>
<style>
* {{ box-sizing: border-box; }}
body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif; max-width: 1100px;
        margin: 2rem auto; padding: 0 1.25rem; color: #1e293b; line-height: 1.55; }}
h1 {{ border-bottom: 3px solid #0f172a; padding-bottom: .5rem; }}
h2 {{ margin-top: 2.5rem; color: #0f172a; }}
.meta {{ color: #475569; font-size: .9rem; }}
table {{ border-collapse: collapse; width: 100%; margin: 1rem 0; }}
th, td {{ padding: .55rem .75rem; text-align: left; vertical-align: top; }}
th {{ background: #f1f5f9; border-bottom: 2px solid #cbd5e1; }}
tr.detail td {{ background: #f8fafc; padding-top: 0; padding-bottom: 1rem; }}
.detail-box {{ font-size: .9rem; }}
.detail-box pre {{ background: #0f172a; color: #f1f5f9; padding: .65rem .85rem;
                   border-radius: 6px; overflow-x: auto; font-size: .82rem; }}
.badge {{ color: #fff; padding: 2px 8px; border-radius: 999px; font-size: .75rem;
          font-weight: 600; letter-spacing: .03em; }}
code {{ font-family: ui-monospace, SFMono-Regular, monospace; font-size: .85rem;
        background: #e2e8f0; padding: 1px 5px; border-radius: 3px; }}
.loc {{ font-size: .78rem; color: #334155; word-break: break-all; }}
.num {{ color: #94a3b8; font-variant-numeric: tabular-nums; }}
.summary {{ display: flex; gap: 2rem; flex-wrap: wrap; align-items: flex-start; }}
.summary > div {{ flex: 1; min-width: 280px; }}
.exec {{ background: #fef3c7; border-left: 4px solid #d97706;
         padding: .9rem 1.1rem; border-radius: 4px; }}
footer {{ margin-top: 3rem; padding-top: 1rem; border-top: 1px solid #cbd5e1;
          color: #64748b; font-size: .85rem; }}
</style>
</head>
<body>
  <h1>QSentinel — PQC Migration Report</h1>
  <p class="meta">
    <strong>Target:</strong> <code>{escape(report.target)}</code> ·
    <strong>Generated:</strong> {now} ·
    <strong>Files:</strong> {report.files_scanned} ·
    <strong>Hosts:</strong> {report.hosts_scanned}
  </p>

  <h2>Summary</h2>
  <div class="summary">
    <div>
      <table>
        <tr><th>Severity</th><th>Count</th></tr>
        {summary_rows}
        <tr><th>Total</th><th>{len(report.findings)}</th></tr>
      </table>
    </div>
    <div class="exec">
      <strong>Executive view.</strong> Classical asymmetric primitives (RSA, ECC, DH, DSA) are
      vulnerable to Shor's algorithm on a sufficiently large quantum computer. NIST has
      finalized ML-KEM (FIPS 203), ML-DSA (FIPS 204), and SLH-DSA (FIPS 205) as the
      post-quantum replacements. "Harvest now, decrypt later" attacks make migration urgent
      for any data with confidentiality lifetime beyond ~2030.
    </div>
  </div>

  <h2>Findings</h2>
  {"<p><em>No quantum-vulnerable primitives detected.</em></p>" if not rows else ""}
  {f'''<table>
    <tr><th>#</th><th>Severity</th><th>Algorithm</th><th>Location</th><th>PQC replacement</th></tr>
    {''.join(rows)}
  </table>''' if rows else ''}

  <h2>Migration Roadmap</h2>
  <ol>
    <li><strong>Inventory</strong> — confirm findings, classify by data lifetime / exposure.</li>
    <li><strong>Pilot hybrid</strong> — TLS: deploy hybrid X25519+ML-KEM-768 in staging first.</li>
    <li><strong>Library upgrade</strong> — OpenSSL 3.5+, BoringSSL PQ branch, or liboqs.</li>
    <li><strong>Code-signing &amp; firmware</strong> — migrate to SLH-DSA or stateful HBS (LMS/XMSS).</li>
    <li><strong>Certificate authority</strong> — coordinate PQC-capable issuance with CAs.</li>
    <li><strong>Crypto-agility</strong> — abstract algorithm choice behind interfaces.</li>
    <li><strong>Compliance</strong> — track CNSA 2.0, BSI TR-02102, ANSSI sector deadlines.</li>
  </ol>

  <footer>
    Generated by QSentinel · Findings must be validated by qualified cryptography reviewers
    before production migration.
  </footer>
</body>
</html>
"""
