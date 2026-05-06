"""Quick smoke test — run from project root."""
from qsentinel.scanner import code_scanner
from qsentinel.reporter import markdown_report

r = code_scanner.scan_path("examples")
print(f"files scanned: {r.files_scanned}")
print(f"findings:      {len(r.findings)}")
print(f"summary:       {r.by_severity()}")
print()
for f in r.findings[:15]:
    print(f"  [{f.severity.value:8s}] {f.algorithm:20s}  {f.location}")
print()
print("=== markdown report (first 50 lines) ===")
md = markdown_report.render(r)
for line in md.splitlines()[:50]:
    print(line)
