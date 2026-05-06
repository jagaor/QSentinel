"""Static source-code scanner."""

from pathlib import Path
from typing import Iterable

from qsentinel.analyzer.nist_mapper import map_algorithm
from qsentinel.models import Finding, FindingKind, ScanReport, Severity
from qsentinel.scanner.patterns import (EXT_LANG, PATTERNS, SKIP_DIRS,
                                         refine_algorithm)

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MB cap to skip generated/blob files


def _iter_files(root: Path) -> Iterable[Path]:
    for p in root.rglob("*"):
        if not p.is_file():
            continue
        if any(part in SKIP_DIRS for part in p.parts):
            continue
        if p.suffix.lower() not in EXT_LANG:
            continue
        try:
            if p.stat().st_size > MAX_FILE_BYTES:
                continue
        except OSError:
            continue
        yield p


def scan_path(root: str | Path) -> ScanReport:
    root = Path(root).resolve()
    report = ScanReport(target=str(root))

    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")

    if root.is_file():
        files = [root] if root.suffix.lower() in EXT_LANG else []
    else:
        files = list(_iter_files(root))

    for path in files:
        report.files_scanned += 1
        try:
            text = path.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue

        lang = EXT_LANG.get(path.suffix.lower())
        for regex, algo, pat_lang, ks_extractor in PATTERNS:
            if pat_lang != lang:
                continue
            for m in regex.finditer(text):
                line_no = text.count("\n", 0, m.start()) + 1
                snippet = _line_at(text, line_no).strip()[:240]
                key_size = ks_extractor(m) if ks_extractor else None
                refined = refine_algorithm(algo, m)
                if refined == "RSA_KEYSIZE_HINT":
                    # informational only, do not emit
                    continue

                algo_label = (
                    f"{refined}-{key_size}" if key_size and refined.startswith("RSA")
                    else refined
                )
                info = map_algorithm(refined, key_size)
                finding = Finding(
                    kind=FindingKind.CODE,
                    severity=info["severity"],
                    algorithm=algo_label,
                    location=f"{path}:{line_no}",
                    snippet=snippet,
                    language=lang,
                    key_size=key_size,
                    pqc_replacement=info["pqc"],
                    migration_notes=info["notes"],
                    references=info["refs"],
                    cwe=info["cwe"],
                )
                report.findings.append(finding)

    report.findings = _dedupe(report.findings)
    return report


def _line_at(text: str, line_no: int) -> str:
    lines = text.splitlines()
    if 1 <= line_no <= len(lines):
        return lines[line_no - 1]
    return ""


def _dedupe(findings: list[Finding]) -> list[Finding]:
    seen: set[tuple] = set()
    out: list[Finding] = []
    for f in findings:
        key = (f.location, f.algorithm)
        if key in seen:
            continue
        seen.add(key)
        out.append(f)
    # severity ordering (CRITICAL first)
    order = {Severity.CRITICAL: 0, Severity.HIGH: 1, Severity.MEDIUM: 2,
             Severity.LOW: 3, Severity.INFO: 4}
    out.sort(key=lambda f: (order[f.severity], f.location))
    return out
