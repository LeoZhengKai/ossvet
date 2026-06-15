"""Semgrep wrapper. Runs pinned rulesets (`p/default`, `p/supply-chain`)."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ossvet.config import INSTALL_HINTS
from ossvet.models import Finding, ScannerResult, Severity
from ossvet.scanners.base import BaseScanner, safe_run_subprocess


class SemgrepScanner(BaseScanner):
    name = "semgrep"
    required_tool = "semgrep"

    def run(self, repo_path: Path, **kwargs: object) -> ScannerResult:
        if not self.is_available():
            return self._skipped(f"semgrep not installed. {INSTALL_HINTS['semgrep']}")
        raw_dir = kwargs.get("raw_dir")
        if not isinstance(raw_dir, Path):
            return self._error("raw_dir kwarg missing")

        start = self._now()
        all_findings: list[Finding] = []
        # Pinned rulesets. `auto` is intentionally avoided: it resolves rules
        # over the network and therefore refuses to run under `--metrics=off`
        # ("Cannot create auto config when metrics are off"). Pinned configs
        # work offline-of-telemetry and are reproducible.
        configs = ["p/default", "p/supply-chain"]

        merged: dict[str, Any] = {"results": []}
        errors: list[str] = []
        ran_any = False
        for cfg in configs:
            res = safe_run_subprocess(
                [
                    "semgrep",
                    "--config", cfg,
                    "--json",
                    "--quiet",
                    "--metrics=off",
                    "--timeout", str(max(5, self.timeout - 5)),
                    "--", str(repo_path),
                ],
                timeout=self.timeout,
            )
            # No single config is fatal — we only fail if *every* config fails,
            # so one broken ruleset can't suppress the whole scanner.
            if res.error:
                errors.append(f"{cfg}: {res.error}")
                continue
            if res.returncode not in (0, 1):
                errors.append(f"{cfg}: exited {res.returncode}: {res.stderr.strip()[:120]}")
                continue
            try:
                data = json.loads(res.stdout) if res.stdout.strip() else {}
            except json.JSONDecodeError:
                errors.append(f"{cfg}: unparseable JSON output")
                continue
            ran_any = True
            results = data.get("results") if isinstance(data, dict) else None
            if isinstance(results, list):
                merged["results"].extend(results)

        if not ran_any:
            return self._error(
                f"semgrep failed: {'; '.join(errors)[:200]}",
                duration=self._now() - start,
            )

        raw_path = raw_dir / "semgrep.json"
        try:
            raw_path.write_text(json.dumps(merged, indent=2), encoding="utf-8")
        except OSError:
            pass

        for r in merged["results"]:
            if not isinstance(r, dict):
                continue
            extra = r.get("extra") or {}
            sev_raw = (extra.get("severity") or "").upper()
            if sev_raw not in {"ERROR", "WARNING"}:
                continue
            category = "semgrep_error" if sev_raw == "ERROR" else "semgrep_warning"
            severity = Severity.HIGH if sev_raw == "ERROR" else Severity.MEDIUM
            file_path = r.get("path") or "<unknown>"
            try:
                file_path = str(Path(file_path).relative_to(repo_path))
            except ValueError:
                pass
            line = (r.get("start") or {}).get("line") if isinstance(r.get("start"), dict) else None
            all_findings.append(
                Finding(
                    scanner=self.name,
                    category=category,
                    severity=severity,
                    title=f"semgrep: {r.get('check_id', 'rule')}",
                    description=(extra.get("message") or "")[:500],
                    file_path=str(file_path),
                    line_number=int(line) if isinstance(line, int) else None,
                    rule_id=r.get("check_id"),
                )
            )

        return self._ok(all_findings, duration=self._now() - start, raw_output_path=str(raw_path))
