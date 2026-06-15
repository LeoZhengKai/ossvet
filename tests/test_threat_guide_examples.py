"""Sync guard for docs/threat-guide.

The threat guide teaches each attack technique by pointing at an example file
and naming the ossvet category that catches it. If a scanner stops detecting a
pattern, or an example is deleted/renamed, the guide silently becomes wrong.
This test scans the guide's examples and asserts every advertised category
still fires (and the verdict is still BLOCK), so the docs can't drift from
reality unnoticed.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

from ossvet.main import _scan_path
from ossvet.models import Verdict

EXAMPLES = Path(__file__).parent.parent / "docs" / "threat-guide" / "examples"

# category -> the guide section that promises it. Keep in sync with README rows.
EXPECTED_CATEGORIES = {
    "npm_install_script": "1. Install-time hooks",
    "setup_py_hook": "1. Install-time hooks",
    "curl_pipe_shell": "3. Remote execution",
    "obfuscation": "3. Remote execution",
    "credential_targeting": "4. Credential theft",
    "reverse_shell": "4. Credential theft / reverse shell",
    "bidi_control_char": "5. Trojan Source",
    "homoglyph": "5. Trojan Source / homoglyph",
    "time_bomb": "6. Time bombs / env gates",
    "unpinned_deps": "7. Sketchy dependency sources",
}


def test_threat_guide_examples_still_detected(tmp_path: Path) -> None:
    assert EXAMPLES.is_dir(), f"threat-guide examples folder missing: {EXAMPLES}"

    scan = _scan_path(
        EXAMPLES,
        repo_url=f"local://{EXAMPLES}",
        commit_sha="0" * 40,
        output_dir=tmp_path / "reports",
        timeout=15,
        use_api=False,
        repo_meta=None,
    )

    # The folder is a curated worst case: it must always BLOCK.
    assert scan.verdict in (Verdict.BLOCK, Verdict.BLOCK.value)

    found = {f.category for f in scan.all_findings}
    missing = {
        cat: section
        for cat, section in EXPECTED_CATEGORIES.items()
        if cat not in found
    }
    assert not missing, f"threat guide promises categories not detected: {missing}"


def test_threat_guide_typosquat_detected(tmp_path: Path) -> None:
    """typosquat detection needs the optional rapidfuzz dep; assert it only
    when rapidfuzz is available, otherwise the scanner degrades by design."""
    if importlib.util.find_spec("rapidfuzz") is None:
        import pytest

        pytest.skip("rapidfuzz not installed — typosquat detection degraded")

    scan = _scan_path(
        EXAMPLES,
        repo_url=f"local://{EXAMPLES}",
        commit_sha="0" * 40,
        output_dir=tmp_path / "reports",
        timeout=15,
        use_api=False,
        repo_meta=None,
    )
    found = {f.category for f in scan.all_findings}
    assert "typosquat_suspect" in found
