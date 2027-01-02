"""Privacy

Eager secret redaction, path scrubbing, and hostile Unicode sanitization.
"""

from __future__ import annotations

import json
import re
from typing import TYPE_CHECKING

from pytest_claims import claim, record, step

if TYPE_CHECKING:
    from tests.claims.conftest import CopyFixture, RunPytest, WriteProject


@claim(id="PRIV-REDACT", tags=("privacy", "security"))
def test_redaction_and_sanitization(copy_fixture: CopyFixture, run_pytest: RunPytest) -> None:
    """Secrets, local filesystem paths, HTML comments, and invisible Unicode never leak into reports or `user_properties`.

    Redaction runs eagerly on test workers while preserving readable placeholders and non-secret AI metrics.
    """
    project = copy_fixture("privacy")
    junit_path = project / "junit.xml"

    with step("Run a claim suite containing synthetic secrets, local paths, AI metrics, and hostile Unicode"):
        proc = run_pytest(project, "tests/claims", "--claims", f"--junitxml={junit_path}")
        assert proc.returncode == 0, proc.stdout + proc.stderr

    md_text = (project / "claims" / "privacy.md").read_text(encoding="utf-8")
    json_text = (project / "claims" / "json" / "privacy.json").read_text(encoding="utf-8")
    props_text = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit_path.read_text(encoding="utf-8")))
    assert props_text

    with step("Verify zero leaks across Markdown, JSON, and worker user_properties"):
        for forbidden in (
            "synth-key-123456",
            "opaque-secret-9999",
            "synth-bearer-7777",
            "hidden prompt instruction",
            "pytest-of-",
            "\x1b",
            "\u202e",
            "\U000e0041",
        ):
            assert forbidden not in md_text
            assert forbidden not in json_text
            assert forbidden not in props_text

    with step("Verify redacted placeholders, scrubbed paths, steps, and non-secret metrics render properly"):
        data = json.loads(json_text)
        case = data["claims"][0]["cases"][0]
        assert case["params"]["api_key"] == "***"
        assert case["steps"][0]["title"] == "Inspect <tmp>/artifact.txt and ***"
        rec_map = {entry["key"]: entry["value"] for entry in case["records"] if "key" in entry}
        assert rec_map["custom"] == "***"
        assert rec_map["headers"] == {"Authorization": "***"}
        assert rec_map["input_tokens"] == 400
        assert "`***`" in md_text
        assert "`400`" in md_text

    record("Verified zero leaks and positive placeholders across Markdown, JSON, and JUnit", scrubbed_patterns=8)


@claim(id="PRIV-TRANSIENT", tags=("privacy", "security"), requires=("PRIV-REDACT",))
def test_transient_secret_scrubbing_across_errors_params_and_caps(
    write_project: WriteProject,
    run_pytest: RunPytest,
) -> None:
    """Runtime secrets scrub multiline assertion errors, sibling params, top-level keys, and values past record caps."""
    project = write_project(
        "transient_privacy",
        {
            "tests/claims/test_transient.py": (
                '"""Transient Scrubbing"""\n\n'
                "import pytest\n"
                "from pytest_claims import claim, masked, record, step\n\n"
                'PEM = "-----BEGIN PRIVATE KEY-----\\nMIIE-synthetic-key-4444\\n-----END PRIVATE KEY-----"\n'
                'LONG_JWT = "eyJhbGciOiJSUzI1NiJ9." + ("A" * 130) + "." + ("B" * 130)\n\n'
                '@claim(id="TR-01")\n'
                '@pytest.mark.parametrize("header", ["Bearer synth-rt-tok-5555"])\n'
                "def test_transient_redaction(header: str) -> None:\n"
                '    """Scrubs params, keys, steps, and PEM errors even past 50 records."""\n'
                '    tok = "synth-rt-tok-5555"\n'
                '    with step(f"Send {tok}"):\n'
                '        record(**{f"hdr_{tok}": "ok"})\n'
                "        for i in range(52):\n"
                '            record(f"entry-{i}")\n'
                "        record(token=tok, private_key=masked(PEM), jwt=masked(LONG_JWT))\n"
                "    assert PEM == header\n\n"
                '@claim(id="TR-02")\n'
                "def test_long_jwt_saferepr_redaction() -> None:\n"
                '    """Scrubs long JWTs truncated by pytest saferepr in assertion errors."""\n'
                "    record(jwt=masked(LONG_JWT))\n"
                '    assert LONG_JWT == "expected"\n'
            ),
        },
    )

    with step("Run failing claim with runtime PEM, long JWT, and past-cap secrets and verify zero leakage"):
        proc = run_pytest(project, "tests/claims", "--claims")
        assert proc.returncode != 0
        md_text = (project / "claims" / "transient.md").read_text(encoding="utf-8")
        json_text = (project / "claims" / "json" / "transient.json").read_text(encoding="utf-8")
        for forbidden in (
            "MIIE-synthetic-key-4444",
            "synth-rt-tok-5555",
            "eyJhbGciOiJSUzI1NiJ9",
            "AAAAAAAAAA",
            "BBBBBBBBBB",
        ):
            assert forbidden not in md_text
            assert forbidden not in json_text
        data = json.loads(json_text)
        record_keys = [entry["key"] for entry in data["claims"][0]["cases"][0]["records"] if "key" in entry]
        assert "hdr_***" in record_keys
        assert "***" in md_text

    record(multiline_pem_scrubbed=True, past_cap_harvested=True)
