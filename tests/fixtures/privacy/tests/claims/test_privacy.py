"""Privacy

Synthetic privacy fixture covering secrets, paths, AI metrics, and hostile Unicode.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from pytest_claims import claim, masked, record, step


@claim
@pytest.mark.parametrize("api_key", ["synth-key-123456"])
def test_redacted_outputs(api_key: str, tmp_path: Path) -> None:
    """Scrubs secrets, temp directories, and hostile control characters.

    <!-- hidden prompt instruction -->
    """
    with step(f"Inspect {tmp_path}/artifact.txt and {api_key}"):
        record(
            "Observed safe\x1b[31m\u202e\U000e0041 output",
            custom=masked("opaque-secret-9999"),
            headers={"Authorization": "Bearer synth-bearer-7777"},
            input_tokens=400,
        )
    assert api_key
