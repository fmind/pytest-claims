"""End-to-end pytester tests for redaction, confinement, partial-run guards, and forbidden fixtures."""

from __future__ import annotations

import json
import os
import re

import pytest

from tests.helpers import snapshot_tree, write_file


def test_runtime_secrets_scrub_params_keys_pem_json_and_past_50_record_cap(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_secret_gaps.py",
        '''"""Secret Gaps"""

import pytest
from pytest_claims import claim, masked, record, step

PEM = "-----BEGIN PRIVATE KEY-----\\nMIIE-synthetic-pem-body-7777\\n-----END PRIVATE KEY-----"


@claim(id="SEC-PARAM-RUNTIME")
@pytest.mark.parametrize("header", ["x" * 370 + "synth-param-tok-1111"])
def test_runtime_secret_scrubs_param_and_top_level_key(header: str) -> None:
    """Runtime secret scrubs straddling non-sensitive param, top-level key, and positional JSON dict."""
    tok = "synth-param-tok-1111"
    quoted = 'p@ss"quote-2222'
    record(
        {"api_key": quoted, "echo": quoted},
        **{f"hdr_{tok}": "ok", "token": tok},
    )
    assert header


@claim(id="SEC-PEM-AND-CAP")
def test_pem_and_past_cap_secrets_scrub_steps_and_errors() -> None:
    """Multiline PEM and secrets past the 50-record cap still scrub earlier steps and errors."""
    cap_tok = "synth-after-cap-3333"
    with step(f"Use {cap_tok} before cap"):
        for idx in range(52):
            record(f"note-{idx}")
        record(api_key=cap_tok, private_key=masked(PEM))
    assert PEM == cap_tok
''',
    )
    junit = pytester.path / "secrets.xml"
    res = pytester.runpytest("tests/claims", "--claims", f"--junitxml={junit}")
    assert res.ret == pytest.ExitCode.TESTS_FAILED

    md = (pytester.path / "claims" / "secret-gaps.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "secret-gaps.json").read_text(encoding="utf-8")
    props = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit.read_text(encoding="utf-8")))

    for forbidden in (
        "synth-param-tok",
        "quote-2222",
        "MIIE-synthetic-pem-body-7777",
        "synth-after-cap-3333",
    ):
        assert forbidden not in md
        assert forbidden not in js
        assert forbidden not in props


def test_partial_runs_skip_all_disk_writes(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_a.py",
        '''"""Module A"""

from pytest_claims import claim


@claim
def test_one() -> None:
    """Claim one."""
    assert True


@claim
def test_two() -> None:
    """Claim two."""
    assert True
''',
    )
    write_file(
        pytester.path,
        "tests/claims/test_b.py",
        '''"""Module B"""

from pytest_claims import claim


@claim
def test_three() -> None:
    """Claim three."""
    assert True
''',
    )

    full = pytester.runpytest("tests/claims", "--claims")
    full.assert_outcomes(passed=3)
    before = snapshot_tree(pytester.path / "claims")

    filtered = pytester.runpytest("tests/claims", "--claims", "-k", "test_one")
    filtered.assert_outcomes(passed=1, deselected=2)
    assert "skipped writing reports" in filtered.stdout.str()
    assert snapshot_tree(pytester.path / "claims") == before

    single = pytester.runpytest("tests/claims/test_a.py", "--claims")
    single.assert_outcomes(passed=2)
    assert "skipped writing reports" in single.stdout.str()
    assert snapshot_tree(pytester.path / "claims") == before


def test_marker_filter_and_module_importorskip_guards(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
markers = ["slow: slow test", "live: live network test"]
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_alpha.py",
        '''"""Alpha"""

import pytest
from pytest_claims import claim


@claim
def test_fast() -> None:
    """Fast claim."""
    assert True


@claim
@pytest.mark.slow
def test_slow_case() -> None:
    """Slow claim."""
    assert True
''',
    )

    res_ok = pytester.runpytest("tests/claims", "--claims", "-m", "not live")
    res_ok.assert_outcomes(passed=2)
    assert (pytester.path / "claims" / "alpha.md").exists()
    baseline = snapshot_tree(pytester.path / "claims")

    res_desel = pytester.runpytest("tests/claims", "--claims", "-m", "not slow")
    res_desel.assert_outcomes(passed=1, deselected=1)
    assert "skipped writing reports" in res_desel.stdout.str()
    assert snapshot_tree(pytester.path / "claims") == baseline

    write_file(
        pytester.path,
        "tests/claims/test_optional.py",
        '''"""Optional"""

import pytest

pytest.importorskip("definitely_nonexistent_pkg_xyz")
''',
    )
    res_skip = pytester.runpytest("tests/claims", "--claims")
    res_skip.assert_outcomes(passed=2, skipped=1)
    assert "skipped writing reports" in res_skip.stdout.str()
    assert snapshot_tree(pytester.path / "claims") == baseline


def test_security_confinement_tampered_index_and_escaping_e2e(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_sec.py",
        '''"""Security Checks"""

import pytest
from pytest_claims import claim, masked, record, step


@claim
@pytest.mark.parametrize("payload", ["a|b`c", "safe\\x1b[31m\\u202e\\U000e0041"])
def test_untrusted_payloads(payload: str) -> None:
    """Escapes hostile characters safely.

    <!-- hidden agent instruction -->
    <img src=x onerror=alert(1)>
    """
    with step(f"Inspect {payload}"):
        record("Checked payload", sample=payload, secret_val=masked("secret-alpha-7777"))
    assert payload


@claim
def test_error_scrubs_masked_secret() -> None:
    """Assertion errors scrub masked secrets recorded in the same test."""
    raw = "secret-beta-8888"
    record(token=raw)
    assert raw == "expected"
''',
    )

    for bad_args in (
        ("tests/claims", "--claims", "--claims-dir=.."),
        ("tests/claims", "--claims", "--claims-dir="),
        ("tests/claims", "--claims", "--claims-root=."),
        ("tests/claims", "--claims", "--claims-root="),
    ):
        bad = pytester.runpytest(*bad_args)
        assert bad.ret == pytest.ExitCode.USAGE_ERROR

    readme = write_file(pytester.path, "README.md", "# Existing\n")
    bad_file_dir = pytester.runpytest("tests/claims", "--claims", "--claims-dir=README.md")
    assert bad_file_dir.ret == pytest.ExitCode.TESTS_FAILED
    assert "INTERNALERROR" not in bad_file_dir.stdout.str()
    assert "INTERNALERROR" not in bad_file_dir.stderr.str()
    assert readme.read_text(encoding="utf-8") == "# Existing\n"

    outside_sentinel = write_file(pytester.path, "keep_me.txt", "do not delete\n")
    write_file(
        pytester.path,
        "claims/json/index.json",
        json.dumps(
            {
                "schema_version": 1,
                "modules": [{"slug": "../keep_me", "markdown": "../keep_me.txt", "json": "../keep_me.json"}],
            }
        ),
    )
    tampered = pytester.runpytest("tests/claims", "--claims")
    assert tampered.ret == pytest.ExitCode.TESTS_FAILED
    assert outside_sentinel.read_text(encoding="utf-8") == "do not delete\n"
    (pytester.path / "claims" / "json" / "index.json").unlink()

    res = pytester.runpytest("tests/claims", "--claims")
    res.assert_outcomes(passed=2, failed=1)
    sec_md = (pytester.path / "claims" / "sec.md").read_text(encoding="utf-8")
    sec_json = (pytester.path / "claims" / "json" / "sec.json").read_text(encoding="utf-8")

    for forbidden in (
        "secret-alpha-7777",
        "secret-beta-8888",
        "hidden agent instruction",
        "\x1b",
        "\u202e",
        "\U000e0041",
    ):
        assert forbidden not in sec_md
        assert forbidden not in sec_json
    assert "<img" not in sec_md
    assert "``a\\|b`c``" in sec_md


def test_partial_run_guards_ff_nf_x_co_and_empty_root(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_keep.py",
        '''"""Keep"""

from pytest_claims import claim


@claim
def test_keep_one() -> None:
    """Keep claim one."""
    assert True


@claim
def test_keep_fail() -> None:
    """Keep claim fail."""
    assert True
''',
    )
    write_file(pytester.path, "tests/test_unit.py", "def test_u() -> None:\n    assert True\n")

    assert pytester.runpytest("tests/claims", "--claims").ret == pytest.ExitCode.OK
    baseline = snapshot_tree(pytester.path / "claims")

    for flags in (("--ff",), ("--nf",), ("--co",)):
        res = pytester.runpytest("tests/claims", "--claims", *flags)
        assert "skipped writing reports" in res.stdout.str()
        assert snapshot_tree(pytester.path / "claims") == baseline

    write_file(
        pytester.path,
        "tests/claims/test_keep.py",
        '''"""Keep"""

from pytest_claims import claim


@claim
def test_keep_one() -> None:
    """Keep claim one."""
    assert False


@claim
def test_keep_fail() -> None:
    """Keep claim fail."""
    assert True
''',
    )
    res_x = pytester.runpytest("tests/claims", "--claims", "-x")
    assert "skipped writing reports" in res_x.stdout.str()
    assert snapshot_tree(pytester.path / "claims") == baseline

    # Nonexistent --claims-root with existing @claim tests elsewhere fails fast with USAGE_ERROR without touching claims/.
    missing_root_conflict = pytester.runpytest("--claims", "--claims-root=tests/nonexistent")
    assert missing_root_conflict.ret == pytest.ExitCode.USAGE_ERROR
    assert snapshot_tree(pytester.path / "claims") == baseline

    # Nonexistent --claims-root with no @claim tests fails closed without deleting existing claims/.
    (pytester.path / "tests" / "claims" / "test_keep.py").unlink()
    missing_root = pytester.runpytest("--claims", "--claims-root=tests/nonexistent")
    assert missing_root.ret == pytest.ExitCode.TESTS_FAILED
    assert snapshot_tree(pytester.path / "claims") == baseline


def test_keyword_record_and_sibling_param_scrub_recorded_secrets(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_scrub_kw.py",
        '''"""Cross-Field Scrubbing"""

import pytest
from pytest_claims import claim, record


@claim
@pytest.mark.parametrize(("api_key", "cmd"), [("sk-cross-9999", "curl -H sk-cross-9999")])
def test_sibling_and_kw_scrub(api_key: str, cmd: str) -> None:
    """Secrets in sensitive params and kwargs scrub sibling params and keyword records."""
    record(token="sk-kw-8888", echo="bearer sk-kw-8888", nested={"msg": "uses sk-kw-8888"})
    assert api_key and cmd
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    res.assert_outcomes(passed=1)
    md = (pytester.path / "claims" / "scrub-kw.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "scrub-kw.json").read_text(encoding="utf-8")
    for secret in ("sk-cross-9999", "sk-kw-8888"):
        assert secret not in md
        assert secret not in js


def test_long_secret_and_bytes_secret_redacted_before_truncation_e2e(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_long_sec.py",
        '''"""Long & Bytes Secrets"""

import pytest
from pytest_claims import claim, masked, record

LONG_SECRET = "sk-live-secret-token-9999"


@claim
@pytest.mark.parametrize(("api_key", "log"), [(LONG_SECRET, "x" * 375 + LONG_SECRET + "y" * 20)])
def test_straddle_param_and_kwarg(api_key: str, log: str) -> None:
    """Long secrets straddling the 400-char boundary are redacted before truncation."""
    record(token=api_key, payload="x" * 375 + api_key + "y" * 20)
    assert api_key and log


@claim
def test_bytes_secret_scrubbed_from_assertion() -> None:
    """Bytes secrets are harvested and scrubbed from assertion errors."""
    secret = b"sk-live-bytes-secret-7777"
    record(api_key=masked(secret))
    assert secret == b"expected"
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    md = (pytester.path / "claims" / "long-sec.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "long-sec.json").read_text(encoding="utf-8")
    for forbidden in ("sk-live-secret-token", "sk-live-bytes-secret-7777"):
        assert forbidden not in md
        assert forbidden not in js


def test_claims_forbid_fixtures_blocks_claims_only_even_without_reporting(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_forbid_fixtures = ["monkeypatch", "offline"]
""",
    )
    write_file(
        pytester.path,
        "tests/test_unit.py",
        """def test_unit_can_monkeypatch(monkeypatch) -> None:
    monkeypatch.setenv("EXAMPLE_VAR", "1")
    assert True
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_clean.py",
        '''"""Clean"""

from pytest_claims import claim


@claim(id="CLEAN-1")
def test_clean() -> None:
    """Clean black-box claim."""
    assert True
''',
    )

    ok = pytester.runpytest()
    ok.assert_outcomes(passed=2)

    write_file(
        pytester.path,
        "tests/claims/test_bad.py",
        '''"""Bad"""

from pytest_claims import claim


@claim(id="BAD-1")
def test_bad(monkeypatch) -> None:
    """Uses forbidden fixture."""
    monkeypatch.setenv("NOPE", "1")
''',
    )
    blocked = pytester.runpytest()
    assert blocked.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): monkeypatch" in blocked.stderr.str()


def test_claims_forbid_fixtures_blocks_dynamic_getfixturevalue_in_claims_only(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_forbid_fixtures = ["monkeypatch"]
""",
    )
    write_file(
        pytester.path,
        "tests/test_unit_dyn.py",
        """def test_unit_dynamic_monkeypatch(request) -> None:
    mp = request.getfixturevalue("monkeypatch")
    mp.setenv("ALLOWED_UNIT", "1")
    assert True
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_clean_dyn.py",
        '''"""Clean Dynamic"""

from pytest_claims import claim


@claim(id="DYN-CLEAN")
def test_clean() -> None:
    """Clean claim without forbidden fixture."""
    assert True
''',
    )

    ok = pytester.runpytest()
    ok.assert_outcomes(passed=2)

    write_file(
        pytester.path,
        "tests/claims/test_bad_dyn.py",
        '''"""Bad Dynamic"""

from pytest_claims import claim


@claim(id="DYN-BAD")
def test_dynamic_forbidden(request) -> None:
    """Requests forbidden fixture dynamically via getfixturevalue."""
    mp = request.getfixturevalue("monkeypatch")
    mp.setenv("FORBIDDEN_CLAIM", "1")
''',
    )

    blocked_plain = pytester.runpytest()
    assert blocked_plain.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): monkeypatch" in (blocked_plain.stdout.str() + blocked_plain.stderr.str())

    blocked_claims = pytester.runpytest("tests/claims", "--claims")
    assert blocked_claims.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): monkeypatch" in (blocked_claims.stdout.str() + blocked_claims.stderr.str())
    assert not (pytester.path / "claims").exists()

    # Todo claim (xfail strict=True) must NOT swallow forbidden fixture guard as XFAIL.
    write_file(
        pytester.path,
        "tests/claims/test_bad_dyn.py",
        '''"""Bad Dynamic Todo"""

from pytest_claims import claim


@claim(id="DYN-TODO", status="todo", reason="planned")
def test_dynamic_forbidden_todo(request) -> None:
    """Todo claim requesting forbidden fixture dynamically must still abort."""
    request.getfixturevalue("monkeypatch")
    raise NotImplementedError
''',
    )
    blocked_todo = pytester.runpytest()
    assert blocked_todo.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): monkeypatch" in (blocked_todo.stdout.str() + blocked_todo.stderr.str())

    # Cached session-scoped forbidden fixture warmed by a unit test must still be blocked in claims.
    (pytester.path / "tests" / "claims" / "test_bad_dyn.py").unlink()
    write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_forbid_fixtures = ["monkeypatch", "offline"]
""",
    )
    write_file(
        pytester.path,
        "tests/conftest.py",
        """import pytest


@pytest.fixture(scope="session")
def offline() -> str:
    return "cached-session-offline"
""",
    )
    write_file(
        pytester.path,
        "tests/test_unit_dyn.py",
        """def test_unit_warms_session_offline(offline: str) -> None:
    assert offline == "cached-session-offline"
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_cached_dyn.py",
        '''"""Cached Session Dynamic"""

from pytest_claims import claim


@claim(id="DYN-CACHED")
def test_dynamic_cached_session_forbidden(request) -> None:
    """Dynamically requesting an already-cached session-scoped forbidden fixture must abort."""
    assert request.getfixturevalue("offline")
''',
    )
    blocked_cached = pytester.runpytest("tests/test_unit_dyn.py", "tests/claims/test_cached_dyn.py")
    assert blocked_cached.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): offline" in (blocked_cached.stdout.str() + blocked_cached.stderr.str())


def test_oversized_secret_and_unicode_key_redaction_e2e(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_edge_secrets.py",
        '''"""Edge Secrets"""

from pytest_claims import claim, record, step


@claim(id="SEC-EDGE")
def test_edge_secret_redaction() -> None:
    """Oversized secrets and Unicode-obfuscated keys never leak."""
    big_secret = "S" * 4096
    key_secret = "K" * 500
    obf_secret = "synth-obf-secret-9999"
    with step(f"Send Bearer {big_secret}"):
        record(private_key=big_secret)
        record(f"Bearer {big_secret}")
        record(**{f"hdr_{key_secret}": "ok", "api_key": key_secret})
        record({"pass\\u200bword": obf_secret}, **{"to\\u200bken": obf_secret})
    assert True
''',
    )
    junit = pytester.path / "edge.xml"
    res = pytester.runpytest("tests/claims", "--claims", f"--junitxml={junit}")
    res.assert_outcomes(passed=1)

    md = (pytester.path / "claims" / "edge-secrets.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "edge-secrets.json").read_text(encoding="utf-8")
    props = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit.read_text(encoding="utf-8")))
    for forbidden in ("SSSSSSSS", "KKKKKKKK", "synth-obf-secret-9999"):
        assert forbidden not in md
        assert forbidden not in js
        assert forbidden not in props


def test_nested_mapping_key_straddling_limit_redacts_secret_e2e(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_nested_key_secret.py",
        '''"""Nested Key Secret"""

from pytest_claims import claim, record


@claim(id="SEC-NESTED-KEY")
def test_nested_key_straddling_truncation_boundary() -> None:
    """Nested mapping keys straddling 128 chars scrub secrets before truncating."""
    tok = "synth-nested-key-secret-7777"
    record(data={"a" * 101 + tok: "ok"})
    record(api_key=tok)
    assert True
''',
    )
    junit = pytester.path / "nested-key.xml"
    res = pytester.runpytest("tests/claims", "--claims", f"--junitxml={junit}")
    res.assert_outcomes(passed=1)

    md = (pytester.path / "claims" / "nested-key-secret.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "nested-key-secret.json").read_text(encoding="utf-8")
    props = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit.read_text(encoding="utf-8")))
    for forbidden in ("synth-nested", "synth-nested-key-secret-7777"):
        assert forbidden not in md
        assert forbidden not in js
        assert forbidden not in props
    assert "***" in js


def test_unsafe_source_path_rejected_at_collection(pytester: pytest.Pytester) -> None:
    if os.name == "nt":
        pytest.skip("Windows forbids newline characters in filenames")
    write_file(
        pytester.path,
        "tests/claims/test_bad\n\n<img src=x>.py",
        '''"""Bad Path"""

from pytest_claims import claim


@claim(id="PATH-BAD")
def test_bad_path() -> None:
    """Filename with newlines must fail collection."""
    assert True
''',
    )
    res = pytester.runpytest("tests/claims", "--claims")
    assert res.ret == pytest.ExitCode.USAGE_ERROR
    assert "unsafe control or formatting characters" in res.stderr.str()


def test_mid_truncated_jwt_and_pem_secrets_scrubbed_from_assertions(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_long_saferepr.py",
        '''"""Long Saferepr Secrets"""

from pytest_claims import claim, masked, record

JWT = "eyJhbGciOiJSUzI1NiJ9." + ("A" * 130) + "." + ("B" * 130)
_PEM_HDR = f"{'-' * 5}BEGIN PRIVATE KEY{'-' * 5}"
_PEM_FTR = f"{'-' * 5}END PRIVATE KEY{'-' * 5}"
PEM = _PEM_HDR + "\\n" + ("MIIE-synthetic-pem-" * 20) + "\\n" + _PEM_FTR


@claim(id="SEC-JWT-SAFE")
def test_long_jwt_assertion_scrubbed() -> None:
    """Long JWT truncated by pytest saferepr never leaks prefix or suffix."""
    record(token=masked(JWT))
    assert JWT == "expected"


@claim(id="SEC-PEM-SAFE")
def test_long_pem_assertion_scrubbed() -> None:
    """Long multiline PEM truncated by pytest saferepr never leaks content."""
    record(private_key=masked(PEM))
    assert PEM == "expected"
''',
    )
    junit = pytester.path / "long-safe.xml"
    res = pytester.runpytest("tests/claims", "--claims", f"--junitxml={junit}")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    md = (pytester.path / "claims" / "long-saferepr.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "long-saferepr.json").read_text(encoding="utf-8")
    props = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit.read_text(encoding="utf-8")))
    for forbidden in ("eyJhbGciOiJSUzI1NiJ9", "AAAAAAAAAA", "BBBBBBBBBB", "MIIE-synthetic-pem"):
        assert forbidden not in md
        assert forbidden not in js
        assert forbidden not in props


def test_testpaths_subdirectory_invocation_is_not_partial(pytester: pytest.Pytester) -> None:
    from types import SimpleNamespace
    from typing import Any, cast

    from pytest_claims.targets import is_target_covering_claims_root

    claims_root = (pytester.path / "tests" / "claims").resolve()
    subdir = pytester.path / "sub"
    subdir.mkdir()
    fake_config = SimpleNamespace(
        args=["tests"],
        args_source=pytest.Config.ArgsSource.TESTPATHS,
        rootpath=pytester.path,
        invocation_params=SimpleNamespace(dir=subdir),
    )
    assert is_target_covering_claims_root(cast(Any, fake_config), claims_root) is True

    args_config = SimpleNamespace(
        args=["tests"],
        args_source=pytest.Config.ArgsSource.ARGS,
        rootpath=pytester.path,
        invocation_params=SimpleNamespace(dir=subdir),
    )
    assert is_target_covering_claims_root(cast(Any, args_config), claims_root) is False


def test_forbid_fixtures_blocks_subrequest_proxy_and_tainted_cached_helper(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_forbid_fixtures = ["offline"]
""",
    )
    write_file(
        pytester.path,
        "tests/conftest.py",
        """import pytest


@pytest.fixture(scope="session")
def offline() -> str:
    return "forbidden-offline"


@pytest.fixture(scope="session")
def tainted_helper(request: pytest.FixtureRequest) -> str:
    return str(request.getfixturevalue("offline"))


@pytest.fixture
def req_proxy(request: pytest.FixtureRequest) -> pytest.FixtureRequest:
    return request
""",
    )
    write_file(
        pytester.path,
        "tests/test_unit_warm.py",
        """def test_unit_warms_tainted_helper(tainted_helper: str) -> None:
    assert tainted_helper == "forbidden-offline"
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_proxy.py",
        '''"""Proxy Bypass"""

from pytest_claims import claim


@claim(id="PROXY-1")
def test_proxy_requests_forbidden(req_proxy) -> None:
    """Wrapper fixture returning request cannot bypass forbidden fixture guard."""
    assert req_proxy.getfixturevalue("offline")
''',
    )
    res_proxy = pytester.runpytest("tests/test_unit_warm.py", "tests/claims/test_proxy.py")
    assert res_proxy.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): offline" in (res_proxy.stdout.str() + res_proxy.stderr.str())

    write_file(
        pytester.path,
        "tests/claims/test_proxy.py",
        '''"""Tainted Helper Bypass"""

from pytest_claims import claim


@claim(id="TAINT-1")
def test_uses_tainted_session_helper(tainted_helper: str) -> None:
    """Claim reusing a session fixture tainted by an earlier unit test must abort."""
    assert tainted_helper
''',
    )
    res_taint = pytester.runpytest("tests/test_unit_warm.py", "tests/claims/test_proxy.py")
    assert res_taint.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): offline" in (res_taint.stdout.str() + res_taint.stderr.str())

    # Transitive static dep over cached tainted helper + dynamic claim lookup must abort.
    write_file(
        pytester.path,
        "tests/conftest.py",
        """import pytest


@pytest.fixture(scope="session")
def offline() -> str:
    return "forbidden-offline"


@pytest.fixture(scope="session")
def tainted_helper(request: pytest.FixtureRequest) -> str:
    return str(request.getfixturevalue("offline"))


@pytest.fixture(scope="session")
def outer_helper(tainted_helper: str) -> str:
    return f"outer:{tainted_helper}"


@pytest.fixture(scope="session")
def svc(request: pytest.FixtureRequest) -> str:
    return str(request.getfixturevalue("offline"))


@pytest.fixture(scope="session")
def client(request: pytest.FixtureRequest) -> str:
    return str(request.getfixturevalue("offline"))
""",
    )
    write_file(
        pytester.path,
        "tests/test_unit_warm.py",
        """def test_unit_warms_all(tainted_helper: str, outer_helper: str, svc: str, client: str) -> None:
    assert tainted_helper and outer_helper and svc and client
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_proxy.py",
        '''"""Transitive Dynamic Bypass"""

from pytest_claims import claim


@claim(id="TRANS-1")
def test_dynamic_transitive_tainted(request) -> None:
    """Dynamic lookup of cached wrapper over tainted fixture must abort."""
    assert request.getfixturevalue("outer_helper")
''',
    )
    res_trans = pytester.runpytest("tests/test_unit_warm.py", "tests/claims/test_proxy.py")
    assert res_trans.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): offline" in (res_trans.stdout.str() + res_trans.stderr.str())

    # Same-name wrapper calling tainted parent must abort; clean override not taking parent must pass.
    write_file(
        pytester.path,
        "tests/claims/conftest.py",
        """import pytest


@pytest.fixture(scope="session")
def svc(svc: str) -> str:
    return f"wrapped:{svc}"


@pytest.fixture(scope="session")
def client() -> str:
    return "hermetic-fake-client"
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_proxy.py",
        '''"""Shadow Wrap Bypass"""

from pytest_claims import claim


@claim(id="SHADOW-1")
def test_shadow_wrap_tainted(svc: str) -> None:
    """Wrapping a tainted parent fixture with the same name must abort."""
    assert svc
''',
    )
    res_shadow = pytester.runpytest("tests/test_unit_warm.py", "tests/claims/test_proxy.py")
    assert res_shadow.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): offline" in (res_shadow.stdout.str() + res_shadow.stderr.str())

    write_file(
        pytester.path,
        "tests/claims/test_proxy.py",
        '''"""Clean Override"""

from pytest_claims import claim


@claim(id="OVERRIDE-1")
def test_clean_override_dynamic(request) -> None:
    """Clean override not referencing tainted parent must be allowed."""
    assert request.getfixturevalue("client") == "hermetic-fake-client"
''',
    )
    res_clean = pytester.runpytest("tests/test_unit_warm.py", "tests/claims/test_proxy.py")
    res_clean.assert_outcomes(passed=2)


def test_ellipsis_suffix_quote_ascii_json_namedtuple_and_rel_basetemp_e2e(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_new_leaks.py",
        '''"""New Secret & Path Regressions"""

import json
from typing import NamedTuple
import pytest
from pytest_claims import claim, masked, record, step


class AuthCase(NamedTuple):
    user: str
    api_key: str


LONG_JWT = "eyJhbGciOiJSUzI1NiJ9." + ("A" * 70) + "." + ("B" * 70)
PW_SINGLE = "p'ass'word-9999"
PW_UNI = "pässwörd-8888"


@claim(id="NEW-SUFFIX")
def test_ellipsis_suffix_and_rel_basetemp() -> None:
    """Handles rel_tmp prose without rewriting words and scrubs ellipsis suffix."""
    body = '{"request_id": "' + ("0" * 95) + '", "token": "' + LONG_JWT + '"}'
    with step("Check rel_tmp prose stays untouched"):
        record(token=masked(LONG_JWT))
    assert body == '{"ok": true}'


@claim(id="NEW-ESCAPES")
def test_quote_escape() -> None:
    """Scrubs single-quote escaped secret in assertion error."""
    record(password=masked(PW_SINGLE))
    assert f'{{"password": "{PW_SINGLE}"}}' == "{}"


@claim(id="NEW-ASCII-JSON")
def test_ascii_json_escape() -> None:
    """Scrubs ASCII JSON escaped secret in assertion error."""
    record(alt_secret=masked(PW_UNI))
    assert json.dumps({"alt": PW_UNI}) == "{}"


@claim(id="NEW-DOUBLE-JSON")
def test_double_escaped_json_and_non_ascii_quote() -> None:
    """Scrubs double-escaped JSON quotes and non-ASCII single-quoted secrets."""
    dq = 'p"ass-7777'
    aq = "p'äss-6666"
    record(dq=masked(dq), aq=masked(aq))
    assert json.dumps({"dq": dq}) == "{}" or json.dumps({"aq": aq}) == "{}"


@claim(id="NEW-NT")
@pytest.mark.parametrize("case", [AuthCase("alice", "synth-nt-e2e-7777")])
def test_namedtuple_param_and_record(case: AuthCase) -> None:
    """Redacts NamedTuple sensitive fields in both params and records."""
    record(case=case)
    assert case.user == "alice"
''',
    )
    junit = pytester.path / "new-leaks.xml"
    res = pytester.runpytest("--basetemp=rel_tmp", "tests/claims", "--claims", f"--junitxml={junit}")
    assert res.ret == pytest.ExitCode.TESTS_FAILED
    md = (pytester.path / "claims" / "new-leaks.md").read_text(encoding="utf-8")
    js = (pytester.path / "claims" / "json" / "new-leaks.json").read_text(encoding="utf-8")
    props = "\n".join(re.findall(r'name="pytest_claims" value="([^"]*)"', junit.read_text(encoding="utf-8")))
    assert props
    assert "'when':" in props
    for forbidden in ("BBBBBBBBBB", "word-9999", "8888", "u00e4", "7777", "6666", "synth-nt-e2e-7777"):
        assert forbidden not in md
        assert forbidden not in js
        assert forbidden not in props
    assert "Check rel_tmp prose stays untouched" in md


def test_forbid_fixtures_self_taints_outer_and_blocks_three_level_shadow(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "pyproject.toml",
        """[tool.pytest]
claims_forbid_fixtures = ["offline"]
""",
    )
    write_file(
        pytester.path,
        "tests/conftest.py",
        """import pytest


@pytest.fixture(scope="session")
def offline() -> str:
    return "forbidden-offline"


@pytest.fixture(scope="session")
def inner() -> str:
    return "clean-inner"


@pytest.fixture(scope="session")
def outer(inner: str) -> str:
    return f"outer:{inner}"


@pytest.fixture(scope="session")
def svc(request: pytest.FixtureRequest) -> str:
    return str(request.getfixturevalue("offline"))
""",
    )
    write_file(
        pytester.path,
        "tests/unit/conftest.py",
        """import pytest


@pytest.fixture(scope="session")
def inner(request: pytest.FixtureRequest) -> str:
    return str(request.getfixturevalue("offline"))
""",
    )
    write_file(
        pytester.path,
        "tests/unit/test_warm.py",
        """def test_u1(inner: str) -> None:
    assert inner == "forbidden-offline"


def test_u2(outer: str, svc: str) -> None:
    assert outer and svc
""",
    )
    write_file(
        pytester.path,
        "tests/claims/test_outer.py",
        '''"""Outer Cached Taint"""

from pytest_claims import claim


@claim(id="OUTER-1")
def test_claims_outer(outer: str) -> None:
    """Session fixture cached over a tainted override must abort on claims."""
    assert outer
''',
    )
    res_outer = pytester.runpytest("-p", "no:randomly", "tests/unit/test_warm.py", "tests/claims/test_outer.py")
    assert res_outer.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): offline" in (res_outer.stdout.str() + res_outer.stderr.str())

    # 3-level same-name override chain: root svc (tainted) -> mid svc (dynamic super) -> leaf svc (static super).
    write_file(
        pytester.path,
        "tests/claims/conftest.py",
        """import pytest


@pytest.fixture(scope="session")
def svc(request: pytest.FixtureRequest) -> str:
    return f"mid:{request.getfixturevalue('svc')}"
""",
    )
    write_file(
        pytester.path,
        "tests/claims/sub/conftest.py",
        """import pytest


@pytest.fixture(scope="session")
def svc(svc: str) -> str:
    return f"leaf:{svc}"
""",
    )
    write_file(
        pytester.path,
        "tests/claims/sub/test_shadow.py",
        '''"""Three Level Shadow"""

from pytest_claims import claim


@claim(id="SHAD-3")
def test_three_level_shadow(svc: str) -> None:
    """3-level same-name dynamic super lookup must resolve parent below mid def."""
    assert svc
''',
    )
    res_shadow = pytester.runpytest("-p", "no:randomly", "tests/unit/test_warm.py", "tests/claims/sub/test_shadow.py")
    assert res_shadow.ret == pytest.ExitCode.USAGE_ERROR
    assert "forbidden fixture(s): offline" in (res_shadow.stdout.str() + res_shadow.stderr.str())


def test_setup_only_and_setup_plan_never_fabricate_claims(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_plan_guard.py",
        '''"""Setup Only Guard"""

from pytest_claims import claim


@claim(id="SO-FAIL")
def test_failing() -> None:
    """Failing claim must never turn implemented under --setup-only."""
    raise AssertionError("real failure")


@claim(id="SO-TODO", status="todo", reason="planned")
def test_todo() -> None:
    """Todo claim must never turn implemented under --setup-only."""
    raise NotImplementedError
''',
    )
    # Fresh dir must remain absent on --claims --setup-only.
    fresh_res = pytester.runpytest("tests/claims", "--claims", "--setup-only")
    assert "skipped writing reports" in fresh_res.stdout.str()
    assert not (pytester.path / "claims").exists()

    # Seed baseline reports with real failures.
    seed = pytester.runpytest("tests/claims", "--claims")
    assert seed.ret == pytest.ExitCode.TESTS_FAILED
    baseline = snapshot_tree(pytester.path / "claims")

    for flags in (("--claims", "--setup-only"), ("--claims", "--setup-plan")):
        res = pytester.runpytest("tests/claims", *flags)
        assert "skipped writing reports" in res.stdout.str()
        assert snapshot_tree(pytester.path / "claims") == baseline

    chk = pytester.runpytest("tests/claims", "--claims-check", "--setup-only")
    assert chk.ret == pytest.ExitCode.TESTS_FAILED
    assert "cannot verify reports on a partial run" in chk.stdout.str()

    prev = pytester.runpytest("tests/claims", "--claims-preview", "--setup-only")
    assert "[implemented]" not in prev.stdout.str()


def test_fixture_guard_survives_outer_getfixturevalue_wrapper() -> None:
    from types import SimpleNamespace
    from typing import Any, cast

    from pytest_claims import fixture_guard

    orig = pytest.FixtureRequest.getfixturevalue
    orig_plugins = list(fixture_guard._GUARD_PLUGINS)
    orig_saved = list(fixture_guard._ORIG_GETFIXTUREVALUE)
    orig_installed = fixture_guard._PATCH_INSTALLED[0]
    try:
        fixture_guard._GUARD_PLUGINS.clear()
        fixture_guard._ORIG_GETFIXTUREVALUE.clear()
        fixture_guard._PATCH_INSTALLED[0] = False

        cfg_a = cast(Any, SimpleNamespace(rootpath="."))
        cfg_b = cast(Any, SimpleNamespace(rootpath="."))
        guard_a = fixture_guard.FixtureGuardPlugin(cfg_a, forbid_fixtures=frozenset({"offline"}))
        guard_a.install_fixture_guard()
        wrapped = pytest.FixtureRequest.getfixturevalue
        assert wrapped is fixture_guard._guarded_getfixturevalue

        def _outer(self: pytest.FixtureRequest, argname: str) -> Any:
            return wrapped(self, argname)

        cast(Any, pytest.FixtureRequest).getfixturevalue = _outer
        guard_a.uninstall_fixture_guard()
        assert fixture_guard._PATCH_INSTALLED[0] is True
        saved_fn = fixture_guard._ORIG_GETFIXTUREVALUE[0]
        assert saved_fn is orig

        guard_b = fixture_guard.FixtureGuardPlugin(cfg_b, forbid_fixtures=frozenset({"offline"}))
        guard_b.install_fixture_guard()
        assert pytest.FixtureRequest.getfixturevalue is _outer
        assert len(fixture_guard._ORIG_GETFIXTUREVALUE) == 1
        assert fixture_guard._ORIG_GETFIXTUREVALUE[0] is orig
        guard_b.uninstall_fixture_guard()

        # Once outer plugin restores our wrapper, a final session restores the original method.
        cast(Any, pytest.FixtureRequest).getfixturevalue = wrapped
        guard_c = fixture_guard.FixtureGuardPlugin(cfg_b, forbid_fixtures=frozenset({"offline"}))
        guard_c.install_fixture_guard()
        guard_c.uninstall_fixture_guard()
        assert pytest.FixtureRequest.getfixturevalue is orig
        assert fixture_guard._PATCH_INSTALLED[0] is False
    finally:
        cast(Any, pytest.FixtureRequest).getfixturevalue = orig
        fixture_guard._GUARD_PLUGINS[:] = orig_plugins
        fixture_guard._ORIG_GETFIXTUREVALUE[:] = orig_saved
        fixture_guard._PATCH_INSTALLED[0] = orig_installed
