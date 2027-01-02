"""Unit and contract tests for `pytest_claims._storage.storage` confinement/validation and `pytest_claims._views.api` bounds."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, cast

import pytest

from pytest_claims._model.models import SCHEMA_VERSION
from pytest_claims._model.wire import ClaimWireMeta, PhasePayload
from pytest_claims._runtime.collector import CallCollector
from pytest_claims._sanitize.text import TRUNCATION_MARKER, PathScrubber
from pytest_claims._storage.fs import confine_subdir
from pytest_claims._storage.storage import (
    INDEX_JSON_REL,
    INDEX_MD_REL,
    MAX_INDEX_JSON_BYTES,
    check_claims_dir,
    format_check_diff,
    has_context_file,
    read_owned_files,
    write_claims_dir,
)
from pytest_claims._views.api import (
    MAX_RECORDS_PER_CASE,
    MAX_STEP_DEPTH,
    MAX_STEPS_PER_CASE,
    bind_collector,
    claim,
    record,
    reset_collector,
    step,
)


def _valid_index_json(modules: list[dict[str, object]], *, markdown: bool = True) -> str:
    payload: dict[str, object] = {
        "schema_version": SCHEMA_VERSION,
        "markdown": markdown,
        "modules": modules,
    }
    return json.dumps(payload, indent=2) + "\n"


def test_has_context_file_rejects_missing_nondir_and_symlinks(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    assert has_context_file(missing) is False

    reg_file = tmp_path / "as_file"
    reg_file.write_text("not a dir", encoding="utf-8")
    assert has_context_file(reg_file) is False

    real_dir = tmp_path / "real_claims"
    real_dir.mkdir()
    assert has_context_file(real_dir) is False

    sym_dir = tmp_path / "sym_claims"
    sym_dir.symlink_to(real_dir)
    assert has_context_file(sym_dir) is False

    outside = tmp_path / "outside.md"
    outside.write_text("# Secret\n", encoding="utf-8")
    (real_dir / "CONTEXT.md").symlink_to(outside)
    assert has_context_file(real_dir) is False

    (real_dir / "CONTEXT.md").unlink()
    (real_dir / "CONTEXT.md").write_text("# Context\n", encoding="utf-8")
    assert has_context_file(real_dir) is True


def test_confine_subdir_rejects_empty_nul_escape_nondir_and_symlinks(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    blocker = root / "blocker"
    blocker.write_text("file", encoding="utf-8")
    outside = tmp_path / "outside"
    outside.mkdir()
    (root / "link").symlink_to(outside)

    for bad in ("", "   ", "a\x00b", ".", "../outside", str(outside), "blocker/sub", "link/sub"):
        with pytest.raises(ValueError, match="--claims-dir"):
            confine_subdir(root, bad, option_name="--claims-dir")

    resolved_inside = confine_subdir(root, root / "nested" / "claims", option_name="--claims-dir")
    assert resolved_inside == (root / "nested" / "claims").resolve()


def test_read_owned_files_rejects_corrupt_oversized_and_tampered_index(tmp_path: Path) -> None:
    claims_dir = tmp_path / "claims"
    json_dir = claims_dir / "json"
    json_dir.mkdir(parents=True)
    index_path = claims_dir / INDEX_JSON_REL

    # Corrupt UTF-8 and JSON.
    index_path.write_bytes(b"\xff\xfe")
    with pytest.raises(RuntimeError, match="Corrupt"):
        read_owned_files(claims_dir)

    index_path.write_text("{bad json", encoding="utf-8")
    with pytest.raises(RuntimeError, match="Corrupt"):
        read_owned_files(claims_dir)

    # Oversized index fails closed.
    index_path.write_bytes(b" " * (MAX_INDEX_JSON_BYTES + 1))
    with pytest.raises(RuntimeError, match="oversized"):
        read_owned_files(claims_dir)

    # Missing/non-int/boolean schema_version, unsupported schema_version, non-list modules.
    for bad_ver in ("1", True):
        index_path.write_text(json.dumps({"schema_version": bad_ver, "modules": []}), encoding="utf-8")
        with pytest.raises(RuntimeError, match="schema_version"):
            read_owned_files(claims_dir)

    index_path.write_text(json.dumps({"schema_version": SCHEMA_VERSION + 99, "modules": []}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="Unsupported schema_version"):
        read_owned_files(claims_dir)

    index_path.write_text(json.dumps({"schema_version": SCHEMA_VERSION, "modules": "bad"}), encoding="utf-8")
    with pytest.raises(RuntimeError, match="Missing modules list"):
        read_owned_files(claims_dir)

    # Invalid markdown flag (missing or non-bool).
    for bad_md in (None, "yes", 1):
        payload: dict[str, object] = {"schema_version": SCHEMA_VERSION, "modules": []}
        if bad_md is not None:
            payload["markdown"] = bad_md
        index_path.write_text(json.dumps(payload), encoding="utf-8")
        with pytest.raises(ValueError, match="markdown"):
            read_owned_files(claims_dir)

    # Invalid module entries, reserved slugs, trailing newline, and tampered file paths.
    bad_modules_cases: list[tuple[list[object], str]] = [
        (["not-a-dict"], "Invalid module entry"),
        ([{"slug": "context"}], "Invalid module slug"),
        ([{"slug": "Bad_Slug"}], "Invalid module slug"),
        ([{"slug": "-lead"}], "Invalid module slug"),
        ([{"slug": "trail-"}], "Invalid module slug"),
        ([{"slug": "a--b"}], "Invalid module slug"),
        ([{"slug": "bad\n"}], "Invalid module slug"),
        ([{"slug": "auth", "markdown": "../evil.md"}], "Tampered markdown entry"),
        ([{"slug": "auth", "json": "json/other.json"}], "Tampered json entry"),
    ]
    for bad_modules, expected_msg in bad_modules_cases:
        index_path.write_text(
            json.dumps({"schema_version": SCHEMA_VERSION, "markdown": True, "modules": bad_modules}),
            encoding="utf-8",
        )
        with pytest.raises(ValueError, match=expected_msg):
            read_owned_files(claims_dir)

    # Symlinked json/index.json must fail closed via O_NOFOLLOW.
    real_index = tmp_path / "real_index.json"
    real_index.write_text(json.dumps({"schema_version": SCHEMA_VERSION, "modules": []}), encoding="utf-8")
    index_path.unlink()
    index_path.symlink_to(real_index)
    with pytest.raises(RuntimeError, match="symlinked"):
        read_owned_files(claims_dir)

    # Symlinked json/ subdir is refused.
    index_path.unlink()
    json_dir.rmdir()
    outside = tmp_path / "outside_json"
    outside.mkdir()
    json_dir.symlink_to(outside)
    with pytest.raises(RuntimeError, match="symlink or non-directory"):
        read_owned_files(claims_dir)


def test_write_and_check_claims_dir_lifecycle_pruning_diffs_and_guards(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    claims_dir = root / "claims"

    initial_files = {
        INDEX_JSON_REL: _valid_index_json([{"slug": "alpha", "markdown": "alpha.md", "json": "json/alpha.json"}]),
        INDEX_MD_REL: "# Claims\n",
        "alpha.md": "# Alpha\n",
        "json/alpha.json": '{"slug": "alpha"}\n',
    }

    # Checking a non-existent dir reports every expected file as missing.
    missing_diffs, diff_text = check_claims_dir(claims_dir, root, initial_files)
    assert missing_diffs == [f"missing: {name}" for name in sorted(initial_files)]
    assert diff_text == ""

    # Write initial files and confirm check passes cleanly.
    write_claims_dir(claims_dir, root, initial_files)
    assert check_claims_dir(claims_dir, root, initial_files) == ([], "")

    beta_files = {
        INDEX_JSON_REL: _valid_index_json([{"slug": "beta", "markdown": "beta.md", "json": "json/beta.json"}]),
        INDEX_MD_REL: "# Claims\n",
        "beta.md": "# Beta\n",
        "json/beta.json": '{"slug": "beta"}\n',
    }
    # Unencodable UTF-8 surrogate must fail BEFORE pruning `alpha.md` or overwriting `json/index.json`.
    bad_files = {
        **beta_files,
        "beta.md": f"# Bad {b'\xff'.decode('utf-8', errors='surrogateescape')}\n",
    }
    with pytest.raises(UnicodeEncodeError):
        write_claims_dir(claims_dir, root, bad_files)
    assert (claims_dir / "alpha.md").exists()
    assert not (claims_dir / "beta.md").exists()

    # Pre-existing unowned file with different content blocks overwrite, while identical content succeeds.
    hand_written = claims_dir / "NOTES.md"
    hand_written.write_text("# Hand written notes\n", encoding="utf-8")
    unowned_target = claims_dir / "beta.md"
    unowned_target.write_text("# Hand-written\n", encoding="utf-8")
    with pytest.raises(RuntimeError, match="pre-existing unowned file"):
        write_claims_dir(claims_dir, root, beta_files)

    unowned_target.write_bytes(b"# Beta\n")
    write_claims_dir(claims_dir, root, beta_files)
    assert not (claims_dir / "alpha.md").exists()
    assert not (claims_dir / "json" / "alpha.json").exists()
    assert hand_written.read_text(encoding="utf-8") == "# Hand written notes\n"

    # CRLF line endings must be detected as byte drift.
    (claims_dir / "beta.md").write_bytes(b"# Beta\r\n")
    crlf_diffs, _ = check_claims_dir(claims_dir, root, beta_files)
    assert "outdated: beta.md" in crlf_diffs

    # Non-UTF-8 drift on disk surfaces as outdated without crashing.
    (claims_dir / "beta.md").write_bytes(b"\xff\xfe")
    diffs, _ = check_claims_dir(claims_dir, root, beta_files)
    assert "outdated: beta.md" in diffs

    # Unsupported schema_version fails closed on both check and write with a reset hint.
    (claims_dir / INDEX_JSON_REL).write_text(
        json.dumps({"schema_version": SCHEMA_VERSION + 1, "modules": []}),
        encoding="utf-8",
    )
    with pytest.raises(RuntimeError, match=r"Unsupported schema_version.*Remove generated files.*--claims"):
        check_claims_dir(claims_dir, root, beta_files)
    with pytest.raises(RuntimeError, match=r"Unsupported schema_version.*Remove generated files.*--claims"):
        write_claims_dir(claims_dir, root, beta_files)

    # Truncated diff formatting respects max_lines.
    big_diff = format_check_diff(
        [("beta.md", "\n".join(f"old-{i}" for i in range(20)), "\n".join(f"new-{i}" for i in range(20)))],
        max_lines=5,
    )
    assert big_diff.endswith("... (diff truncated; rerun with --claims to update)")

    # Existing regular file at claims_dir path is refused.
    file_claims = root / "claims_as_file"
    file_claims.write_text("not a dir", encoding="utf-8")
    with pytest.raises(RuntimeError, match="regular directory"):
        write_claims_dir(file_claims, root, beta_files)
    with pytest.raises(RuntimeError, match="regular directory"):
        check_claims_dir(file_claims, root, beta_files)
    with pytest.raises(ValueError, match="non-directory"):
        write_claims_dir(file_claims / "sub", root, beta_files)

    # Symlink parent is rejected.
    real_dir = root / "real_dir"
    real_dir.mkdir()
    link_dir = root / "link_dir"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        write_claims_dir(link_dir / "sub", root, beta_files)


def test_storage_prune_order_and_symlink_symmetry(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    root.mkdir()
    claims_dir = root / "claims"
    initial_files = {
        INDEX_JSON_REL: _valid_index_json(
            [{"slug": "zeta", "markdown": "zeta.md", "json": "json/zeta.json"}],
            markdown=True,
        ),
        INDEX_MD_REL: "# Claims\n",
        "zeta.md": "# Zeta\n",
        "json/zeta.json": '{"slug": "zeta"}\n',
    }
    write_claims_dir(claims_dir, root, initial_files)

    # Disabling Markdown prunes owned zeta.md and README.md while keeping json/index.json.
    json_only_files = {
        INDEX_JSON_REL: _valid_index_json(
            [{"slug": "zeta", "json": "json/zeta.json"}],
            markdown=False,
        ),
        "json/zeta.json": '{"slug": "zeta"}\n',
    }
    write_claims_dir(claims_dir, root, json_only_files)
    assert not (claims_dir / "zeta.md").exists()
    assert not (claims_dir / INDEX_MD_REL).exists()
    assert (claims_dir / INDEX_JSON_REL).exists()

    # Replacing a stale owned file with a symlink to CONTEXT.md is skipped symmetrically by check and write.
    write_claims_dir(claims_dir, root, initial_files)
    ctx = claims_dir / "CONTEXT.md"
    ctx.write_text("# Context\n", encoding="utf-8")
    (claims_dir / "zeta.md").unlink()
    (claims_dir / "zeta.md").symlink_to(ctx)
    next_files = {
        INDEX_JSON_REL: _valid_index_json(
            [{"slug": "beta", "markdown": "beta.md", "json": "json/beta.json"}],
            markdown=True,
        ),
        INDEX_MD_REL: "# Claims\n",
        "beta.md": "# Beta\n",
        "json/beta.json": '{"slug": "beta"}\n',
    }
    stale_diffs, _ = check_claims_dir(claims_dir, root, next_files)
    assert "stale: zeta.md" not in stale_diffs
    write_claims_dir(claims_dir, root, next_files)
    assert (claims_dir / "zeta.md").is_symlink()
    assert ctx.read_text(encoding="utf-8") == "# Context\n"

    # Leaf symlink pointing outside repo raises RuntimeError matching "symlink", not escaping ValueError.
    outside_target = tmp_path / "outside.md"
    outside_target.write_text("# Outside\n", encoding="utf-8")
    fresh_claims = root / "fresh_claims"
    fresh_claims.mkdir()
    (fresh_claims / "alpha.md").symlink_to(outside_target)
    with pytest.raises(RuntimeError, match="symlink"):
        write_claims_dir(
            fresh_claims,
            root,
            {
                INDEX_JSON_REL: _valid_index_json(
                    [{"slug": "alpha", "markdown": "alpha.md", "json": "json/alpha.json"}]
                ),
                INDEX_MD_REL: "# Claims\n",
                "alpha.md": "# Alpha\n",
                "json/alpha.json": '{"slug": "alpha"}\n',
            },
        )


def test_write_claims_dir_preserves_umask_mode_without_calling_os_umask(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os
    import stat

    if os.name == "nt":
        pytest.skip("POSIX file mode test")

    def _forbid_umask(_mask: int) -> int:
        raise AssertionError("write_claims_dir must not mutate process-global os.umask")

    monkeypatch.setattr(os, "umask", _forbid_umask)
    probe = tmp_path / "mode_probe"
    fd = os.open(probe, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o666)
    try:
        expected_mode = stat.S_IMODE(os.fstat(fd).st_mode)
    finally:
        os.close(fd)

    root = tmp_path / "repo"
    root.mkdir()
    claims_dir = root / "claims"
    write_claims_dir(
        claims_dir,
        root,
        {
            INDEX_JSON_REL: _valid_index_json([{"slug": "mode", "markdown": "mode.md", "json": "json/mode.json"}]),
            INDEX_MD_REL: "# Claims\n",
            "mode.md": "# Mode\n",
            "json/mode.json": '{"slug": "mode"}\n',
        },
    )
    for rel in (INDEX_JSON_REL, INDEX_MD_REL, "mode.md", "json/mode.json"):
        assert stat.S_IMODE((claims_dir / rel).lstat().st_mode) == expected_mode


def test_api_claim_validation_and_collector_step_record_caps(tmp_path: Path) -> None:
    def _dummy() -> None:
        return None

    claim_any: Any = claim
    with pytest.raises(ValueError, match="cannot combine"):
        claim_any(_dummy, id="BAD-1")
    with pytest.raises(ValueError, match="Invalid claim status"):
        claim_any("Title", status="invalid")
    with pytest.raises(ValueError, match="Invalid claim id"):
        claim("Title", id="bad id with spaces")

    # Unbound record() validates value types eagerly while keeping masked(bytes), NamedTuple secrets,
    # large lazy ranges, and branching DAGs bounded and parity-aligned with normalize_record_value().
    from typing import NamedTuple

    class CustomObj:
        pass

    class Auth(NamedTuple):
        user: str
        api_key: bytes

    record("ok", count=1, roles={"admin"})
    record(api_key=b"synth-bytes-secret-1111")
    record(api_key=cast(Any, [b"synth-bytes-secret-1111"]))
    record(credentials=cast(Any, {"raw": b"synth-bytes-secret-1111"}))
    record(headers=cast(Any, {"Authorization": [CustomObj()]}))
    record(token=cast(Any, {1: "synth-non-str-secret"}))
    record(api_key=range(10_000_000))
    record(auth=cast(Any, Auth("alice", b"synth-bytes-secret-1111")))
    record(nums=range(10_000_000))
    dag: Any = [0] * 32
    for _ in range(5):
        dag = [dag] * 32
    record(dag=dag)
    leaf: Any = [0]
    lvl1: Any = [leaf] * 32
    lvl2: Any = [lvl1] * 32
    big_dag: Any = [lvl2, lvl2]
    with pytest.raises(TypeError, match="JSON-safe scalars"):
        record(a=big_dag, b=cast(Any, CustomObj()))
    with pytest.raises(TypeError, match="JSON-safe scalars"):
        record(items=cast(Any, {*(f"k{i}" for i in range(35)), b"not-json"}))
    wide_fs = frozenset(range(20_000))
    record(wide=cast(Any, {(i, wide_fs) for i in range(60)}))
    with pytest.raises(TypeError, match="JSON-safe scalars"):
        record(bad=cast(Any, CustomObj()))
    with pytest.raises(TypeError, match="JSON-safe scalars"):
        record(data=cast(Any, {**{f"z_{i:02d}": i for i in range(32)}, "a_bad": CustomObj()}))
    with pytest.raises(TypeError, match="mapping keys must be str"):
        record(bad=cast(Any, {1: "v"}))
    with step("ignored"):
        pass

    scrubber = PathScrubber(rootpath=tmp_path)
    collector = CallCollector(scrubber)
    tokens = bind_collector(collector)
    try:
        # Blank text and blank keys are dropped cleanly; structured positional values serialize cleanly.
        record("   ", {"k": "v"})
        collector.add_record_kw("   ", "val")

        # Keyword record cap truncates cleanly at MAX_RECORDS_PER_CASE.
        for idx in range(MAX_RECORDS_PER_CASE + 3):
            record(**{f"k{idx}": idx})

        # Step with blank title + nested child renders "(unnamed step)"; empty blank step is dropped.
        with step("   "):
            pass
        with step("   "), step("Inner"):
            pass

        # Step depth cap prevents runaway recursion and marks skipped/failed steps.
        def _nest(depth: int) -> None:
            if depth == 0:
                return
            with step(f"d-{depth}"):
                _nest(depth - 1)

        _nest(MAX_STEP_DEPTH + 2)

        with pytest.raises(pytest.skip.Exception), step("will-skip"):
            pytest.skip("skip inside step")
        with pytest.raises(RuntimeError, match="boom"), step("will-fail"):
            raise RuntimeError("boom")

        # Step count cap appends TRUNCATION_MARKER.
        for idx in range(MAX_STEPS_PER_CASE + 2):
            with step(f"s-{idx}"):
                pass
    finally:
        reset_collector(tokens)

    frozen_records = collector.freeze_records()
    assert len(frozen_records) == MAX_RECORDS_PER_CASE + 1
    assert frozen_records[0].text == '{"k": "v"}'
    assert frozen_records[-1].text == TRUNCATION_MARKER
    assert all(r.key != "" for r in frozen_records)

    frozen_steps = collector.freeze_steps()
    assert frozen_steps[0].title == "(unnamed step)"
    assert frozen_steps[0].children[0].title == "Inner"
    statuses = {s.title: s.status for s in frozen_steps}
    assert statuses["will-skip"] == "skipped"
    assert statuses["will-fail"] == "failed"
    assert frozen_steps[-1].title == TRUNCATION_MARKER

    depth_root = next(s for s in frozen_steps if s.title == f"d-{MAX_STEP_DEPTH + 2}")
    depth = 1
    node = depth_root
    while node.children:
        node = node.children[0]
        depth += 1
    assert depth == MAX_STEP_DEPTH
    assert node.title == "d-3"
    assert node.children == ()


def test_storage_dir_fd_pinning_resists_subdir_symlink_swap(tmp_path: Path) -> None:
    import sys

    from pytest_claims._storage import fs

    if sys.platform == "linux":
        assert fs.SUPPORTS_DIR_FD is True
    if not fs.SUPPORTS_DIR_FD:
        pytest.skip("POSIX dir_fd not supported on this platform")

    claims_dir = tmp_path / "claims"
    claims_dir.mkdir()
    json_dir = claims_dir / "json"
    json_dir.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    outside_index = outside / "index.json"
    outside_index.write_text('{"keep": true}\n', encoding="utf-8")

    moved_json = tmp_path / "moved_json"
    claims_h = fs.open_pinned_dir(claims_dir)
    assert claims_h is not None
    with claims_h:
        json_h = claims_h.open_subdir("json", create=False)
        assert json_h is not None
        with json_h:
            json_dir.rename(moved_json)
            json_dir.symlink_to(outside, target_is_directory=True)
            json_h.atomic_write_bytes("index.json", b'{"pinned": true}\n', mode=0o644)
            json_h.atomic_write_bytes("drop.json", b"{}\n", mode=0o644)
            json_h.unlink_regular("drop.json")

    assert outside_index.read_text(encoding="utf-8") == '{"keep": true}\n'
    assert not (outside / "drop.json").exists()
    assert (moved_json / "index.json").read_text(encoding="utf-8") == '{"pinned": true}\n'
    assert not (moved_json / "drop.json").exists()


def test_storage_path_fallback_lifecycle(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    from pytest_claims._storage import fs

    monkeypatch.setattr(fs, "SUPPORTS_DIR_FD", False)
    root = tmp_path / "repo"
    root.mkdir()
    claims_dir = root / "claims"
    initial_files = {
        INDEX_JSON_REL: _valid_index_json(
            [{"slug": "zeta", "markdown": "zeta.md", "json": "json/zeta.json"}],
            markdown=True,
        ),
        INDEX_MD_REL: "# Claims\n",
        "zeta.md": "# Zeta\n",
        "json/zeta.json": '{"slug": "zeta"}\n',
    }
    write_claims_dir(claims_dir, root, initial_files)
    assert check_claims_dir(claims_dir, root, initial_files) == ([], "")

    json_only_files = {
        INDEX_JSON_REL: _valid_index_json([{"slug": "zeta", "json": "json/zeta.json"}], markdown=False),
        "json/zeta.json": '{"slug": "zeta"}\n',
    }
    write_claims_dir(claims_dir, root, json_only_files)
    assert not (claims_dir / "zeta.md").exists()
    assert (claims_dir / "json" / "zeta.json").exists()


def test_read_owned_files_rejects_symlink_dir_and_windows_junctions(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from pytest_claims._storage import fs

    outside = tmp_path / "outside_claims"
    (outside / "json").mkdir(parents=True)
    (outside / "json" / "index.json").write_text(_valid_index_json([]), encoding="utf-8")
    sym_claims = tmp_path / "sym_claims"
    sym_claims.symlink_to(outside, target_is_directory=True)
    with pytest.raises(RuntimeError, match="symlink"):
        read_owned_files(sym_claims)

    # With rootpath supplied, read_owned_files also rejects symlinked parent segments.
    parent_root = tmp_path / "p_root"
    parent_root.mkdir()
    (parent_root / "sym_parent").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlink"):
        read_owned_files(parent_root / "sym_parent" / "sub", rootpath=parent_root)

    # Simulate Windows NTFS junctions across confine_subdir, open_pinned_dir, and open_subdir.
    monkeypatch.setattr(fs, "SUPPORTS_DIR_FD", False)
    root = tmp_path / "repo"
    (root / "claims" / "json").mkdir(parents=True)
    (root / "claims" / "json" / "index.json").write_text(_valid_index_json([]), encoding="utf-8")
    junction_targets = {root / "claims" / "json", root / "j_claims"}
    (root / "j_claims").mkdir()
    orig_is_junction = Path.is_junction

    def _fake_is_junction(self: Path) -> bool:
        return self in junction_targets or orig_is_junction(self)

    monkeypatch.setattr(Path, "is_junction", _fake_is_junction)
    with pytest.raises(ValueError, match="symlink"):
        confine_subdir(root, "j_claims", option_name="--claims-dir")
    with pytest.raises(RuntimeError, match="symlink"):
        fs.open_pinned_dir(root / "j_claims")
    with pytest.raises(RuntimeError, match="symlink"):
        read_owned_files(root / "claims")
    assert (root / "claims" / "json").exists()


def test_nested_claims_dir_open_confined_dir_and_worker_path_guards(tmp_path: Path) -> None:
    from types import SimpleNamespace

    from pytest_claims._runtime.worker import _coerce_path_value, extract_cached_tmp_path
    from pytest_claims._storage import fs

    root = tmp_path / "repo"
    root.mkdir()
    nested = root / "docs" / "nested" / "claims"
    write_claims_dir(
        nested,
        root,
        {
            INDEX_JSON_REL: _valid_index_json([{"slug": "a", "markdown": "a.md", "json": "json/a.json"}]),
            INDEX_MD_REL: "# Claims\n",
            "a.md": "# A\n",
            "json/a.json": '{"slug": "a"}\n',
        },
    )
    handle = fs.open_confined_dir(root, nested, create=False)
    assert handle is not None
    with handle:
        assert handle.is_regular_file("a.md")

    class BytesPath:
        def __fspath__(self) -> bytes:
            return b"/tmp/bytes-path"

    assert _coerce_path_value(BytesPath()) is None
    fake_item = SimpleNamespace(
        funcargs={},
        _fixtureinfo=SimpleNamespace(name2fixturedefs={"tmp_path": "not-a-sequence", "tmpdir": []}),
    )
    assert extract_cached_tmp_path(cast(Any, fake_item)) is None


def test_wire_meta_and_phase_payload_round_trip_and_validation() -> None:
    raw_meta: dict[str, object] = {
        "base_declared_status": "implemented",
        "case_id": "fast",
        "claim_id": "WIRE-1",
        "declared_status": "todo",
        "id_explicit": True,
        "is_parametrized": True,
        "module_description": "Desc",
        "module_title": "Mod",
        "params": [["mode", "fast"]],
        "qualname": "test_wire",
        "requires": [],
        "section": None,
        "section_description": "",
        "slug": "mod",
        "source": {"path": "tests/claims/test_mod.py"},
        "summary": "Summary",
        "tags": ["wire"],
        "title": "Wire Title",
    }
    meta = ClaimWireMeta.from_dict(raw_meta)
    assert meta.to_dict() == raw_meta
    payload = PhasePayload(when="call", status="todo", reason="wip", meta=meta)
    assert PhasePayload.from_dict(payload.to_dict()) == payload

    with pytest.raises(ValueError, match="Invalid claim status"):
        PhasePayload.from_dict({"when": "call", "status": "bogus"})
    with pytest.raises(ValueError, match="Invalid declared claim status"):
        ClaimWireMeta.from_dict({**raw_meta, "declared_status": "bogus"})


def test_dir_handle_leaf_guards_windows_toctou_parent_context_and_eager_claim_validation(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import os
    from types import SimpleNamespace

    from pytest_claims._storage import fs

    claims_dir = tmp_path / "claims"
    claims_dir.mkdir()
    handle = fs.open_pinned_dir(claims_dir)
    assert handle is not None
    with handle:
        for bad_leaf in ("", ".", "..", "../evil", "a/b", "a\\b"):
            with pytest.raises(ValueError, match="Unsafe"):
                handle.read_regular_bytes(bad_leaf, max_bytes=128)

    # Simulate Windows non-O_NOFOLLOW read_regular_bytes detecting swapped (st_dev, st_ino).
    target = claims_dir / "note.md"
    target.write_text("# Note\n", encoding="utf-8")
    real_fstat = os.fstat
    orig_nofollow = getattr(os, "O_NOFOLLOW", None)
    monkeypatch.setattr(fs, "SUPPORTS_DIR_FD", False)
    if orig_nofollow is not None:
        monkeypatch.delattr(os, "O_NOFOLLOW")

    def _swapped_fstat(fd: int) -> Any:
        st = real_fstat(fd)
        return SimpleNamespace(st_mode=st.st_mode, st_dev=st.st_dev, st_ino=st.st_ino + 999, st_size=st.st_size)

    monkeypatch.setattr(os, "fstat", _swapped_fstat)
    win_handle = fs.open_pinned_dir(claims_dir)
    assert win_handle is not None
    with win_handle, pytest.raises(RuntimeError, match="swapped or symlinked"):
        win_handle.read_regular_bytes("note.md", max_bytes=128)
    monkeypatch.undo()

    # has_context_file(..., rootpath=...) refuses symlinked intermediate parents.
    repo = tmp_path / "repo"
    repo.mkdir()
    outside = tmp_path / "outside"
    (outside / "claims").mkdir(parents=True)
    (outside / "claims" / "CONTEXT.md").write_text("# Outside\n", encoding="utf-8")
    (repo / "docs").symlink_to(outside, target_is_directory=True)
    assert has_context_file(repo / "docs" / "claims", rootpath=repo) is False

    # Eager @claim validation rejects blank title, non-string reason, and bad tags at decoration time.
    claim_any: Any = claim
    with pytest.raises(ValueError, match="Invalid claim title"):
        claim_any("   ")
    with pytest.raises(ValueError, match="Invalid claim reason"):
        claim_any("Valid", reason=123)
    with pytest.raises(ValueError, match="Invalid claim tags"):
        claim_any("Valid", tags="auth")
    with pytest.raises(ValueError, match="Invalid claim tags"):
        claim_any("Valid", tags=("ok", "  "))


def test_package_exposes_lazy_version_and_null_handler() -> None:
    import logging

    import pytest_claims

    assert isinstance(pytest_claims.__version__, str)
    assert pytest_claims.__version__
    logger = logging.getLogger("pytest_claims")
    assert any(isinstance(handler, logging.NullHandler) for handler in logger.handlers)
    with pytest.raises(AttributeError):
        pytest_claims.__getattr__("nonexistent_public_symbol")
