"""Views

Grounded execution views for entities, state machines, HTTP sequences, and fail-closed diagram compilation.
"""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import TYPE_CHECKING

from pytest_claims import (
    KEY_PK,
    KEY_UK,
    Entity,
    StateMachine,
    accept,
    claim,
    constrain,
    key,
    record,
    reject,
    rel,
    sequence,
    step,
)
from pytest_claims.httpseq import wrap_wsgi

if TYPE_CHECKING:
    from tests.claims.conftest import RunPytest, WriteProject


@dataclass(frozen=True, slots=True)
class _ClaimModuleModel:
    slug: str
    title: str


@dataclass(frozen=True, slots=True)
class _ClaimSpecModel:
    id: str
    module_slug: str
    title: str


@claim(id="VIEW-ENTITIES", tags=("views", "diagrams"))
def test_entity_reflection_and_relationships() -> None:
    """`Entity.verify()` reflects Python type hints, stamps verified PK/UK/FK keys, and compiles ER diagrams."""
    seen_slugs: set[str] = {"reporting"}
    seen_ids: set[str] = {"REP-01"}

    def _reject_dup_slug() -> None:
        if "reporting" in seen_slugs:
            raise ValueError("duplicate module slug")

    def _reject_dup_id() -> None:
        if "REP-01" in seen_ids:
            raise ValueError("duplicate claim id")

    def _reject_missing_module() -> None:
        if "unknown" not in seen_slugs:
            raise LookupError("unknown module slug")

    module_entity = Entity(
        model=_ClaimModuleModel,
        name="ClaimModule",
        fields=("slug", "title"),
        group="views",
    )
    module_entity.verify(
        key(KEY_PK, reject("rejects duplicate module slug", _reject_dup_slug, raises=ValueError), "slug"),
        key(
            KEY_UK,
            reject("rejects blank module title", lambda: (_ for _ in ()).throw(ValueError("blank")), raises=ValueError),
            "title",
        ),
    )

    claim_entity = Entity(
        model=_ClaimSpecModel,
        name="ClaimSpec",
        fields=("id", "module_slug", "title"),
        relationships=(
            rel(
                _ClaimModuleModel,
                "module_slug",
                target_field="slug",
                target_name="ClaimModule",
                label="belongs_to",
                rule=reject("rejects claim referencing unknown module", _reject_missing_module, raises=LookupError),
            ),
        ),
        group="views",
    )
    claim_entity.verify(
        key(KEY_PK, reject("rejects duplicate claim id", _reject_dup_id, raises=ValueError), "id"),
        constrain(accept("accepts non-empty title", lambda: None), "title"),
    )
    record("Verified reflected ER entities and PK/UK/FK constraints")


@claim(id="VIEW-STATES", tags=("views", "diagrams"))
def test_state_machine_closure_and_rejections() -> None:
    """`StateMachine.observe()` verifies live transitions, rejected guards, terminal exits, and unreached states."""
    sm = StateMachine(
        name="ClaimLifecycle",
        states=("todo", "implemented", "broken", "skipped"),
        group="views",
    )
    current = "todo"

    def _implement() -> None:
        nonlocal current
        current = "implemented"

    def _regress() -> None:
        nonlocal current
        current = "broken"

    def _reject_reopen() -> None:
        raise ValueError("cannot revert implemented claim to todo without explicit reset")

    with sm.observe(lambda: current) as obs:
        obs.start("declare todo", "todo", lambda: None)
        obs.transition("todo", "assertions pass", "implemented", _implement)
        obs.reject("implemented", "revert to todo", _reject_reopen, raises=ValueError)
        obs.transition("implemented", "regression detected", "broken", _regress)
        obs.end("broken", "fail CI")

    record("Verified live state machine transitions, rejected guard, and unreached declared state surfacing")


@claim(id="VIEW-SEQUENCE", tags=("views", "diagrams"))
def test_httpseq_wsgi_recording_and_redaction(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """`sequence()` and `httpseq.wrap_wsgi()` record live HTTP flows while redacting sensitive headers."""

    def _wsgi_app(environ: dict[str, object], start_response: object) -> list[bytes]:
        assert callable(start_response)
        if environ.get("PATH_INFO") == "/reports/publish":
            start_response("201 Created", [("Content-Type", "application/json")])
            return [b'{"published":true}']
        start_response("401 Unauthorized", [("Content-Type", "text/plain")])
        return [b"unauthorized"]

    with sequence("Report Publish Flow", group="views") as seq:
        app = wrap_wsgi(seq, "CLI", "ClaimsAPI", _wsgi_app)
        statuses: list[str] = []

        def _start(status: str, _headers: list[tuple[str, str]], _exc_info: object = None) -> None:
            statuses.append(status)

        app(
            {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": "/reports/publish",
                "HTTP_AUTHORIZATION": "Bearer secret_wsgi_publish_token_001",
            },
            _start,
        )
        app({"REQUEST_METHOD": "POST", "PATH_INFO": "/reports/private"}, _start)
        assert statuses == ["201 Created", "401 Unauthorized"]

    project = write_project(
        "view_sequence_redaction",
        {
            "tests/claims/test_seq_redact.py": '''"""Seq Redact"""

from pytest_claims import claim, record, sequence
from pytest_claims.httpseq import wrap_wsgi


@claim("WSGI header and query secrets scrub from diagrams", id="SEQ-REDACT")
def test_seq_redact() -> None:
    def _app(_environ: dict[str, object], start_response: object) -> list[bytes]:
        assert callable(start_response)
        start_response("200 OK", [("Content-Type", "application/json"), ("Set-Cookie", "sid=cookie_secret_987654; HttpOnly")])
        return [b"{}"]

    with sequence("Auth Flow", group="auth") as seq:
        wrapped = wrap_wsgi(
            seq,
            "Client",
            "API",
            _app,
            label_request=lambda m, p, h: f"{m} {p} auth={h.get('Authorization', '')}",
        )
        wrapped(
            {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": "/login",
                "QUERY_STRING": "api_key=query_secret_123456",
                "HTTP_AUTHORIZATION": "Bearer bearer_secret_555666",
            },
            lambda _s, _h, _e=None: None,
        )
    record("Echo leak check: bearer_secret_555666 query_secret_123456 cookie_secret_987654")
'''
        },
    )
    proc = run_pytest(project, "--claims")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    rendered = (
        (project / "claims" / "diagrams" / "auth.md").read_text(encoding="utf-8")
        + (project / "claims" / "json" / "diagrams.json").read_text(encoding="utf-8")
        + (project / "claims" / "seq-redact.md").read_text(encoding="utf-8")
    )
    for leaked in ("bearer_secret_555666", "query_secret_123456", "cookie_secret_987654"):
        assert leaked not in rendered

    record("Verified WSGI sequence recording and authorization, query, and cookie redaction")


@claim(id="VIEW-GROUNDING", tags=("views", "diagrams", "security"))
def test_grounded_exclusion_of_non_implemented_claims(write_project: WriteProject, run_pytest: RunPytest) -> None:
    """Only passing `implemented` claims publish diagram facts into `claims/json/diagrams.json` and `claims/diagrams/`."""
    project = write_project(
        "view_grounding",
        {
            "tests/claims/test_grounding.py": '''"""Grounding"""

from pytest_claims import System, accept, claim


@claim("Passing claim publishes view", id="GRD-OK")
def test_ok() -> None:
    System(name="LiveSvc", group="live").inbound("HTTP", peer="Client").verify(accept("serves 200", lambda: None))


@claim("Todo claim is excluded from diagrams", id="GRD-TODO", status="todo")
def test_todo() -> None:
    System(name="DraftSvc", group="draft").inbound("HTTP", peer="Client").verify(accept("draft", lambda: None))
    raise AssertionError("not implemented yet")


@claim("Skipped claim is excluded from diagrams", id="GRD-SKIP", status="skipped")
def test_skip() -> None:
    System(name="SkipSvc", group="skip").inbound("HTTP", peer="Client").verify(accept("skip", lambda: None))
'''
        },
    )

    with step("Run --claims with mixed implemented, todo, and skipped claims"):
        proc = run_pytest(project, "--claims")
        assert proc.returncode == 0, proc.stdout + proc.stderr

    with step("Confirm diagrams.json and claims/diagrams/ contain only the passing implemented group"):
        diagrams_json = json.loads((project / "claims" / "json" / "diagrams.json").read_text(encoding="utf-8"))
        assert [g["slug"] for g in diagrams_json["groups"]] == ["live"]
        assert (project / "claims" / "diagrams" / "live.md").is_file()
        assert not (project / "claims" / "diagrams" / "draft.md").exists()
        assert not (project / "claims" / "diagrams" / "skip.md").exists()

    record("Verified fail-closed exclusion of todo and skipped claims from published diagrams")
