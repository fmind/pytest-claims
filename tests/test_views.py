"""Unit and end-to-end tests for grounded execution views, adapters, and diagram compilation."""

from __future__ import annotations

import asyncio
import io
import json
import urllib.error
import urllib.request
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NamedTuple, TypedDict, cast

import pytest

from pytest_claims import (
    INBOUND,
    KEY_PK,
    KEY_UK,
    OUTBOUND,
    STORE,
    Entity,
    StateMachine,
    System,
    accept,
    constrain,
    key,
    reject,
    rel,
    rules,
    sequence,
)
from pytest_claims._model.diagram_models import PackageEdge, PackageInfo, reduce_package_edges_acyclic
from pytest_claims.httpseq import wrap_asgi, wrap_urllib, wrap_wsgi
from pytest_claims.packages import EdgeRule, Layer, PackageSpec, analyze_packages
from tests.helpers import assert_matches_v2_schema, write_file

# ---------------------------------------------------------------------------
# Rules: accept, reject, and rules()
# ---------------------------------------------------------------------------


def test_rules_accept_reject_and_raises_standalone() -> None:
    def ok() -> None:
        assert 1 + 1 == 2

    def raise_val() -> None:
        raise ValueError("amount must be positive")

    rules(
        accept("adds integers", ok),
        reject("rejects negative amount", raise_val, raises=ValueError, match="positive"),
    )

    with pytest.raises(AssertionError, match="no exception was raised"):
        rules(reject("must fail", lambda: None, raises=ValueError))

    with pytest.raises(AssertionError, match="did not match"):
        rules(reject("must match", raise_val, raises=ValueError, match="negative"))

    with pytest.raises(ValueError, match="at least one Rule"):
        rules()

    with pytest.raises(TypeError, match="expected a Rule"):
        rules(cast("Any", "not a rule"))


# ---------------------------------------------------------------------------
# System / Boundary
# ---------------------------------------------------------------------------


def test_system_boundary_validation_and_standalone_verify() -> None:
    sys = System(name="Billing API", group="billing")
    called: list[str] = []
    sys.inbound("HTTP API", peer="Client", transport="HTTPS").verify(
        accept("accepts valid invoice", lambda: called.append("ok")),
    )
    sys.store("Ledger", peer="Postgres", transport="SQL").discover(
        lambda: ("invoices.insert", "invoices.select"),
        accept("persists rows", lambda: called.append("db")),
    )
    assert called == ["ok", "db"]
    assert (INBOUND, OUTBOUND, STORE) == ("inbound", "outbound", "store")

    with pytest.raises(ValueError, match="at least one Rule"):
        sys.outbound("Webhook", peer="Stripe").verify()

    with pytest.raises(ValueError, match="name and peer are required"):
        sys.inbound("", peer="Client").verify(accept("x", lambda: None))


# ---------------------------------------------------------------------------
# Entities: dataclass, TypedDict, NamedTuple, FK/PK/UK cardinality
# ---------------------------------------------------------------------------


@dataclass
class _Account:
    id: str
    email: str


class _Tag(TypedDict):
    code: str
    label: str


class _CompositeTarget(NamedTuple):
    tenant_id: str
    item_id: int


@dataclass
class _Order:
    id: str
    account_id: str
    referrer_id: str | None
    tag_codes: list[str]
    tenant_id: str
    item_id: int
    amount_cents: int


def test_entity_verify_standalone_and_validation() -> None:
    account = Entity(model=_Account, fields=("id", "email"), group="commerce")
    tag = Entity(model=_Tag, fields=("code", "label"), group="commerce")
    target = Entity(model=_CompositeTarget, fields=("tenant_id", "item_id"), group="commerce")

    account.verify(
        key(KEY_PK, reject("unique account id", lambda: None), "id"),
        key(KEY_UK, reject("unique email", lambda: None), "email"),
    )
    tag.verify(key(KEY_PK, reject("unique tag code", lambda: None), "code"))
    target.verify(key(KEY_PK, reject("composite pk", lambda: None), "tenant_id", "item_id"))

    order = Entity(
        model=_Order,
        fields=("id", "account_id", "referrer_id", "tag_codes", "tenant_id", "item_id", "amount_cents"),
        relationships=(
            rel(
                _Account,
                "account_id",
                target_field="id",
                label="placed_by",
                rule=reject("account exists", lambda: None),
            ),
            rel(
                _Account,
                "referrer_id",
                target_field="id",
                label="referred_by",
                rule=reject("referrer exists", lambda: None),
            ),
            rel(_Tag, "tag_codes", target_field="code", label="tagged", rule=reject("tags exist", lambda: None)),
            rel(
                _CompositeTarget,
                "tenant_id",
                target_field="tenant_id",
                label="targets",
                rule=reject("target exists", lambda: None),
            ),
        ),
        group="commerce",
    )
    order.verify(
        key(KEY_PK, reject("unique order id", lambda: None), "id"),
        constrain(accept("positive amount", lambda: None), "amount_cents"),
    )

    with pytest.raises(ValueError, match="at least one constraint"):
        account.verify()

    with pytest.raises(ValueError, match="invalid EntityKey 'FK'"):
        account.verify(key(cast("Any", "FK"), reject("bad", lambda: None), "id"))

    with pytest.raises(ValueError, match="requires a reject\\(\\) rule"):
        account.verify(key(KEY_PK, accept("not reject", lambda: None), "id"))

    @dataclass
    class _BadTypeOrder:
        id: str
        account_id: int

    bad_order = Entity(
        model=_BadTypeOrder,
        fields=("id", "account_id"),
        relationships=(rel(_Account, "account_id", target_field="id", rule=reject("bad type", lambda: None)),),
    )
    with pytest.raises(ValueError, match="incompatible"):
        bad_order.verify(key(KEY_PK, reject("pk", lambda: None), "id"))


# ---------------------------------------------------------------------------
# StateMachine & StateObserver
# ---------------------------------------------------------------------------


def test_state_machine_standalone_and_guards() -> None:
    sm = StateMachine(
        name="Order",
        states=("draft", "paid", "shipped", "cancelled"),
    )
    state = "draft"

    def pay() -> None:
        nonlocal state
        state = "paid"

    def ship() -> None:
        nonlocal state
        state = "shipped"

    with sm.observe(lambda: state) as obs:
        obs.start("create", "draft", lambda: None)
        obs.transition("draft", "pay", "paid", pay)
        obs.reject("paid", "pay again", lambda: None)
        obs.transition("paid", "ship", "shipped", ship)
        obs.end("shipped", "complete")

    with (
        pytest.raises(ValueError, match=r"not in StateMachine\.states"),
        sm.observe(lambda: "unknown") as obs,
    ):
        obs.start("create", "unknown", lambda: None)

    mutated = "draft"

    def _mutate() -> None:
        nonlocal mutated
        mutated = "paid"

    with sm.observe(lambda: mutated) as obs:
        obs.start("create", "draft", lambda: None)
        with pytest.raises(AssertionError, match="want unchanged 'draft'"):
            obs.reject("draft", "invalid", _mutate)


# ---------------------------------------------------------------------------
# HTTP sequence adapters
# ---------------------------------------------------------------------------


def test_httpseq_wsgi_asgi_and_urllib_adapters() -> None:
    # 1. WSGI adapter (200 + 500 + secret header redaction)
    def wsgi_app(environ: dict[str, object], start_response: object) -> list[bytes]:
        assert callable(start_response)
        if environ.get("PATH_INFO") == "/boom":
            start_response("500 Internal Server Error", [("Content-Type", "text/plain")])
            return [b"err"]
        start_response("200 OK", [("Content-Type", "application/json"), ("Set-Cookie", "sid=supersecret123456")])
        return [b'{"ok":true}']

    with sequence("WSGI Flow") as seq:
        wrapped = wrap_wsgi(seq, "Client", "API", wsgi_app)
        statuses: list[str] = []

        def start_resp(status: str, _headers: list[tuple[str, str]], _exc_info: object = None) -> None:
            statuses.append(status)

        body = wrapped(
            {
                "REQUEST_METHOD": "POST",
                "PATH_INFO": "/orders",
                "HTTP_AUTHORIZATION": "Bearer tok_wsgi_secret_987654",
            },
            start_resp,
        )
        assert b"".join(body) == b'{"ok":true}'
        wrapped({"REQUEST_METHOD": "GET", "PATH_INFO": "/boom"}, start_resp)
        assert statuses == ["200 OK", "500 Internal Server Error"]

    # 2. ASGI adapter (201 + 403)
    async def asgi_app(
        scope: Mapping[str, Any],
        _receive: Callable[[], Awaitable[Mapping[str, Any]]],
        send: Callable[[Mapping[str, Any]], Awaitable[None]],
    ) -> None:
        status = 403 if scope.get("path") == "/admin" else 201
        await send(
            {"type": "http.response.start", "status": status, "headers": [(b"x-api-key", b"k_secret_asgi_12345")]}
        )
        await send({"type": "http.response.body", "body": b"done"})

    async def _run_asgi() -> list[int]:
        codes: list[int] = []
        with sequence("ASGI Flow") as seq:
            wrapped_asgi = wrap_asgi(seq, "Browser", "ASGIApp", asgi_app)

            async def receive() -> Mapping[str, Any]:
                return {"type": "http.request", "body": b""}

            async def send(msg: Mapping[str, Any]) -> None:
                if msg.get("type") == "http.response.start":
                    codes.append(int(msg["status"]))

            await wrapped_asgi(
                {
                    "type": "http",
                    "method": "POST",
                    "path": "/items",
                    "headers": [(b"authorization", b"Bearer tok_asgi_secret_98765")],
                },
                receive,
                send,
            )
            await wrapped_asgi({"type": "http", "method": "GET", "path": "/admin", "headers": []}, receive, send)
        return codes

    assert asyncio.run(_run_asgi()) == [201, 403]

    # 3. urllib adapter (custom opener + rejects file:// scheme)
    class _FakeResp:
        status = 200
        reason = "OK"

        def __init__(self) -> None:
            self.headers = {"Set-Cookie": "session=urllib_secret_99999"}
            self._buf = io.BytesIO(b"hello")

        def read(self) -> bytes:
            return self._buf.read()

    class _FakeOpener:
        def open(
            self,
            _fullurl: str | urllib.request.Request,
            _data: bytes | None = None,
            _timeout: float | None = None,
        ) -> _FakeResp:
            return _FakeResp()

    with sequence("Urllib Flow") as seq:
        client = wrap_urllib(seq, "Worker", "Upstream", opener=cast("urllib.request.OpenerDirector", _FakeOpener()))
        req = urllib.request.Request(
            "https://api.example.test/v1/ping", headers={"Authorization": "Bearer u_secret_12345"}
        )
        resp = client.open(req)
        assert resp.read() == b"hello"
        with pytest.raises(ValueError, match="only http:// and https://"):
            client.open("file:///etc/passwd")


# ---------------------------------------------------------------------------
# Packages: AST analyzer, layers, transitive deps, reduction
# ---------------------------------------------------------------------------


def test_packages_analyzer_layers_and_policies(tmp_path: Path) -> None:
    write_file(tmp_path, "src/app/__init__.py", "")
    write_file(tmp_path, "src/app/domain.py", "import json\n")
    write_file(tmp_path, "src/app/repo.py", "from app import domain\nimport thirdparty_db\n")
    write_file(
        tmp_path,
        "src/app/service.py",
        "from typing import TYPE_CHECKING\nfrom app import domain, repo\nif TYPE_CHECKING:\n    from app import cli\n",
    )
    write_file(tmp_path, "src/app/cli.py", "from app import service\n")

    good_spec = PackageSpec(
        root_dir=tmp_path,
        package_root="src",
        layers=(
            Layer(3, ("app", "app.cli"), name="entry"),
            Layer(2, ("app.service",), name="service"),
            Layer(1, ("app.repo",), name="data"),
            Layer(0, ("app.domain",), name="domain"),
        ),
        allow_external=(EdgeRule("app.repo", "thirdparty_db"),),
    )
    res = analyze_packages(good_spec)
    assert "app.domain" in res.packages
    assert EdgeRule("app.service", "app.domain") in res.direct_edges
    # Transitive reduction drops app.service -> app.domain since app.service -> app.repo -> app.domain
    assert EdgeRule("app.service", "app.domain") not in res.reduced_edges
    assert EdgeRule("app.service", "app.repo") in res.reduced_edges
    assert EdgeRule("app.repo", "app.domain") in res.reduced_edges
    # TYPE_CHECKING import is ignored by default
    assert EdgeRule("app.service", "app.cli") not in res.direct_edges

    # Including TYPE_CHECKING creates an upward layer violation app.service -> app.cli
    with pytest.raises(AssertionError, match=r"forbidden layer edge app\.service -> app\.cli"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                layers=good_spec.layers,
                allow_external=good_spec.allow_external,
                include_type_checking=True,
            )
        )

    # Transitive dependency prohibition catches app.cli -> thirdparty_db
    with pytest.raises(AssertionError, match=r"forbidden transitive dependency app\.cli -> thirdparty_db"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                layers=good_spec.layers,
                allow_external=good_spec.allow_external,
                forbid_deps=(EdgeRule("app.cli", "thirdparty_db"),),
            )
        )

    # Global external prohibition catches app.repo -> thirdparty_db
    with pytest.raises(AssertionError, match="forbidden external import thirdparty_db"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                layers=good_spec.layers,
                forbid_external=("*",),
            )
        )


def test_reduce_package_edges_acyclic_rejects_cycles() -> None:
    pkgs = (PackageInfo(path="a"), PackageInfo(path="b"), PackageInfo(path="c"))
    edges = (
        PackageEdge(from_pkg="a", to_pkg="b"),
        PackageEdge(from_pkg="b", to_pkg="a"),
        PackageEdge(from_pkg="a", to_pkg="c"),
    )
    with pytest.raises(ValueError, match="cycle detected"):
        reduce_package_edges_acyclic(pkgs, edges)


# ---------------------------------------------------------------------------
# End-to-end pytester: compilation, grounding, Schema v4, pruning, tamper
# ---------------------------------------------------------------------------


def test_end_to_end_grounded_diagrams_and_exclusion(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "src/demo/__init__.py",
        "",
    )
    write_file(
        pytester.path,
        "src/demo/core.py",
        "class User:\n    id: str\n",
    )
    write_file(
        pytester.path,
        "src/demo/app.py",
        "from demo import core\n",
    )
    write_file(
        pytester.path,
        "tests/claims/test_commerce.py",
        '''"""Commerce

End-to-end commerce specification with grounded diagrams.
"""

from dataclasses import dataclass
from pathlib import Path
from pytest_claims import (
    KEY_PK,
    Entity,
    StateMachine,
    System,
    accept,
    claim,
    constrain,
    key,
    reject,
    rel,
    sequence,
)
from pytest_claims.packages import Layer, PackageSpec, check_packages


@dataclass
class Customer:
    id: str
    email: str


@dataclass
class Invoice:
    id: str
    customer_id: str
    total_cents: int


@claim("Commerce context, entities, packages, states, and sequence", id="COM-01")
def test_commerce_grounded() -> None:
    sys = System(name="Commerce API", group="commerce")
    sys.inbound("Checkout HTTP", peer="Browser", transport="HTTPS").verify(
        accept("accepts checkout", lambda: None),
    )
    sys.store("Invoices DB", peer="Postgres", transport="SQL").verify(
        accept("stores invoice", lambda: None),
    )

    cust = Entity(model=Customer, fields=("id", "email"), group="commerce")
    cust.verify(key(KEY_PK, reject("unique customer id", lambda: None), "id"))

    inv = Entity(
        model=Invoice,
        fields=("id", "customer_id", "total_cents"),
        relationships=(rel(Customer, "customer_id", target_field="id", label="billed_to", rule=reject("customer exists", lambda: None)),),
        group="commerce",
    )
    inv.verify(
        key(KEY_PK, reject("unique invoice id", lambda: None), "id"),
        constrain(accept("non-negative total", lambda: None), "total_cents"),
    )

    sm = StateMachine(name="Invoice", states=("draft", "paid", "void"), group="commerce")
    cur = "draft"

    def capture() -> None:
        nonlocal cur
        cur = "paid"

    with sm.observe(lambda: cur) as obs:
        obs.start("create", "draft", lambda: None)
        obs.transition("draft", "capture", "paid", capture)
        obs.end("paid", "settle")

    with sequence("Checkout Flow", group="commerce") as seq:
        done = seq.call("Browser", "Commerce API", "POST /checkout")
        done("201 Created")

    check_packages(
        PackageSpec(
            root_dir=Path.cwd(),
            package_root="src",
            group="commerce",
            title="Demo Layers",
            layers=(
                Layer(1, ("demo", "demo.app"), name="app"),
                Layer(0, ("demo.core",), name="core"),
            ),
        )
    )


@claim("Todo claim must not publish diagrams", id="COM-02", status="todo")
def test_commerce_todo() -> None:
    sys = System(name="Ghost API", group="ghost")
    sys.inbound("Ghost", peer="Phantom").verify(accept("never published", lambda: None))
    raise AssertionError("not yet implemented")
''',
    )

    res = pytester.runpytest("--claims")
    res.assert_outcomes(passed=1, xfailed=1)

    claims_dir = pytester.path / "claims"
    index_data = json.loads((claims_dir / "json" / "index.json").read_text(encoding="utf-8"))
    diagrams_data = json.loads((claims_dir / "json" / "diagrams.json").read_text(encoding="utf-8"))
    mod_data = json.loads((claims_dir / "json" / "commerce.json").read_text(encoding="utf-8"))

    assert_matches_v2_schema(index_data, kind="index")
    assert_matches_v2_schema(diagrams_data, kind="diagrams")
    assert_matches_v2_schema(mod_data, kind="module")

    # Grounded exclusion: only "commerce" group is published, NOT "ghost" from COM-02 todo claim
    assert [g["slug"] for g in diagrams_data["groups"]] == ["commerce"]
    assert index_data["diagrams_json"] == "json/diagrams.json"
    assert [d["slug"] for d in index_data["diagrams"]] == ["commerce"]
    assert set(index_data["diagrams"][0]["kinds"]) == {"boundaries", "entities", "packages", "sequences", "states"}

    # Check Markdown outputs
    readme_md = (claims_dir / "README.md").read_text(encoding="utf-8")
    assert "## Diagrams" in readme_md
    assert "[Commerce](diagrams/commerce.md)" in readme_md

    mod_md = (claims_dir / "commerce.md").read_text(encoding="utf-8")
    assert "Diagrams: [Commerce](diagrams/commerce.md)" in mod_md

    diag_md = (claims_dir / "diagrams" / "commerce.md").read_text(encoding="utf-8")
    assert "flowchart LR" in diag_md
    assert "flowchart TB" in diag_md
    assert "erDiagram" in diag_md
    assert "stateDiagram-v2" in diag_md
    assert "sequenceDiagram" in diag_md
    assert "Unreached declared states: `void`" in diag_md
    assert "Ghost API" not in diag_md

    # Drift check passes cleanly
    chk = pytester.runpytest("--claims-check")
    assert chk.ret == pytest.ExitCode.OK

    # Tampering diagrams_json in index.json fails closed
    tampered_index = dict(index_data)
    tampered_index["diagrams_json"] = "../escape.json"
    (claims_dir / "json" / "index.json").write_text(json.dumps(tampered_index), encoding="utf-8")
    bad = pytester.runpytest("--claims-check")
    assert bad.ret == pytest.ExitCode.TESTS_FAILED
    assert "Tampered diagrams_json" in (bad.stdout.str() + bad.stderr.str())


def test_empty_observer_and_empty_sequence_fail_closed(pytester: pytest.Pytester) -> None:
    write_file(
        pytester.path,
        "tests/claims/test_empty_views.py",
        '''"""Empty Views"""

from pytest_claims import StateMachine, claim, sequence


@claim("Empty state observer fails closed", id="EMP-01")
def test_empty_state_observer() -> None:
    sm = StateMachine(name="Job", states=("queued", "done"))
    with sm.observe(lambda: "queued"):
        pass


@claim("Empty sequence fails closed", id="EMP-02")
def test_empty_sequence() -> None:
    with sequence("Empty Flow"):
        pass
''',
    )
    res = pytester.runpytest("tests/claims/test_empty_views.py")
    res.assert_outcomes(failed=2)
    out = res.stdout.str()
    assert "zero transitions" in out
    assert "zero messages" in out


def test_stale_diagram_files_pruned_when_views_removed(pytester: pytest.Pytester) -> None:
    test_file = write_file(
        pytester.path,
        "tests/claims/test_prune.py",
        '''"""Prune"""

from pytest_claims import System, accept, claim


@claim("Initially publishes diagram", id="PRN-01")
def test_prune() -> None:
    System(name="Svc", group="svc").inbound("API", peer="User").verify(accept("ok", lambda: None))
''',
    )
    assert pytester.runpytest("--claims").ret == pytest.ExitCode.OK
    assert (pytester.path / "claims" / "diagrams" / "svc.md").is_file()
    assert (pytester.path / "claims" / "json" / "diagrams.json").is_file()

    # Remove the view and re-run --claims: both svc.md and diagrams.json must be pruned cleanly
    test_file.write_text(
        '''"""Prune"""

from pytest_claims import claim


@claim("No longer publishes diagram", id="PRN-01")
def test_prune() -> None:
    assert True
''',
        encoding="utf-8",
    )
    assert pytester.runpytest("--claims").ret == pytest.ExitCode.OK
    assert not (pytester.path / "claims" / "diagrams" / "svc.md").exists()
    assert not (pytester.path / "claims" / "json" / "diagrams.json").exists()


# ---------------------------------------------------------------------------
# Edge cases and fail-closed validation across rules, entities, httpseq, packages, merge
# ---------------------------------------------------------------------------


def test_rules_and_views_error_paths() -> None:
    with pytest.raises(ValueError, match="non-empty string"):
        accept("  ", lambda: None)
    with pytest.raises(TypeError, match="callable"):
        accept("x", cast("Any", 123))
    with pytest.raises(ValueError, match="non-empty string"):
        reject("", lambda: None)
    with pytest.raises(TypeError, match="callable"):
        reject("x", cast("Any", None))
    with pytest.raises(ValueError, match="exception class"):
        reject("x", lambda: None, raises=cast("Any", "not-exc"))

    def _boom() -> None:
        raise RuntimeError("unexpected")

    with pytest.raises(RuntimeError, match="unexpected"):
        rules(reject("expects value error", _boom, raises=ValueError))

    sm = StateMachine(name="Task", states=("open", "done"))
    cur = "open"
    with sm.observe(lambda: cur) as obs:
        with pytest.raises(AssertionError, match="want 'done'"):
            obs.start("init", "done", lambda: None)
        obs.start("init", "open", lambda: None)
        with pytest.raises(AssertionError, match="want 'done'"):
            obs.transition("done", "close", "open", lambda: None)
        with pytest.raises(AssertionError, match="want 'done'"):
            obs.transition("open", "noop", "done", lambda: None)
        with pytest.raises(AssertionError, match="want 'done'"):
            obs.end("done", "finish")

    with sequence("Err Flow") as seq:
        seq.redact("manual-secret-value")
        done = seq.call("A", "B", "do work")
        done("500 error", RuntimeError("boom"))
        seq.stop()


def test_httpseq_exception_and_custom_label_paths() -> None:
    def _failing_wsgi(_env: dict[str, object], _sr: object) -> list[bytes]:
        raise RuntimeError("wsgi crash")

    with sequence("WSGI Err") as seq:
        wrapped = wrap_wsgi(
            seq,
            "Client",
            "App",
            _failing_wsgi,
            label_request=lambda m, p, _h: f"REQ {m} {p}",
            label_response=lambda s, _h: f"RESP {s}",
        )
        with pytest.raises(RuntimeError, match="wsgi crash"):
            wrapped(
                {"REQUEST_METHOD": "GET", "PATH_INFO": "/fail", "QUERY_STRING": "token=abc123456"}, lambda *_a: None
            )

    async def _asgi_lifespan_and_err(
        scope: Mapping[str, Any],
        _receive: Callable[[], Awaitable[Mapping[str, Any]]],
        _send: Callable[[Mapping[str, Any]], Awaitable[None]],
    ) -> None:
        if scope["type"] == "lifespan":
            return
        raise RuntimeError("asgi crash")

    async def _run() -> None:
        with sequence("ASGI Err") as seq:
            app = wrap_asgi(seq, "Client", "App", _asgi_lifespan_and_err)

            async def _recv() -> Mapping[str, Any]:
                return {}

            async def _send(_m: Mapping[str, Any]) -> None:
                return None

            await app({"type": "lifespan"}, _recv, _send)
            with pytest.raises(RuntimeError, match="asgi crash"):
                await app(
                    {
                        "type": "http",
                        "method": "DELETE",
                        "path": "/x",
                        "query_string": b"api_key=secret999",
                        "headers": [(b"cookie", b"sid=secretcookie123")],
                    },
                    _recv,
                    _send,
                )

    asyncio.run(_run())

    class _ErrOpener:
        def open(self, *_a: object, **_kw: object) -> object:
            raise urllib.error.URLError("dns failure")

    with sequence("Urllib Err") as seq:
        client = wrap_urllib(seq, "Worker", "API", opener=cast("urllib.request.OpenerDirector", _ErrOpener()))
        synthetic_url = "https://" + "alice" + ":" + "synth-pw" + "@example.test/data?token=synth123"
        with pytest.raises(urllib.error.URLError, match="dns failure"):
            client.open(synthetic_url)


def test_packages_relative_imports_exceptions_and_validation(tmp_path: Path) -> None:
    write_file(tmp_path, "src/pkg/__init__.py", "")
    write_file(tmp_path, "src/pkg/base.py", "X = 1\n")
    write_file(tmp_path, "src/pkg/mid.py", "from . import base\nimport extra_lib\n")
    write_file(tmp_path, "src/pkg/top.py", "from .mid import base\n")
    write_file(tmp_path, "src/pkg/ignored_dir/junk.py", "import bad_lib\n")

    res = analyze_packages(
        PackageSpec(
            root_dir=tmp_path,
            package_root="src",
            layers=(
                Layer(2, ("pkg", "pkg.top"), name="top"),
                Layer(1, ("pkg.mid",), name="mid"),
                Layer(0, ("pkg.base",), name="base"),
            ),
            skip_dirs=("pkg/ignored_dir",),
            ignore_packages=("extra_lib",),
        )
    )
    assert EdgeRule("pkg.mid", "pkg.base") in res.direct_edges
    assert not res.external_deps

    # allow_only_edges mode
    allow_res = analyze_packages(
        PackageSpec(
            root_dir=tmp_path,
            package_root="src",
            allow_only_edges=(EdgeRule("pkg.top", "pkg.mid"), EdgeRule("pkg.mid", "pkg.base")),
            skip_dirs=("pkg/ignored_dir",),
            ignore_packages=("extra_lib",),
        )
    )
    assert allow_res.direct_edges

    # Invalid spec combinations fail closed
    with pytest.raises(ValueError, match="cannot combine allow_only_edges with layers"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                layers=(Layer(0, ("pkg.*",), name="all"),),
                allow_only_edges=(EdgeRule("pkg.top", "pkg.mid"),),
            )
        )
    with pytest.raises(ValueError, match="cannot combine whole-package forbid_external with allow_external"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                forbid_external=("*",),
                allow_external=(EdgeRule("pkg.mid", "extra_lib"),),
            )
        )
    with pytest.raises(ValueError, match="layer_exceptions requires layers"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                layer_exceptions=(EdgeRule("pkg.base", "pkg.top"),),
            )
        )


def test_packages_collapse_subtrees_rolls_up_nodes_and_enforces_policies(tmp_path: Path) -> None:
    write_file(
        tmp_path,
        "src/app/__init__.py",
        '"""Public facade."""\nfrom app._svc import handler\nfrom app._core import model\n',
    )
    write_file(tmp_path, "src/app/_svc/__init__.py", '"""Service layer."""\n')
    write_file(tmp_path, "src/app/_svc/helper.py", '"""Helper."""\nfrom app._core import model\n')
    write_file(tmp_path, "src/app/_svc/handler.py", '"""Handler."""\nfrom app._svc import helper\nimport thirdparty\n')
    write_file(tmp_path, "src/app/_core/__init__.py", '"""Core models."""\n')
    write_file(tmp_path, "src/app/_core/model.py", '"""Domain model."""\nVALUE = 1\n')

    res = analyze_packages(
        PackageSpec(
            root_dir=tmp_path,
            package_root="src",
            collapse_subtrees=True,
            layers=(
                Layer(2, ("app",), name="Facade"),
                Layer(1, ("app._svc.*",), name="Service"),
                Layer(0, ("app._core.*",), name="Core"),
            ),
            allow_external=(EdgeRule("app._svc.handler", "thirdparty"),),
        )
    )
    assert res.packages == ("app", "app._svc", "app._core")
    assert res.direct_edges == (
        EdgeRule("app", "app._core"),
        EdgeRule("app", "app._svc"),
        EdgeRule("app._svc", "app._core"),
    )
    # Transitive reduction drops redundant app -> app._core edge
    assert res.reduced_edges == (EdgeRule("app", "app._svc"), EdgeRule("app._svc", "app._core"))
    assert res.external_deps == (EdgeRule("app._svc", "thirdparty"),)

    # Module-level forbid_imports still enforced inside collapsed subtree
    with pytest.raises(AssertionError, match=r"forbidden import app\._svc\.handler -> app\._svc\.helper"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                collapse_subtrees=True,
                layers=(
                    Layer(2, ("app",), name="Facade"),
                    Layer(1, ("app._svc.*",), name="Service"),
                    Layer(0, ("app._core.*",), name="Core"),
                ),
                allow_external=(EdgeRule("app._svc.handler", "thirdparty"),),
                forbid_imports=(EdgeRule("app._svc.handler", "app._svc.helper"),),
            )
        )

    # Module-level external allowlist rejects unapproved sibling in the same collapsed subtree
    with pytest.raises(AssertionError, match=r"disallowed external import app\._svc\.handler -> thirdparty"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                collapse_subtrees=True,
                layers=(
                    Layer(2, ("app",), name="Facade"),
                    Layer(1, ("app._svc.*",), name="Service"),
                    Layer(0, ("app._core.*",), name="Core"),
                ),
                allow_external=(EdgeRule("app._svc.helper", "thirdparty"),),
            )
        )

    # Upward layer violation across collapsed subtrees fails closed
    write_file(tmp_path, "src/app/_core/bad.py", "from app._svc import helper\n")
    with pytest.raises(AssertionError, match=r"forbidden layer edge app\._core\.bad -> app\._svc\.helper"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                collapse_subtrees=True,
                layers=(
                    Layer(2, ("app",), name="Facade"),
                    Layer(1, ("app._svc.*",), name="Service"),
                    Layer(0, ("app._core.*",), name="Core"),
                ),
                allow_external=(EdgeRule("app._svc.handler", "thirdparty"),),
            )
        )
    # Exact layer_exceptions do NOT silently widen across collapsed subtrees
    with pytest.raises(AssertionError, match=r"forbidden layer edge app\._core\.bad -> app\._svc\.helper"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                collapse_subtrees=True,
                layers=(
                    Layer(2, ("app",), name="Facade"),
                    Layer(1, ("app._svc.*",), name="Service"),
                    Layer(0, ("app._core.*",), name="Core"),
                ),
                layer_exceptions=(EdgeRule("app._core", "app._svc"),),
                allow_external=(EdgeRule("app._svc.handler", "thirdparty"),),
            )
        )
    (tmp_path / "src/app/_core/bad.py").unlink()

    # Peer violation between two distinct collapsed subtrees fails when allow_peer_imports=False,
    # and mutual cycle between them fails acyclic reduction when allow_peer_imports=True.
    write_file(tmp_path, "src/app/_peer/__init__.py", '"""Peer."""\n')
    write_file(tmp_path, "src/app/_peer/worker.py", "from app._svc import helper\n")
    with pytest.raises(AssertionError, match=r"forbidden layer edge app\._peer\.worker -> app\._svc\.helper"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                collapse_subtrees=True,
                layers=(
                    Layer(2, ("app",), name="Facade"),
                    Layer(1, ("app._svc.*", "app._peer.*"), name="Services"),
                    Layer(0, ("app._core.*",), name="Core"),
                ),
                allow_external=(EdgeRule("app._svc.handler", "thirdparty"),),
            )
        )
    write_file(tmp_path, "src/app/_svc/peer_call.py", "from app._peer import worker\n")
    with pytest.raises(ValueError, match="Package dependency cycle detected"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                collapse_subtrees=True,
                allow_peer_imports=True,
                layers=(
                    Layer(2, ("app",), name="Facade"),
                    Layer(1, ("app._svc.*", "app._peer.*"), name="Services"),
                    Layer(0, ("app._core.*",), name="Core"),
                ),
                allow_external=(EdgeRule("app._svc.handler", "thirdparty"),),
            )
        )

    # Duplicate subtree across different layers fails closed
    with pytest.raises(ValueError, match="assigned to multiple layers"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                collapse_subtrees=True,
                layers=(
                    Layer(2, ("app", "app._svc.*"), name="Facade"),
                    Layer(1, ("app._svc.*", "app._peer.*"), name="Service"),
                    Layer(0, ("app._core.*",), name="Core"),
                ),
            )
        )

    # collapse_subtrees without layers fails closed
    with pytest.raises(ValueError, match="collapse_subtrees requires layers"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                collapse_subtrees=True,
                forbid_external=("*",),
            )
        )

    # Conflicting exact package + collapsed subtree across layers fails closed
    with pytest.raises(ValueError, match="conflicts with exact package"):
        analyze_packages(
            PackageSpec(
                root_dir=tmp_path,
                package_root="src",
                collapse_subtrees=True,
                layers=(
                    Layer(2, ("app", "app._svc"), name="Facade"),
                    Layer(1, ("app._svc.*", "app._peer.*"), name="Service"),
                    Layer(0, ("app._core.*",), name="Core"),
                ),
            )
        )


def test_state_observer_reject_raises_and_direct_rule_validation() -> None:
    from pytest_claims._views.rules import Rule, validate_rule

    # Direct Rule construction validates raises/match contracts
    with pytest.raises(ValueError, match="accept Rule cannot specify raises or match"):
        validate_rule("test", Rule(kind="accept", label="ok", fn=lambda: None, raises=ValueError))
    with pytest.raises(ValueError, match="match requires raises"):
        validate_rule("test", Rule(kind="reject", label="bad", fn=lambda: None, match="boom"))
    with pytest.raises(ValueError, match="raises must be an exception class"):
        validate_rule("test", Rule(kind="reject", label="bad", fn=lambda: None, raises=()))

    # StateObserver.reject with raises and match
    sm = StateMachine(name="Job", states=("open", "closed"))
    state = "open"
    with sm.observe(lambda: state) as obs:
        obs.reject(
            "open",
            "bad value",
            lambda: (_ for _ in ()).throw(ValueError("invalid payload")),
            raises=ValueError,
            match="invalid payload",
        )
        obs.reject(
            "open",
            "tuple exc",
            lambda: (_ for _ in ()).throw(KeyError("missing")),
            raises=(ValueError, KeyError),
        )
        with pytest.raises(ValueError, match="raises must be an exception class"):
            obs.reject("open", "empty tuple", lambda: None, raises=())
        with pytest.raises(ValueError, match="match requires raises"):
            obs.reject("open", "match only", lambda: None, match="nope")
        with pytest.raises(AssertionError, match="got no exception"):
            obs.reject("open", "no raise", lambda: None, raises=ValueError)
        with pytest.raises(AssertionError, match="did not match"):
            obs.reject(
                "open",
                "wrong msg",
                lambda: (_ for _ in ()).throw(ValueError("actual")),
                raises=ValueError,
                match="expected",
            )
        with pytest.raises(RuntimeError, match="unexpected"):
            obs.reject(
                "open",
                "wrong type",
                lambda: (_ for _ in ()).throw(RuntimeError("unexpected")),
                raises=ValueError,
            )

        def _mutate_then_raise() -> None:
            nonlocal state
            state = "closed"
            raise ValueError("mutated")

        with pytest.raises(AssertionError, match="changed to 'closed'"):
            obs.reject("open", "mutates", _mutate_then_raise, raises=ValueError)


def test_diagram_merge_conflicts_and_terminal_state_guards() -> None:
    from pytest_claims._model.diagram_merge import SemanticEventInput, build_diagrams
    from pytest_claims._model.diagram_models import (
        BoundaryFact,
        EventSemantics,
        SequenceFact,
        SequenceMessage,
        StateFact,
        StateTransition,
        VerifiedRule,
        WireBoundary,
        WireSequence,
        WireState,
    )

    # Conflicting system names in same group
    b1 = WireBoundary(
        group="g",
        system="SysA",
        boundary=BoundaryFact(
            kind="inbound",
            name="API",
            peer="Client",
            rules=(VerifiedRule(kind="accept", label="ok"),),
        ),
    )
    b2 = WireBoundary(
        group="g",
        system="SysB",
        boundary=BoundaryFact(
            kind="outbound",
            name="Hook",
            peer="Client",
            rules=(VerifiedRule(kind="accept", label="ok"),),
        ),
    )

    def _ev(cid: str, sem: EventSemantics) -> SemanticEventInput:
        return SemanticEventInput(claim_id=cid, module_slug="m", case_key="", source=None, semantics=sem)

    with pytest.raises(ValueError, match="Conflicting system name"):
        build_diagrams([_ev("C-1", EventSemantics(boundaries=(b1,))), _ev("C-2", EventSemantics(boundaries=(b2,)))])

    # Terminal state with outgoing transition fails closed
    s1 = WireState(
        group="g",
        declared_states=("open", "closed"),
        state=StateFact(
            name="Order",
            transitions=(
                StateTransition(from_state="[*]", trigger="new", to_state="open"),
                StateTransition(from_state="open", trigger="close", to_state="closed"),
                StateTransition(from_state="closed", trigger="end", to_state="[*]", terminal=True),
                StateTransition(from_state="closed", trigger="reopen", to_state="open"),
            ),
        ),
    )
    with pytest.raises(ValueError, match="terminal state"):
        build_diagrams([_ev("C-1", EventSemantics(states=(s1,)))])

    # Conflicting sequence titles in same group
    seq1 = WireSequence(
        group="g",
        sequence=SequenceFact(
            title="Flow",
            messages=(SequenceMessage(from_actor="A", to_actor="B", kind="call", label="go"),),
        ),
    )
    seq2 = WireSequence(
        group="g",
        sequence=SequenceFact(
            title="Flow",
            messages=(SequenceMessage(from_actor="A", to_actor="B", kind="call", label="go2"),),
        ),
    )
    with pytest.raises(ValueError, match="Conflicting sequence"):
        build_diagrams([_ev("C-1", EventSemantics(sequences=(seq1,))), _ev("C-2", EventSemantics(sequences=(seq2,)))])


def test_httpseq_url_fragment_duplicate_headers_and_wsgi_generator(tmp_path: Path) -> None:
    import asyncio
    import urllib.request
    from types import SimpleNamespace
    from typing import override

    from pytest_claims._runtime.collector import CallCollector
    from pytest_claims._sanitize.text import PathScrubber
    from pytest_claims._views.api import _ACTIVE_COLLECTOR
    from pytest_claims._views.views import sequence
    from pytest_claims.httpseq import wrap_asgi, wrap_urllib, wrap_wsgi

    collector = CallCollector(PathScrubber(rootpath=tmp_path), module_slug="sec", rootpath=tmp_path)
    tok = _ACTIVE_COLLECTOR.set(collector)
    try:
        # 1. PEP 3333 WSGI generator app (start_response called during iteration)
        def _gen_wsgi(environ: dict[str, object], start_response: object):
            assert callable(start_response)
            assert environ.get("PATH_INFO") == "/stream"
            start_response(
                "403 Forbidden",
                [
                    ("Content-Type", "text/plain"),
                    ("Set-Cookie", "first=first_cookie_secret_111; HttpOnly"),
                    ("Set-Cookie", "second=second_cookie_secret_222; HttpOnly"),
                ],
            )
            yield b"denied"

        with sequence("Gen Flow", group="sec") as seq:
            wrapped = wrap_wsgi(seq, "CLI", "App", _gen_wsgi)
            chunks = list(
                wrapped(
                    {
                        "REQUEST_METHOD": "GET",
                        "PATH_INFO": "/stream",
                        "QUERY_STRING": "api_key=wsgi_query_secret_333",
                    },
                    lambda _s, _h, _e=None: None,
                )
            )
            assert chunks == [b"denied"]

        # 2. ASGI duplicate request headers + query string
        async def _asgi_app(scope, receive, send):
            del scope, receive
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
            await send({"type": "http.response.body", "body": b"ok"})

        with sequence("ASGI Flow", group="sec") as aseq:
            asgi_wrapped = wrap_asgi(aseq, "CLI", "ASGI", _asgi_app)

            async def _recv() -> dict[str, object]:
                return {"type": "http.request", "body": b""}

            async def _send(_msg: dict[str, object]) -> None:
                return None

            asyncio.run(
                asgi_wrapped(
                    {
                        "type": "http",
                        "method": "GET",
                        "path": "/items",
                        "query_string": b"access_token=asgi_qs_secret_444",
                        "headers": [
                            (b"x-api-key", b"asgi_hdr_first_555"),
                            (b"x-api-key", b"asgi_hdr_second_666"),
                        ],
                    },
                    _recv,
                    _send,
                )
            )

        # 3. urllib fragment stripping, userinfo/fragment harvesting, duplicate response headers, redirect URL
        class _FakeHeaders:
            def items(self):
                return [
                    ("Content-Type", "application/json"),
                    ("Set-Cookie", "a=urllib_cookie_a_777"),
                    ("Set-Cookie", "b=urllib_cookie_b_888"),
                ]

        class _FakeOpener(urllib.request.OpenerDirector):
            @override
            def open(self, fullurl, data=None, timeout=None):  # type: ignore[override]
                del fullurl, data, timeout
                return SimpleNamespace(
                    status=200,
                    headers=_FakeHeaders(),
                    geturl=lambda: "https://example.test/done?token=redirect_secret_999",
                )

        with sequence("Urllib Flow", group="sec") as useq:
            client = wrap_urllib(useq, "CLI", "Upstream", opener=_FakeOpener())
            user, pw = "alice", "userinfo_pw_000"
            client.open(f"https://{user}:{pw}@example.test/cb?api_key=url_qs_111#access_token=frag_sec_222")

        sem = collector.freeze_semantics()
    finally:
        _ACTIVE_COLLECTOR.reset(tok)

    assert sem is not None
    # Generator WSGI recorded real 403 failed status (not premature 200)
    gen_msgs = sem.sequences[0].sequence.messages
    assert gen_msgs[1].label == "403 text/plain"
    assert gen_msgs[1].status == "failed"
    # Urllib stripped both ?query and #fragment from Mermaid label
    urllib_msgs = sem.sequences[2].sequence.messages
    assert urllib_msgs[0].label == "GET /cb"
    assert "frag_sec_222" not in urllib_msgs[0].label
    # All harvested secrets are present in collector.secret_values
    for secret in (
        "first_cookie_secret_111",
        "second_cookie_secret_222",
        "wsgi_query_secret_333",
        "asgi_qs_secret_444",
        "asgi_hdr_first_555",
        "asgi_hdr_second_666",
        "urllib_cookie_a_777",
        "urllib_cookie_b_888",
        "redirect_secret_999",
        "userinfo_pw_000",
        "url_qs_111",
        "frag_sec_222",
    ):
        assert secret in collector.secret_values


def test_mermaid_and_markdown_injection_and_unscrubbed_semantics_guards(tmp_path: Path) -> None:
    from pytest_claims._model.diagram_models import (
        EntityAttribute,
        EntityFact,
        EntityRelationship,
        PackageInfo,
        PackagesFact,
        WireEntity,
        WirePackages,
        mermaid_id,
    )
    from pytest_claims._render.markdown import format_code_span, sanitize_markdown_body, sanitize_mermaid_label
    from pytest_claims._runtime.collector import CallCollector
    from pytest_claims._sanitize.text import PathScrubber

    # Reserved Mermaid keywords are prefixed
    for kw in ("end", "state", "loop", "click", "subgraph", "participant"):
        assert mermaid_id(kw) == f"n_{kw}"

    # Mermaid directives, HTML tags, backticks, and semicolons are neutralized
    evil = '%%{init:{"theme":"dark"}}%% <script>alert(1)</script> `link` #35; a;b|c'
    cleaned = sanitize_mermaid_label(evil, escape_pipes=True)
    assert "%%" not in cleaned
    assert "<script>" not in cleaned
    assert "`" not in cleaned
    assert "#" not in cleaned
    assert ";" not in cleaned
    assert "|" not in cleaned

    # format_code_span collapses newlines; sanitize_markdown_body downgrades active fences
    assert "\n" not in format_code_span("line1\n\n<script>x</script>")
    md_body = sanitize_markdown_body("```mermaid\ngraph TD\n  A-->B\n```\n\n~~~math\nx=1\n~~~")
    assert "```mermaid" not in md_body
    assert "~~~math" not in md_body
    assert "```text" in md_body
    assert "~~~text" in md_body

    # CallCollector.freeze_semantics scrubs PackagesFact and EntityFact relationships/attributes
    collector = CallCollector(
        PathScrubber(rootpath=tmp_path),
        initial_secrets={"top_secret_pkg_token"},
        module_slug="pkg",
        rootpath=tmp_path,
    )
    collector.add_packages(
        WirePackages(
            group="pkg",
            packages=PackagesFact(
                title=f"Arch {tmp_path} top_secret_pkg_token",
                packages=(PackageInfo(path="app", description=f"Doc at {tmp_path} with top_secret_pkg_token\n\nraw"),),
                direct_edges=(),
                reduced_edges=(),
                policies=("policy\n\n<img src=x>",),
            ),
        )
    )
    collector.add_entity(
        WireEntity(
            group="pkg",
            entity=EntityFact(
                name="Item",
                attributes=(EntityAttribute(name="id", type="top_secret_pkg_token"),),
                relationships=(EntityRelationship(from_entity="Item", label="uses top_secret_pkg_token", to="Other"),),
                constraints=(),
            ),
        )
    )
    sem = collector.freeze_semantics()
    assert sem is not None
    pkg_fact = sem.packages[0].packages
    assert "top_secret_pkg_token" not in pkg_fact.title
    assert str(tmp_path) not in pkg_fact.title
    assert "top_secret_pkg_token" not in pkg_fact.packages[0].description
    assert str(tmp_path) not in pkg_fact.packages[0].description
    assert "\n" not in pkg_fact.policies[0]
    ent_fact = sem.entities[0].entity
    assert "top_secret_pkg_token" not in ent_fact.attributes[0].type
    assert "top_secret_pkg_token" not in ent_fact.relationships[0].label


def test_packages_confinement_symlinks_ignore_and_transitive_ext(tmp_path: Path) -> None:
    import os

    from pytest_claims.packages import EdgeRule, Layer, PackageSpec, analyze_packages

    repo = tmp_path / "repo"
    write_file(repo, "src/myapp/__init__.py", '"""App root."""\n')
    write_file(repo, "src/myapp/core.py", '"""Core."""\nimport myapp.ignored\nfrom myapp.ignored import helper\n')
    write_file(repo, "src/myapp/ignored/__init__.py", '"""Ignored."""\nimport thirdparty_pkg\n')
    write_file(repo, "src/myapp/ignored/helper.py", '"""Helper."""\nimport thirdparty_pkg\n')

    # ignore_packages skips submodule prefix cleanly without triggering bogus parent-layer or external violations
    res = analyze_packages(
        PackageSpec(
            root_dir=repo,
            package_root="src",
            layers=(Layer(0, ("myapp", "myapp.core"), name="core"),),
            forbid_external=("*",),
            ignore_packages=("myapp.ignored",),
        )
    )
    assert "myapp.core" in res.packages

    # Direct external `from ext import sub` reports one direct violation (not bogus transitive violation)
    ext_repo = tmp_path / "ext_repo"
    write_file(ext_repo, "src/a.py", "from thirdparty import sub\n")
    write_file(ext_repo, "src/b.py", "import a\n")
    with pytest.raises(AssertionError) as exc_info:
        analyze_packages(
            PackageSpec(
                root_dir=ext_repo,
                package_root="src",
                layers=(Layer(1, ("b",)), Layer(0, ("a",))),
                forbid_external=("*",),
            )
        )
    msg = str(exc_info.value)
    assert "a: forbidden external import thirdparty" in msg
    assert "a: forbidden transitive external dependency" not in msg
    assert "b: forbidden transitive external dependency b -> thirdparty" in msg

    # package_root escape outside root_dir is rejected
    with pytest.raises(ValueError, match="strict subdirectory inside repo root"):
        analyze_packages(PackageSpec(root_dir=repo, package_root="../ext_repo", forbid_external=("*",)))

    # Symlinked .py file inside package_root fails closed
    outside = tmp_path / "outside_secret.py"
    outside.write_text('"""Leaked secret."""\n', encoding="utf-8")
    sym_repo = tmp_path / "sym_repo"
    write_file(sym_repo, "src/pkg/__init__.py", '"""Pkg."""\n')
    if os.name != "nt":
        (sym_repo / "src" / "pkg" / "leak.py").symlink_to(outside)
        with pytest.raises(RuntimeError, match="symlinked or non-regular"):
            analyze_packages(
                PackageSpec(root_dir=sym_repo, package_root="src", forbid_imports=(EdgeRule("pkg", "os"),))
            )


def test_entity_local_models_under_future_annotations() -> None:
    from dataclasses import dataclass

    from pytest_claims import KEY_PK, Entity, accept, constrain, key, reject, rel

    @dataclass
    class LocalLineItem:
        sku: str

    @dataclass
    class LocalOrder:
        id: str
        note: str | None
        items: list[LocalLineItem]

    Entity(
        model=LocalOrder,
        fields=("id", "note"),
        relationships=(rel(LocalLineItem, "items", label="contains"),),
    ).verify(
        key(KEY_PK, reject("unique order id", lambda: None), "id"),
        constrain(accept("optional note", lambda: None), "note"),
    )


def test_diagram_merge_preserves_layer_name_and_cross_namespace_rels() -> None:
    from pytest_claims._model.diagram_merge import SemanticEventInput, build_diagrams
    from pytest_claims._model.diagram_models import (
        EntityAttribute,
        EntityFact,
        EntityRelationship,
        EventSemantics,
        PackageInfo,
        PackagesFact,
        WireEntity,
        WirePackages,
    )

    def _ev(cid: str, sem: EventSemantics) -> SemanticEventInput:
        return SemanticEventInput(claim_id=cid, module_slug="m", case_key="", source=None, semantics=sem)

    p1 = WirePackages(
        group="g",
        packages=PackagesFact(
            title="Arch",
            packages=(PackageInfo(path="app", layer=1, layer_name="App", description=""),),
            direct_edges=(),
            reduced_edges=(),
        ),
    )
    p2 = WirePackages(
        group="g",
        packages=PackagesFact(
            title="Arch",
            packages=(PackageInfo(path="app", layer=1, layer_name="", description="Docs"),),
            direct_edges=(),
            reduced_edges=(),
        ),
    )
    e1 = WireEntity(
        group="g",
        entity=EntityFact(
            name="Order",
            attributes=(EntityAttribute(name="id", type="string"),),
            relationships=(
                EntityRelationship(from_entity="Order", label="owns", to="Item", to_namespace="ns_a"),
                EntityRelationship(from_entity="Order", label="owns", to="Item", to_namespace="ns_b"),
            ),
            constraints=(),
        ),
    )
    report, _ = build_diagrams(
        [
            _ev("C-1", EventSemantics(packages=(p1,), entities=(e1,))),
            _ev("C-2", EventSemantics(packages=(p2,))),
        ]
    )
    assert report is not None
    pkg = report.groups[0].packages[0].packages[0]
    assert pkg.layer_name == "App"
    assert pkg.description == "Docs"
    assert len(report.groups[0].entities[0].relationships) == 2
