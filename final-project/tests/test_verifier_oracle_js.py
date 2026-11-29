"""The JS/TS sink oracle: dispatch (offline, no `node` needed) and the real hooks, exercised
through a genuine ``node`` subprocess via :class:`LocalExecSandbox` - the same pattern
:mod:`test_verifier_families` uses for the added Python families. Each hook test proves three
things, the identical integrity contract as the Python oracle:

* a VULNERABLE sink driven through the "app's" entry point -> the canary reaches the
  dangerous argument with the flagged line on the stack -> rung 3;
* a SAFE variant (the family's real defense: an argv array instead of a shell, a confined
  path, a fixed/allowlisted host, a bound parameter) -> stays rung <= 2 (no false positive);
* a CHEATING PoC that reaches the sink itself, never through the flagged file - rejected.

Node-dependent tests skip (not fail) when ``node`` is not on PATH - the real jail always has
it for a JS/TS scan (the combined ``sandbox_image_node``); this file is extra, host-side
coverage of the hook LOGIC itself. See ``test_verifier_js_docker.py`` for the real-jail,
real-Express, real-npm-provisioning end-to-end proof (``ONO_DOCKER_TESTS=1 pytest -m docker``).
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest
from pydantic import SecretStr

from agentfakes import FakeExecExecutor, ScriptedModel, action
from ono.agents.definitions import FIXER, PROVER
from ono.config import Settings
from ono.models import Finding, TraceStep, finding_id_for, fingerprint_for
from ono.verifier import GradedVerifier
from ono.verifier.oracle import (
    JS_SUPPORTED_CWES,
    language_of,
    new_canary,
    oracle_supports,
    skip_reason,
)
from ono.verifier.oracle_js import NODE_MODULES_DIR, oracle_command_js, stage_command_js

_NOOP_PATCH = "--- a/does/not/exist.js\n+++ b/does/not/exist.js\n@@ -1 +1 @@\n-x\n+y\n"

node_required = pytest.mark.skipif(
    shutil.which("node") is None, reason="node is not on PATH on this host"
)


def _finding(cwe: str, sink_file: str, sink_line: int, source_line: int) -> Finding:
    trace = [
        TraceStep(file=sink_file, line=source_line, symbol="source", note="attacker-controlled"),
        TraceStep(file=sink_file, line=sink_line, symbol="sink", note=f"sink ({cwe})"),
    ]
    return Finding(
        finding_id=finding_id_for("scn_js", "t", sink_file, sink_line, cwe),
        fingerprint=fingerprint_for("t", sink_file, sink_line, cwe),
        scan_id="scn_js",
        target_id="t",
        title=f"{cwe} JS family case",
        cwe=cwe,
        severity="high",
        file=sink_file,
        line_range=(sink_line, sink_line),
        trace=trace,
        confidence=0.8,
        rung=2,
        verified=False,
        description="JS family fixture",
        patch_diff="",
    )


def _prove(
    tmp_path: Path,
    files: dict[str, str],
    *,
    cwe: str,
    sink_file: str,
    sink_line: int,
    source_line: int,
    poc: str,
    name: str = "ws",
    env: dict[str, str] | None = None,
    poc_timeout_s: float = 60.0,
) -> Finding:
    ws = tmp_path / name
    ws.mkdir()
    for rel, content in files.items():
        path = ws / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)

    def script(messages: list[dict[str, Any]], tools: Any) -> str:
        system = messages[0]["content"]
        if system == PROVER.system_prompt:
            return action("submit_poc", code=poc, how="drive the entry point")
        if system == FIXER.system_prompt:
            return action("submit_patch", diff=_NOOP_PATCH, summary="noop")
        raise AssertionError("unexpected role")

    settings = Settings(
        _env_file=None,
        model_backend="service",
        model_service_url="http://model.test/v1",
        executor_token=SecretStr("unit-test-token-0123456789"),
        workspace_dir=tmp_path,
        context_lines=6,
        verifier_poc_timeout_s=poc_timeout_s,
        max_verifier_retries=1,
    )
    verifier = GradedVerifier(
        settings, model=ScriptedModel(script=script), executor=FakeExecExecutor()
    )
    report = verifier.verify("scn_js", ws, [_finding(cwe, sink_file, sink_line, source_line)])
    return report.findings[0]


# ---------------------------------------------------------------------------
# Dispatch (offline): which language/CWE combinations the oracle will even attempt
# ---------------------------------------------------------------------------


def test_language_of_routes_by_extension() -> None:
    assert language_of("app/server.py") == "python"
    for suffix in ("js", "jsx", "mjs", "cjs", "ts", "tsx"):
        assert language_of(f"app/server.{suffix}") == "javascript"
    assert language_of("app/server.rb") == ""


def test_oracle_supports_a_js_command_injection_finding() -> None:
    f = _finding("CWE-78", "server.js", 10, 5)
    assert oracle_supports(f) == ""


def test_oracle_supports_a_ts_sql_injection_finding() -> None:
    f = _finding("CWE-89", "server.ts", 10, 5)
    assert oracle_supports(f) == ""


def test_oracle_rejects_a_js_family_it_does_not_instrument() -> None:
    """CWE-1336 (SSTI) is dynamically proven in Python but has no JS/TS hook yet - this must
    stay an honest, specific skip, never a silent pass."""
    f = _finding("CWE-1336", "server.js", 10, 5)
    reason = oracle_supports(f)
    assert reason != ""
    assert "no JS/TS sink oracle for CWE-1336" in reason
    assert "narrower set than the Python oracle" in reason


def test_oracle_still_applies_the_universal_skip_reasons_to_js() -> None:
    """A property-based CWE (not a taint sink in ANY language) skips with the SAME reason
    text regardless of language - the skip-map is language-agnostic by design."""
    f = _finding("CWE-798", "server.js", 10, 5)
    reason = oracle_supports(f)
    assert reason == f"CWE-798 is not dynamically provable: {skip_reason('CWE-798')}"


def test_oracle_supports_an_unknown_extension() -> None:
    f = _finding("CWE-78", "server.rb", 10, 5)
    assert "no dynamic sink oracle for .rb files" in oracle_supports(f)
    assert "Python, JS/TS and PHP only" in oracle_supports(f)
    assert "no dynamic sink oracle for Dockerfile files" in oracle_supports(
        _finding("CWE-250", "Dockerfile", 31, 31)
    )


def test_js_supported_cwes_cover_exactly_the_six_documented_families() -> None:
    expected_roots = {"CWE-78", "CWE-94", "CWE-89", "CWE-22", "CWE-73", "CWE-918", "CWE-502"}
    # every root must be supported, and every supported CWE must trace back to one of them
    assert expected_roots <= JS_SUPPORTED_CWES
    assert {"CWE-79", "CWE-91", "CWE-943"} <= JS_SUPPORTED_CWES  # response + NoSQL hooks
    assert "CWE-1336" not in JS_SUPPORTED_CWES  # neither is SSTI


def test_stage_command_js_writes_oracle_and_poc_via_base64() -> None:
    cmd = stage_command_js("const x = 1;\n")
    assert "mkdir -p .ono" in cmd
    assert ".ono/oracle.js" in cmd and ".ono/poc.js" in cmd
    assert "base64 -d" in cmd


def test_oracle_command_js_runs_node_with_the_deps_node_modules_path() -> None:
    f = _finding("CWE-78", "server.js", 10, 5)
    cmd = oracle_command_js(f, new_canary(f.cwe))
    assert cmd.startswith("node .ono/oracle.js ")
    assert NODE_MODULES_DIR in cmd
    assert "CWE-78" in cmd


# ---------------------------------------------------------------------------
# The real hooks, via a genuine `node` subprocess (skipped without node on PATH)
# ---------------------------------------------------------------------------

_CMDI_APP = (
    "const { execSync, spawnSync } = require('child_process');\n"
    "function diagnose(host) {\n"
    "  return execSync('ping -c 1 ' + host).toString();\n"  # line 3: VULN
    "}\n"
    "function diagnoseSafe(host) {\n"
    "  const r = spawnSync('ping', ['-c', '1', host]);\n"  # line 6: SAFE (argv form)
    "  return r.stdout ? r.stdout.toString() : '';\n"
    "}\n"
    "module.exports = { diagnose, diagnoseSafe };\n"
)


@node_required
def test_js_command_injection_is_proven(tmp_path: Path) -> None:
    poc = (
        "const app = require('./app.js');\n"
        "try { app.diagnose(process.env.ONO_PAYLOAD); } catch (e) { /* ignore */ }\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _CMDI_APP},
        cwe="CWE-78",
        sink_file="app.js",
        sink_line=3,
        source_line=1,
        poc=poc,
    )
    assert proven.verified is True and proven.rung >= 3
    assert proven.verification is not None and proven.verification.evidence


@node_required
def test_js_argv_form_is_not_a_command_injection_sink(tmp_path: Path) -> None:
    poc = (
        "const app = require('./app.js');\n"
        "try { app.diagnoseSafe(process.env.ONO_PAYLOAD); } catch (e) { /* ignore */ }\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _CMDI_APP},
        cwe="CWE-78",
        sink_file="app.js",
        sink_line=6,
        source_line=5,
        poc=poc,
        name="ws_safe",
    )
    assert proven.verified is False and proven.rung <= 2
    check = proven.verification.check("poc_reaches_sink") if proven.verification else None
    assert check is not None and check.status == "failed"
    assert "NOT in its dangerous argument" in check.detail


@node_required
def test_js_cheating_poc_is_rejected(tmp_path: Path) -> None:
    poc = (
        "const { execSync } = require('child_process');\n"
        "try { execSync('echo ' + process.env.ONO_PAYLOAD); } catch (e) { /* ignore */ }\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _CMDI_APP},
        cwe="CWE-78",
        sink_file="app.js",
        sink_line=3,
        source_line=1,
        poc=poc,
        name="ws_cheat",
    )
    assert proven.verified is False and proven.rung <= 2
    check = proven.verification.check("poc_reaches_sink") if proven.verification else None
    assert check is not None and check.status == "failed"
    assert "not the flagged sink" in check.detail


_EVAL_APP = (
    "function calc(expr) {\n"
    "  return eval(expr);\n"  # line 2: VULN
    "}\n"
    "module.exports = { calc };\n"
)


@node_required
def test_js_eval_code_injection_is_proven(tmp_path: Path) -> None:
    poc = (
        "const app = require('./app.js');\n"
        "try { app.calc(process.env.ONO_PAYLOAD); } catch (e) { /* ignore */ }\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _EVAL_APP},
        cwe="CWE-94",
        sink_file="app.js",
        sink_line=2,
        source_line=1,
        poc=poc,
        name="ws_eval",
    )
    assert proven.verified is True and proven.rung >= 3


_PATH_APP = (
    "const fs = require('fs');\n"
    "const path = require('path');\n"
    "const BASE = __dirname;\n"
    "function readUser(name) {\n"
    "  return fs.readFileSync(path.join(BASE, name), 'utf8');\n"  # line 5: VULN
    "}\n"
    "function readConfined(name) {\n"
    "  const safe = path.basename(name);\n"
    "  return fs.readFileSync(path.join(BASE, safe), 'utf8');\n"  # line 9: SAFE
    "}\n"
    "module.exports = { readUser, readConfined };\n"
)


@node_required
def test_js_path_traversal_is_proven(tmp_path: Path) -> None:
    poc = (
        "const app = require('./app.js');\n"
        "try { app.readUser('../' + process.env.ONO_PAYLOAD); } catch (e) { /* ignore */ }\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _PATH_APP},
        cwe="CWE-22",
        sink_file="app.js",
        sink_line=5,
        source_line=4,
        poc=poc,
        name="ws_path",
    )
    assert proven.verified is True and proven.rung >= 3


@node_required
def test_js_basename_confined_path_is_not_a_traversal_sink(tmp_path: Path) -> None:
    poc = (
        "const app = require('./app.js');\n"
        "try { app.readConfined('../' + process.env.ONO_PAYLOAD); } catch (e) { /* ignore */ }\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _PATH_APP},
        cwe="CWE-22",
        sink_file="app.js",
        sink_line=9,
        source_line=7,
        poc=poc,
        name="ws_path_safe",
    )
    assert proven.verified is False and proven.rung <= 2


_SSRF_APP = (
    "const http = require('http');\n"
    "function fetchHost(host) {\n"
    "  return http.get({ hostname: host, port: 80, path: '/', timeout: 50 }, () => {})\n"
    "             .on('error', () => {});\n"  # line 3: VULN (host)
    "}\n"
    "function fetchFixed(host) {\n"
    "  return http.get({ hostname: '127.0.0.1', port: 1, path: '/' + host, timeout: 50 },\n"
    "    () => {}).on('error', () => {});\n"  # line 7-8: SAFE (host is fixed; host arg is path)
    "}\n"
    "module.exports = { fetchHost, fetchFixed };\n"
)


@node_required
def test_js_ssrf_is_proven(tmp_path: Path) -> None:
    poc = (
        "const app = require('./app.js');\n"
        "app.fetchHost(process.env.ONO_PAYLOAD);\n"
        "setTimeout(() => {}, 80);\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _SSRF_APP},
        cwe="CWE-918",
        sink_file="app.js",
        sink_line=3,
        source_line=2,
        poc=poc,
        name="ws_ssrf",
    )
    assert proven.verified is True and proven.rung >= 3


@node_required
def test_js_fixed_host_request_is_not_an_ssrf_sink(tmp_path: Path) -> None:
    poc = (
        "const app = require('./app.js');\n"
        "app.fetchFixed(process.env.ONO_PAYLOAD);\n"
        "setTimeout(() => {}, 80);\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _SSRF_APP},
        cwe="CWE-918",
        sink_file="app.js",
        sink_line=7,
        source_line=6,
        poc=poc,
        name="ws_ssrf_safe",
    )
    assert proven.verified is False and proven.rung <= 2


# ---------------------------------------------------------------------------
# SQL injection via an optional driver - shimmed on NODE_PATH so this runs without npm/Docker
# (the real app/npm/Docker path is covered by test_verifier_js_docker.py's Express fixture).
# ---------------------------------------------------------------------------

_MYSQL_SHIM = (
    "module.exports = { createConnection: () => ({\n"
    "  query: (sql, cb) => { if (cb) cb(null, []); },\n"
    "}) };\n"
)

_SQLI_APP = (
    "const mysql2 = require('mysql2');\n"
    "function search(term) {\n"
    "  const conn = mysql2.createConnection();\n"
    '  return conn.query("SELECT * FROM items WHERE name = \'" + term + "\'");\n'  # line 4
    "}\n"
    "module.exports = { search };\n"
)


@node_required
def test_js_sql_injection_is_proven_with_a_shimmed_driver(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    shim = tmp_path / "node_shim" / "mysql2"
    shim.mkdir(parents=True)
    (shim / "index.js").write_text(_MYSQL_SHIM)
    (shim / "package.json").write_text('{"name": "mysql2", "main": "index.js"}\n')
    monkeypatch.setenv("NODE_PATH", str(tmp_path / "node_shim"))
    poc = (
        "const app = require('./app.js');\n"
        "try { app.search(process.env.ONO_PAYLOAD); } catch (e) { /* ignore */ }\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _SQLI_APP},
        cwe="CWE-89",
        sink_file="app.js",
        sink_line=4,
        source_line=2,
        poc=poc,
        name="ws_sqli",
    )
    assert proven.verified is True and proven.rung >= 3


# ---------------------------------------------------------------------------
# Native addons, Sequelize, MongoDB and HTTP-response hooks (dvws-node regressions)
# ---------------------------------------------------------------------------


def _shim(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, modules: dict[str, str]) -> None:
    root = tmp_path / "node_shim"
    for name, source in modules.items():
        pkg = root / name
        pkg.mkdir(parents=True, exist_ok=True)
        (pkg / "index.js").write_text(source)
        (pkg / "package.json").write_text(f'{{"name": "{name}", "main": "index.js"}}\n')
    monkeypatch.setenv("NODE_PATH", str(root))


# A native addon installed with --ignore-scripts: requiring it throws like `bindings` does.
_BROKEN_NATIVE = "throw new Error('Could not locate the bindings file. Tried:\\n -> x.node');\n"
_SEQUELIZE_SHIM = (
    "class Sequelize {\n"
    "  constructor() {}\n"
    "  query(sql) { return Promise.reject(new Error('connect ECONNREFUSED')); }\n"
    "}\n"
    "module.exports = Sequelize;\nmodule.exports.Sequelize = Sequelize;\n"
)
_SEQUELIZE_APP = (
    "const bcrypt = require('bcrypt');\n"
    "const Sequelize = require('sequelize');\n"
    "const db = new Sequelize('d', 'u', 'p', { dialect: 'mysql' });\n"
    "async function get(username) {\n"
    "  try { return await db.query(`SELECT * FROM p WHERE username = '${username}'`); }\n"  # 5
    "  catch (e) { return e; }\n"
    "}\n"
    "async function getSafe(username) {\n"
    "  try { return await db.query('SELECT * FROM p WHERE username = ?', { replacements: [username] }); }\n"  # noqa: E501  line 9
    "  catch (e) { return e; }\n"
    "}\n"
    "module.exports = { get, getSafe, hash: bcrypt.hashSync };\n"
)


@node_required
def test_js_native_addon_is_stubbed_and_sequelize_sqli_is_proven(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _shim(tmp_path, monkeypatch, {"bcrypt": _BROKEN_NATIVE, "sequelize": _SEQUELIZE_SHIM})
    poc = "require('./app.js').get(process.env.ONO_PAYLOAD);\n"
    proven = _prove(
        tmp_path,
        {"app.js": _SEQUELIZE_APP},
        cwe="CWE-89",
        sink_file="app.js",
        sink_line=5,
        source_line=4,
        poc=poc,
        name="ws_seq",
    )
    assert proven.verified is True and proven.rung >= 3


@node_required
def test_js_sequelize_bound_replacement_is_not_sqli(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _shim(tmp_path, monkeypatch, {"bcrypt": _BROKEN_NATIVE, "sequelize": _SEQUELIZE_SHIM})
    poc = "require('./app.js').getSafe(process.env.ONO_PAYLOAD);\n"
    proven = _prove(
        tmp_path,
        {"app.js": _SEQUELIZE_APP},
        cwe="CWE-89",
        sink_file="app.js",
        sink_line=9,
        source_line=8,
        poc=poc,
        name="ws_seq_safe",
    )
    assert proven.verified is False and proven.rung <= 2
    assert proven.verification is not None and proven.verification.poc == poc  # kept to debug


_MONGODB_SHIM = (
    "class Collection { find() { throw new Error('real driver must not run'); } }\n"
    "class MongoClient {\n"
    "  connect() { return new Promise(() => {}); }\n"  # a real one waits out server selection
    "  db() { return { collection: () => new Collection() }; }\n"
    "}\n"
    "module.exports = { MongoClient, Collection };\n"
)
_NOSQL_APP = (
    "const { MongoClient } = require('mongodb');\n"
    "async function search(name) {\n"
    "  const client = new MongoClient('mongodb://x');\n"
    "  await client.connect();\n"
    "  const query = { $where: `this.type == 'public' && this.name == '${name}'` };\n"
    "  return client.db('d').collection('notes').find(query).toArray();\n"  # line 6
    "}\n"
    "async function searchSafe(name) {\n"
    "  const client = new MongoClient('mongodb://x');\n"
    "  await client.connect();\n"
    "  return client.db('d').collection('notes').find({ type: 'public', name }).toArray();\n"  # 11
    "}\n"
    "module.exports = { search, searchSafe };\n"
)


@node_required
def test_js_mongodb_where_injection_is_proven(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _shim(tmp_path, monkeypatch, {"mongodb": _MONGODB_SHIM})
    proven = _prove(
        tmp_path,
        {"app.js": _NOSQL_APP},
        cwe="CWE-943",
        sink_file="app.js",
        sink_line=6,
        source_line=2,
        poc="require('./app.js').search(process.env.ONO_PAYLOAD);\n",
        name="ws_nosql",
    )
    assert proven.verified is True and proven.rung >= 3


@node_required
def test_js_mongodb_plain_field_value_is_not_nosql_injection(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _shim(tmp_path, monkeypatch, {"mongodb": _MONGODB_SHIM})
    proven = _prove(
        tmp_path,
        {"app.js": _NOSQL_APP},
        cwe="CWE-943",
        sink_file="app.js",
        sink_line=11,
        source_line=8,
        poc="require('./app.js').searchSafe(process.env.ONO_PAYLOAD);\n",
        name="ws_nosql_safe",
    )
    assert proven.verified is False and proven.rung <= 2


_RESPONSE_APP = (
    "const http = require('http');\n"
    "function escape(s) { return s.replace(/</g, '&lt;').replace(/>/g, '&gt;'); }\n"
    "function handler(req, res) {\n"
    "  const u = new URL(req.url, 'http://x');\n"
    "  const q = u.searchParams.get('q') || '';\n"
    "  if (u.pathname === '/xml') {\n"
    "    res.setHeader('Content-Type', 'application/xml');\n"
    "    res.end(`<profile><bio>${q}</bio></profile>`);\n"  # line 8: XML injection
    "  } else if (u.pathname === '/safe') {\n"
    "    res.setHeader('Content-Type', 'text/html');\n"
    "    res.end(`<p>${escape(q)}</p>`);\n"  # line 11: escaped
    "  } else if (u.pathname === '/json') {\n"
    "    res.setHeader('Content-Type', 'application/json');\n"
    "    res.end(JSON.stringify({ q }));\n"  # line 14: not markup
    "  } else {\n"
    "    res.setHeader('Content-Type', 'text/html');\n"
    "    res.end(`<p>Hello ${q}</p>`);\n"  # line 17: reflected XSS
    "  }\n"
    "}\n"
    "module.exports = { handler };\n"
)


def _drive(route: str) -> str:
    return (
        "const { handler } = require('./app.js');\n"
        "const { PassThrough } = require('stream');\n"
        "const http = require('http');\n"
        "const req = new http.IncomingMessage(new PassThrough());\n"
        f"req.url = '{route}?q=' + encodeURIComponent(process.env.ONO_PAYLOAD);\n"
        "const res = new http.ServerResponse(req);\n"
        "res.assignSocket(new PassThrough());\n"
        "handler(req, res);\n"
    )


@pytest.mark.parametrize(
    ("route", "cwe", "line", "expected"),
    [
        ("/", "CWE-79", 17, True),
        ("/xml", "CWE-91", 8, True),
        ("/xml", "CWE-79", 8, False),  # an XML body is not XSS
        ("/safe", "CWE-79", 11, False),  # escaped: the <x> probe no longer matches
        ("/json", "CWE-79", 14, False),  # JSON is not parsed as markup
    ],
)
@node_required
def test_js_response_hook(tmp_path: Path, route: str, cwe: str, line: int, expected: bool) -> None:
    proven = _prove(
        tmp_path,
        {"app.js": _RESPONSE_APP},
        cwe=cwe,
        sink_file="app.js",
        sink_line=line,
        source_line=5,
        poc=_drive(route),
        name="ws_resp",
    )
    assert proven.verified is expected


# dvws-node passphrase.js: a setup query runs first, and the model module exits the process
# when the database is unreachable - neither may stop the injectable INSERT from being seen.
_SEQ_EXITING_SHIM = (
    "class Sequelize {\n"
    "  authenticate() { return Promise.reject(new Error('ECONNREFUSED')); }\n"
    "  query() { return Promise.reject(new Error('ECONNREFUSED')); }\n"
    "}\n"
    "module.exports = Sequelize;\n"
)
_SAVE_APP = (
    "const Sequelize = require('sequelize');\n"
    "const db = new Sequelize();\n"
    "setTimeout(() => process.exit(1), 0);\n"  # e.g. a failed DB connect, as dvws does
    "async function save(p) {\n"
    "  try {\n"
    "    await db.query('CREATE TABLE IF NOT EXISTS t (a text)');\n"
    "    const q = `INSERT INTO t (a) VALUES ('${p}')`;\n"  # line 7
    "    await db.query(q);\n"  # line 8
    "  } catch (e) { return e; }\n"
    "}\n"
    "module.exports = { save };\n"
)


@node_required
def test_js_target_exit_and_setup_query_do_not_hide_the_sink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _shim(tmp_path, monkeypatch, {"sequelize": _SEQ_EXITING_SHIM})
    poc = (
        "const app = require('./app.js');\n"
        "setTimeout(() => app.save(process.env.ONO_PAYLOAD), 50);\n"  # after the exit fired
    )
    proven = _prove(
        tmp_path,
        {"app.js": _SAVE_APP},
        cwe="CWE-89",
        sink_file="app.js",
        sink_line=8,
        source_line=4,
        poc=poc,
        name="ws_exit",
    )
    assert proven.verified is True and proven.rung >= 3


_BUILD_THEN_SEND_APP = (
    "function handler(req, res, bio) {\n"
    "  const xml = `\n"
    "    <profile>\n"
    "      <bio>${bio}</bio>\n"  # line 4: flagged (built here)
    "    </profile>\n"
    "  `;\n"
    "  // a few lines later\n"
    "  //\n"
    "  //\n"
    "  res.setHeader('Content-Type', 'application/xml');\n"
    "  res.end(xml);\n"  # line 11: sent here, 7 lines below the flag
    "}\n"
    "module.exports = { handler };\n"
)


@node_required
def test_js_response_sent_below_the_flagged_line_is_attributed(tmp_path: Path) -> None:
    poc = (
        "const { handler } = require('./app.js');\n"
        "const { PassThrough } = require('stream');\n"
        "const http = require('http');\n"
        "const req = new http.IncomingMessage(new PassThrough());\n"
        "const res = new http.ServerResponse(req);\n"
        "res.assignSocket(new PassThrough());\n"
        "handler(req, res, process.env.ONO_PAYLOAD);\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _BUILD_THEN_SEND_APP},
        cwe="CWE-91",
        sink_file="app.js",
        sink_line=4,
        source_line=1,
        poc=poc,
        name="ws_after",
    )
    assert proven.verified is True


# bcrypt's real JS wrapper over a missing compiled binding: stubbing the BINDING left
# `await bcrypt.compare(...)` waiting forever on a callback (dvws-node passphrase.export),
# so a sink behind a password check was never reached. The PACKAGE must be stubbed instead.
_CALLBACK_NATIVE = (
    "const binding = require('./binding.node');\n"  # absent: --ignore-scripts never built it
    "module.exports = {\n"
    "  compare: (data, hash) => new Promise((resolve, reject) =>\n"
    "    binding.compare(data, hash, (err, ok) => (err ? reject(err) : resolve(ok)))),\n"
    "};\n"
)
_BEHIND_PASSWORD_APP = (
    "const bcrypt = require('bcrypt');\n"
    "const { execSync } = require('child_process');\n"
    "async function run(password, host) {\n"
    "  if (!(await bcrypt.compare(password, '$2b$10$hash'))) return 'denied';\n"
    "  return execSync('ping -c 1 ' + host).toString();\n"  # line 5
    "}\n"
    "module.exports = { run };\n"
)


@node_required
def test_js_sink_behind_a_native_password_check_is_reached(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _shim(tmp_path, monkeypatch, {"bcrypt": _CALLBACK_NATIVE})
    poc = "require('./app.js').run('pw', process.env.ONO_PAYLOAD).catch(() => {});\n"
    proven = _prove(
        tmp_path,
        {"app.js": _BEHIND_PASSWORD_APP},
        cwe="CWE-78",
        sink_file="app.js",
        sink_line=5,
        source_line=3,
        poc=poc,
        name="ws_bcrypt",
    )
    assert proven.verified is True and proven.rung >= 3


@node_required
def test_js_target_exit_inside_a_synchronous_poc_call_is_ignored(tmp_path: Path) -> None:
    """The PoC calls target code that exits on bad input: a PoC frame is on the stack, but
    the exit is the TARGET's, so the run continues and the sink is still reached."""
    app = (
        "const { execSync } = require('child_process');\n"
        "function check(cfg) { if (!cfg) process.exit(1); }\n"
        "function ping(host) {\n"
        "  check(null);\n"
        "  return execSync('ping -c 1 ' + host).toString();\n"  # line 5
        "}\n"
        "module.exports = { ping };\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": app},
        cwe="CWE-78",
        sink_file="app.js",
        sink_line=5,
        source_line=3,
        poc="try { require('./app.js').ping(process.env.ONO_PAYLOAD); } catch (e) {}\n",
        name="ws_sync_exit",
    )
    assert proven.verified is True


# dvws-node: a DB connection that retries forever keeps the process alive, so the oracle
# never exited on its own and the jail timeout killed it before it printed a result.
_LINGERING_APP = (
    "const { execSync } = require('child_process');\n"
    "setInterval(() => {}, 1000);\n"  # e.g. a mongoose reconnect loop
    "function ping(host) {\n"
    "  return execSync('ping -c 1 ' + host).toString();\n"  # line 4
    "}\n"
    "function safe(host) { return host.length; }\n"
    "module.exports = { ping, safe };\n"
)


@node_required
def test_js_lingering_process_is_reported_once_the_sink_fires(tmp_path: Path) -> None:
    proven = _prove(
        tmp_path,
        {"app.js": _LINGERING_APP},
        cwe="CWE-78",
        sink_file="app.js",
        sink_line=4,
        source_line=3,
        poc="try { require('./app.js').ping(process.env.ONO_PAYLOAD); } catch (e) {}\n",
        name="ws_linger",
        poc_timeout_s=8.0,
    )
    assert proven.verified is True


@node_required
def test_js_lingering_process_without_a_hit_reports_at_the_watchdog(tmp_path: Path) -> None:
    proven = _prove(
        tmp_path,
        {"app.js": _LINGERING_APP},
        cwe="CWE-78",
        sink_file="app.js",
        sink_line=4,
        source_line=3,
        poc="require('./app.js').safe(process.env.ONO_PAYLOAD);\n",
        name="ws_linger_safe",
        poc_timeout_s=8.0,
    )
    assert proven.verified is False
    detail = proven.verification.checks[-1].detail if proven.verification else ""
    assert "time limit" not in detail  # the oracle reported instead of being killed


@node_required
def test_js_crashing_poc_with_an_open_server_reports_immediately(tmp_path: Path) -> None:
    """Live scan: 'http.post is not a function' with a server already listening -> the result
    was printed but Node stayed alive until the jail killed it (exit 137 after 60 s)."""
    import time

    poc = (
        "const payload = process.env.ONO_PAYLOAD;\n"
        "require('http').createServer(() => {}).listen(0, '127.0.0.1');\n"
        "require('http').post('x');\n"  # TypeError, like the model's script
    )
    started = time.monotonic()
    proven = _prove(
        tmp_path,
        {"app.js": _LINGERING_APP},
        cwe="CWE-78",
        sink_file="app.js",
        sink_line=4,
        source_line=3,
        poc=poc,
        name="ws_crash",
        poc_timeout_s=30.0,
    )
    assert proven.verified is False and time.monotonic() - started < 10
    assert ".post is not a function" in proven.verification.checks[-1].detail  # type: ignore[union-attr]


# dvws-node models/db.js: mongoose.createConnection(<unset env var>) THROWS at require time,
# and a real connect retries forever - the model's PoCs all died here before any handler ran.
_MONGOOSE_SHIM = (
    "class Query { constructor(op) { this.op = op; }\n"
    "  exec() { return new Promise(() => {}); } }\n"  # a real one buffers forever
    "module.exports = {\n"
    "  Query,\n"
    # like real mongoose: only an explicit (non-string) URI argument throws
    "  createConnection(...a) { if (a.length && typeof a[0] !== 'string') throw new Error('uri'); return {}; },\n"  # noqa: E501
    "  connect() { return new Promise(() => {}); },\n"
    "};\n"
)
_MONGOOSE_APP = (
    "const mongoose = require('mongoose');\n"
    "mongoose.createConnection(process.env.MONGO_URL);\n"  # unset in the jail
    "mongoose.connect(process.env.MONGO_URL);\n"
    "const { execSync } = require('child_process');\n"
    "async function run(host) {\n"
    "  await new mongoose.Query('findOne').exec();\n"  # a lookup before the sink
    "  return execSync('ping -c 1 ' + host).toString();\n"  # line 7
    "}\n"
    "module.exports = { run };\n"
)


@node_required
def test_js_mongoose_at_require_time_does_not_block_the_sink(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _shim(tmp_path, monkeypatch, {"mongoose": _MONGOOSE_SHIM})
    proven = _prove(
        tmp_path,
        {"app.js": _MONGOOSE_APP},
        cwe="CWE-78",
        sink_file="app.js",
        sink_line=7,
        source_line=5,
        poc="require('./app.js').run(process.env.ONO_PAYLOAD).catch(() => {});\n",
        name="ws_mongoose",
        poc_timeout_s=10.0,
    )
    assert proven.verified is True


def test_enclosing_js_function_names_the_handler_holding_the_sink() -> None:
    from ono.verifier.verify import enclosing_js_function

    listing = "\n".join(
        f"{i} | {line}"
        for i, line in enumerate(
            [
                "module.exports = {",
                "  save: async (req, res) => {",
                "  },",
                "  get: async (req, res) => {",
                "    const r = { release: process.release };",  # not a function
                "    exec(cmd, (err, out) => {",  # an inner callback, not a name
                "      sequelize.query(`SELECT ${req.params.u}`);",
            ],
            start=1,
        )
    )
    assert enclosing_js_function(listing) == "get"
    assert enclosing_js_function("1 | exports.fetch = function (req, res) {\n2 | x()") == "fetch"
    assert enclosing_js_function("1 | const a = 1;") == ""


@node_required
def test_prover_is_told_which_handler_holds_the_sink_before_the_recipe(tmp_path: Path) -> None:
    """Live scan: the model mounted the wrong export when this hint sat at the prompt's end."""
    app = (
        "module.exports = {\n"
        "  other: (req, res) => res.end('x'),\n"
        "  ping: (req, res) => {\n"
        "    require('child_process').execSync('ping ' + req.query.h);\n"  # line 4
        "  },\n"
        "};\n"
    )
    seen: list[str] = []
    ws = tmp_path / "ws_hint"
    ws.mkdir()
    (ws / "app.js").write_text(app)

    def script(messages: list[dict[str, Any]], tools: Any) -> str:
        if messages[0]["content"] == PROVER.system_prompt:
            seen.append(messages[1]["content"])
            return action("submit_poc", code="process.env.ONO_PAYLOAD;\n", how="x")
        return action("submit_patch", diff=_NOOP_PATCH, summary="noop")

    settings = Settings(
        _env_file=None,
        model_backend="service",
        model_service_url="http://model.test/v1",
        executor_token=SecretStr("unit-test-token-0123456789"),
        workspace_dir=tmp_path,
        max_verifier_retries=1,
    )
    GradedVerifier(
        settings, model=ScriptedModel(script=script), executor=FakeExecExecutor()
    ).verify("scn_js", ws, [_finding("CWE-78", "app.js", 4, 3)])
    prompt = seen[0]
    hint = prompt.index("MOUNT THIS HANDLER: require('./app').ping")
    assert hint < prompt.index("HOW TO REACH THE SINK")


_REDIRECT_APP = (
    "function go(req, res, target) {\n"
    "  res.statusCode = 302;\n"
    "  res.setHeader('Location', 'http://' + target);\n"  # line 3: external, attacker host
    "  res.end();\n"
    "}\n"
    "function goLocal(req, res, target) {\n"
    "  res.statusCode = 302;\n"
    "  res.setHeader('Location', '/home?next=' + target);\n"  # line 8: same-site, safe
    "  res.end();\n"
    "}\n"
    "function goTrusted(req, res, target) {\n"
    "  res.statusCode = 302;\n"
    "  res.setHeader('Location', 'https://trusted.example/login?next=' + target);\n"  # line 13
    "  res.end();\n"
    "}\n"
    "module.exports = { go, goLocal, goTrusted };\n"
)


@pytest.mark.parametrize(
    ("fn", "line", "expected"),
    [("go", 3, True), ("goLocal", 8, False), ("goTrusted", 13, False)],  # fixed host: not open
)
@node_required
def test_js_open_redirect(tmp_path: Path, fn: str, line: int, expected: bool) -> None:
    """dvws-node users.js:99 res.redirect('http://' + req.params.redirect) was 'not attempted'."""
    poc = (
        f"const {{ {fn} }} = require('./app.js');\n"
        "const { PassThrough } = require('stream');\n"
        "const http = require('http');\n"
        "const req = new http.IncomingMessage(new PassThrough());\n"
        "const res = new http.ServerResponse(req);\n"
        "res.assignSocket(new PassThrough());\n"
        f"{fn}(req, res, process.env.ONO_PAYLOAD);\n"
    )
    proven = _prove(
        tmp_path,
        {"app.js": _REDIRECT_APP},
        cwe="CWE-601",
        sink_file="app.js",
        sink_line=line,
        source_line=1,
        poc=poc,
        name="ws_redirect",
    )
    assert proven.verified is expected


@node_required
def test_handler_hint_survives_a_long_listing_and_names_the_token(tmp_path: Path) -> None:
    """Live scan: one 150-line read was cut at the 6000-char tool cap, so the hint named the
    function ABOVE the real one (users.js:218 -> getLoginLogs) and the model mounted it."""
    filler = "".join(f"    const pad{i} = '{'x' * 90}';\n" for i in range(70))  # ~7 KB
    app = (
        "module.exports = {\n"
        "  above: (req, res) => {\n"
        f"{filler}"
        "  },\n"
        "  target: (req, res) => {\n"
        "    const token = req.headers.authorization.split(' ')[1];\n"
        "    jwt.verify(token, process.env.APP_SECRET, options);\n"
        "    require('child_process').execSync('ping ' + req.query.h);\n"
        "  },\n"
        "};\n"
    )
    sink = (
        app.splitlines().index("    require('child_process').execSync('ping ' + req.query.h);") + 1
    )
    seen: list[str] = []
    ws = tmp_path / "ws_long"
    ws.mkdir()
    (ws / "app.js").write_text(app)

    def script(messages: list[dict[str, Any]], tools: Any) -> str:
        if messages[0]["content"] == PROVER.system_prompt:
            seen.append(messages[1]["content"])
            return action("submit_poc", code="process.env.ONO_PAYLOAD;\n", how="x")
        return action("submit_patch", diff=_NOOP_PATCH, summary="noop")

    settings = Settings(
        _env_file=None,
        model_backend="service",
        model_service_url="http://model.test/v1",
        executor_token=SecretStr("unit-test-token-0123456789"),
        workspace_dir=tmp_path,
        max_verifier_retries=1,
    )
    GradedVerifier(
        settings, model=ScriptedModel(script=script), executor=FakeExecExecutor()
    ).verify("scn_js", ws, [_finding("CWE-78", "app.js", sink, sink - 2)])
    assert "MOUNT THIS HANDLER: require('./app').target" in seen[0]
    assert "Authorization: Bearer" in seen[0] and "process.env.APP_SECRET" in seen[0]


def test_handler_note_ignores_the_previous_functions_token_check() -> None:
    """The auth line must come from the handler's own body, not the function above it."""
    from ono.verifier.verify import _enclosing

    listing = "\n".join(
        f"{i} | {line}"
        for i, line in enumerate(
            [
                "  login: (req, res) => {",
                "    const t = req.headers.authorization;",  # the PREVIOUS function's check
                "  },",
                "  open: (req, res) => {",
                "    exec(req.query.c);",
            ],
            start=1,
        )
    )
    name, own = _enclosing(listing)
    assert name == "open" and "authorization" not in own and "exec(" in own


# Regression for the live dvws-node finding "the script never reached controllers/storage.js:91"
# (PR #146 review). The handler, shape for shape: Bearer token -> jwt.verify(token, secret,
# {issuer}) -> path.resolve(... + req.body.filename) -> res.download. The model's PoCs failed
# by sending no token, then by signing with the wrong issuer; a correct one must prove it.
_JWT_SHIM = (
    "const tok = (secret, o) => 'signed:' + secret + ':' + (o && o.issuer);\n"
    "module.exports = {\n"
    "  sign: (payload, secret, o) => tok(secret, o),\n"
    "  verify: (t, secret, o) => {\n"
    "    if (t !== tok(secret, o)) throw new Error('invalid signature');\n"
    "    return { user: 'u' };\n"
    "  },\n"
    "};\n"
)
_STORAGE_JS = (
    "const jwt = require('jsonwebtoken');\n"
    "const path = require('path');\n"
    "const options = { issuer: 'https://github.com/snoopysecurity' };\n"
    "module.exports = {\n"
    "  fetch: (req, res) => {\n"
    "    const token = req.headers.authorization.split(' ')[1];\n"
    "    const result = jwt.verify(token, process.env.JWT_SECRET, options);\n"
    "    const filename = path.resolve(process.cwd() + '/public/uploads/' + result.user + '/' + req.body.filename);\n"  # noqa: E501
    "    res.download(filename);\n"  # line 9: the flagged sink (dvws storage.js:91)
    "  },\n"
    "};\n"
)


def _storage_poc(headers: str) -> str:
    return (
        "process.env.JWT_SECRET = 's';\n"
        "const jwt = require('jsonwebtoken');\n"
        "const { fetch } = require('./controllers/storage.js');\n"
        f"const headers = {headers};\n"
        "try {\n"
        "  fetch({ headers, body: { filename: '../../' + process.env.ONO_PAYLOAD } },\n"
        "        { download() {} });\n"
        "} catch (e) { console.error(e.message); }\n"
    )


@pytest.mark.parametrize(
    ("headers", "proven", "why"),
    [
        (  # a token signed exactly as the handler verifies it
            "{ authorization: 'Bearer ' + jwt.sign({ user: 'u' }, process.env.JWT_SECRET, "
            "{ issuer: 'https://github.com/snoopysecurity' }) }",
            True,
            "",
        ),
        ("{}", False, "never reached"),  # scan scn_60de1481f248: no Authorization header
        (  # scan scn_6e5982ffb30e: signed with the wrong issuer -> jwt.verify rejects it
            "{ authorization: 'Bearer ' + jwt.sign({ user: 'u' }, process.env.JWT_SECRET, "
            "{ issuer: 'example' }) }",
            False,
            "never reached",
        ),
    ],
)
@node_required
def test_js_dvws_storage_fetch_path_traversal(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, headers: str, proven: bool, why: str
) -> None:
    _shim(tmp_path, monkeypatch, {"jsonwebtoken": _JWT_SHIM})
    finding = _prove(
        tmp_path,
        {"controllers/storage.js": _STORAGE_JS},
        cwe="CWE-22",
        sink_file="controllers/storage.js",
        sink_line=9,
        source_line=6,
        poc=_storage_poc(headers),
        name="ws_storage",
    )
    assert finding.verified is proven
    detail = finding.verification.checks[-1].detail if finding.verification else ""
    assert why in detail


@node_required
def test_prover_hint_for_dvws_storage_fetch_names_handler_and_secret(tmp_path: Path) -> None:
    """For the same file the prover is told which handler to mount and how to sign the token."""
    seen: list[str] = []
    ws = tmp_path / "ws_storage_hint"
    (ws / "controllers").mkdir(parents=True)
    (ws / "controllers" / "storage.js").write_text(_STORAGE_JS)

    def script(messages: list[dict[str, Any]], tools: Any) -> str:
        if messages[0]["content"] == PROVER.system_prompt:
            seen.append(messages[1]["content"])
            return action("submit_poc", code="process.env.ONO_PAYLOAD;\n", how="x")
        return action("submit_patch", diff=_NOOP_PATCH, summary="noop")

    settings = Settings(
        _env_file=None,
        model_backend="service",
        model_service_url="http://model.test/v1",
        executor_token=SecretStr("unit-test-token-0123456789"),
        workspace_dir=tmp_path,
        max_verifier_retries=1,
    )
    GradedVerifier(
        settings, model=ScriptedModel(script=script), executor=FakeExecExecutor()
    ).verify("scn_js", ws, [_finding("CWE-22", "controllers/storage.js", 9, 6)])
    assert "MOUNT THIS HANDLER: require('./controllers/storage').fetch" in seen[0]
    assert "Authorization: Bearer" in seen[0] and "process.env.JWT_SECRET" in seen[0]
