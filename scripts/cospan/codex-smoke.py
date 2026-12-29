"""Offline end-to-end Codex/Cospan wrapper test with a generated fake harness.

Only a disposable HOME/CODEX_HOME and an explicit fake CODEX_BIN can be used.
No real provider executable, account, external prompt, or job is involved.
"""
from __future__ import annotations

import argparse
import base64
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


FAKE = r"""
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { randomUUID } from 'node:crypto';
const args = process.argv.slice(2);
const resume = args[1] === 'resume';
if (args.includes('--version') || args.includes('-V')) {
  console.log('codex-cli 0.167.2-fixture');
  process.exit(0);
}
if (args.includes('--help') || args.includes('-h')) {
  console.log(resume ? '--json --skip-git-repo-check --config --model --dangerously-bypass-approvals-and-sandbox'
    : '--json --ephemeral --skip-git-repo-check --sandbox --config --model --dangerously-bypass-approvals-and-sandbox');
  process.exit(0);
}
assert.equal(args[0], 'exec');
assert(!args.includes('--account'));
const normalized = p => {
  const v = fs.realpathSync.native(p);
  return process.platform === 'win32' ? v.toLowerCase() : v;
};
const expected = process.env.FIXTURE_SLOT;
assert(expected === 'alpha' || expected === 'beta');
const home = normalized(process.env.CODEX_HOME);
assert.equal(home, normalized(path.join(process.env.FIXTURE_HOME, '.codex-accounts', expected)));
const auth = JSON.parse(fs.readFileSync(path.join(home, 'auth.json'), 'utf8'));
assert.equal(auth.tokens.refresh_token, 'fixture-grant-' + expected);
for (const k of ['OPENAI_API_KEY', 'CODEX_API_KEY', 'CODEX_ACCESS_TOKEN']) assert(!process.env[k]);
assert.equal(process.env.HTTP_PROXY, 'http://127.0.0.1:9');
for (const h of ['fixture.example.test', 'localhost', '127.0.0.1', '::1'])
  assert(process.env.NO_PROXY.split(',').includes(h));
const positional = [];
const values = new Set(['--model','-m','--config','-c','--sandbox','-s','--cd','-C','--output-schema']);
for (let i = resume ? 2 : 1; i < args.length; i++) {
  const a = args[i];
  if (values.has(a)) { i++; continue; }
  if (a !== '-' && a.startsWith('-')) continue;
  positional.push(a);
}
const id = resume ? positional.shift() : randomUUID();
assert(id);
const prompt = positional[0] === '-' || !positional[0] ? fs.readFileSync(0, 'utf8') : positional[0];
assert(prompt.length);
fs.appendFileSync(process.env.FIXTURE_TRACE, JSON.stringify({slot:expected,resume,id})+'\n');
const emit = x => console.log(JSON.stringify(x));
emit({type:'thread.started',thread_id:id});
emit({type:'turn.started'});
emit({type:'item.completed',item:{id:'msg',type:'agent_message',text:'Status: DONE\nCODEx_FIXTURE_OK'}});
emit({type:'turn.completed',usage:{input_tokens:20,output_tokens:2}});
"""


def write_auth(path: Path, name: str) -> None:
    path.mkdir(parents=True)
    claims = {
        "email": f"{name}@example.test",
        "https://api.openai.com/auth": {
            "chatgpt_user_id": f"user-{name}", "chatgpt_account_id": name,
            "chatgpt_plan_type": "plus",
        },
    }
    jwt = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip("=")
    (path / "auth.json").write_text(json.dumps({
        "auth_mode": "chatgpt",
        "tokens": {
            "id_token": f"fixture.{jwt}.signature", "access_token": f"fixture-access-{name}",
            "refresh_token": f"fixture-grant-{name}", "account_id": name,
        }
    }), encoding="utf-8")
    (path / "config.toml").write_text('cli_auth_credentials_store = "file"\n', encoding="utf-8")


def sandbox(root: Path, node: Path, acct: Path, cospan: Path):
    home = root / "profile"
    home.mkdir()
    desktop = root / "desktop"
    data = root / "data"
    workspace = root / "workspace"
    workspace.mkdir()
    for alias in ["alpha", "beta"]:
        write_auth(home / ".codex-accounts" / alias, alias)
    stub = root / "fake-codex.mjs"
    stub.write_text(FAKE, encoding="utf-8")
    deny = root / "deny.mjs"
    deny.write_text("throw Error('unexpected target in offline fixture');\n", encoding="utf-8")
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "LANG") if k in os.environ}
    env.update({k: str(home) for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME")})
    temp = root / "tmp"
    temp.mkdir()
    env.update({"TEMP": str(temp), "TMP": str(temp), "TMPDIR": str(temp)})
    tools_dir = root / "tools"
    tools_dir.mkdir()
    if os.name == "nt":
        # Never inherit the developer's Node directory, which may have real harness shims.
        node = Path(shutil.copyfile(node, tools_dir / "node.exe"))
        system = Path(env["SystemRoot"])
        env["PATH"] = os.pathsep.join([str(tools_dir), str(system / "System32"), str(system)])
    else:
        # Explicit executables; only optionally expose basic OS utilities in their system location.
        env["PATH"] = os.pathsep.join([str(tools_dir), os.defpath])
    env.update({
        "COSPAN_HOME": str(root / "cospan"), "COSPAN_CONFIG_DIR": str(root / "cospan"),
        "COSPAN_NO_UPDATE_CHECK": "1", "CODEX_BIN": str(stub), "COSPAN_BIN": str(cospan),
        "CODEX_HOME": str(desktop),
        "OPENAI_API_KEY": "fixture-removed", "CODEX_API_KEY": "fixture-removed",
        "CODEX_ACCESS_TOKEN": "fixture-removed",
        "HTTP_PROXY": "http://127.0.0.1:9", "NO_PROXY": "fixture.example.test",
        "FIXTURE_HOME": str(home), "FIXTURE_TRACE": str(root / "trace.jsonl"),
    })
    for target in ("AGY", "CLAUDE", "DSH", "PI", "GROK", "CODEBUDDY"):
        env[target + "_BIN"] = str(deny)
    prefix = [str(acct), "--data-dir", str(data), "--codex-home", str(desktop)]

    def invoke(args, *, slot=None, payload=None, expected=0):
        child_env = {**env, "FIXTURE_SLOT": slot or "alpha"}
        result = subprocess.run(
            [str(x) for x in args], cwd=workspace, env=child_env, input=payload,
            encoding="utf-8", capture_output=True, timeout=60,
            **({"creationflags": subprocess.CREATE_NO_WINDOW} if os.name == "nt" else {}),
        )
        assert result.returncode == expected, (result.returncode, result.stdout[-1400:], result.stderr[-1400:])
        return result

    def run(slot, args, *, bound=None, payload=None, no_bind=False):
        select = ["--for-job", bound] if bound else [slot]
        if no_bind:
            select += ["--no-job-bind"]
        return invoke([*prefix, "run", "codex", *select, "--", node, *args], slot=slot if slot != "default" else "beta", payload=payload)

    def bindings():
        result = invoke([*prefix, "--json", "jobs", "list"])
        return {row["job_id"]: row for row in json.loads(result.stdout)["data"]["bindings"]}

    return workspace, prefix, cospan, run, invoke, bindings


def job_id(result):
    log = result.stdout + "\n" + result.stderr
    match = re.search(r"\[cospan\]\s+job\s+([A-Za-z0-9_.:-]+)\s+started", log)
    if match:
        return match[1]
    try:
        return json.loads(result.stdout)["job_id"]
    except (ValueError, KeyError, TypeError):
        match = re.search(r"Restarted\s+\S+\s+as\s+new\s+job\s+([A-Za-z0-9_.:-]+)", log)
        assert match, log[-1400:]
        return match[1]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--acct", required=True, type=Path)
    parser.add_argument("--cospan", required=True, type=Path, help="Cospan checkout's bin/cospan.mjs")
    opts = parser.parse_args()
    acct = opts.acct.resolve(strict=True)
    cospan = opts.cospan.resolve(strict=True)
    node = Path(shutil.which("node")).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="acct-cospan-codex-fixture-") as tmp:
        root = Path(tmp).resolve()
        workspace, prefix, cospan, run, invoke, bindings = sandbox(root, node, acct, cospan)
        trace = root / "trace.jsonl"

        def calls():
            return [json.loads(line) for line in trace.read_text().splitlines()]

        asked = run("alpha", [cospan, "ask", "--to", "codex", "--restricted", "--prompt", "fixture ask"])
        assert "CODEx_FIXTURE_OK" in asked.stdout
        assert calls()[-1]["slot"] == "alpha"
        sent = run("alpha", [cospan, "send", "--to", "codex", "--restricted", "--readonly", "--wait", "--prompt", "fixture send"])
        assert "CODEx_FIXTURE_OK" in sent.stdout + sent.stderr
        first = job_id(sent)
        assert bindings()[first]["alias"] == "alpha"
        session = calls()[-1]["id"]
        invoke([*prefix, "switch", "codex", "beta", "--scope", "headless-default", "--json"])
        run("default", [cospan, "ask", "--to", "codex", "--restricted", "--prompt", "fixture default"])
        assert calls()[-1]["slot"] == "beta"
        resumed = run("alpha", [cospan, "continue", "--id", first, "--wait", "--prompt", "fixture continue"], bound=first)
        assert "CODEx_FIXTURE_OK" in resumed.stdout + resumed.stderr
        assert calls()[-1] == {"slot": "alpha", "resume": True, "id": session}
        continued = job_id(resumed)
        assert bindings()[continued]["alias"] == "alpha"
        restarted = run("alpha", [cospan, "restart", continued, "--wait"], bound=continued)
        assert calls()[-1]["slot"] == "alpha"
        new_job = job_id(restarted)
        assert bindings()[new_job]["alias"] == "alpha"
        assert re.fullmatch(r"[0-9a-f]{64}", bindings()[new_job]["codex_owner"])
        count = len(calls())
        alpha_auth = root / "profile" / ".codex-accounts" / "alpha" / "auth.json"
        beta_auth = root / "profile" / ".codex-accounts" / "beta" / "auth.json"
        saved = alpha_auth.read_bytes()
        try:
            # Only synthetic credentials in this temporary sandbox. Same slot path,
            # changed logged-in owner: never start Cospan, even with a valid job id.
            for replacement in [beta_auth.read_bytes(), None]:
                if replacement is None:
                    alpha_auth.unlink()
                else:
                    alpha_auth.write_bytes(replacement)
                blocked = invoke([*prefix, "run", "codex", "--for-job", new_job,
                                  "--", node, cospan, "continue", "--id", new_job,
                                  "--wait", "--prompt", "fixture blocked"], expected=3)
                assert not blocked.stdout
                assert len(calls()) == count
        finally:
            alpha_auth.write_bytes(saved)
        print("PASS ask/send/default change/continue/restart: actual Cospan with fake Codex, exact original slot + owner binding", flush=True)
        print("PASS same-path changed or missing synthetic owner blocks continuation before child starts", flush=True)

        flowdir = workspace / ".cospan" / "flows"
        flowdir.mkdir(parents=True)
        flow = flowdir / "fixture.mjs"
        flow.write_text(
            "import { agent } from 'cospan/flow';\n"
            "export default async ({ prompt }) => {\n"
            "  const a = agent('codex/gpt-6.2-sol', { readonly: true });\n"
            "  const first = await a.run(prompt);\n"
            "  const next = await first.continue('fixture flow second');\n"
            "  if (first.sessionId !== next.sessionId) throw Error('session mismatch');\n"
            "  return 'FLOW_FIXTURE_OK';\n"
            "};\n", encoding="utf-8",
        )
        count = len(calls())
        result = run("beta", [cospan, "flow", str(flow), "--wait", "--restricted", "--prompt", "fixture flow first"])
        assert "FLOW_FIXTURE_OK" in result.stdout + result.stderr
        flow_calls = calls()[count:]
        assert len(flow_calls) == 2 and [c["slot"] for c in flow_calls] == ["beta", "beta"]
        assert flow_calls[0]["id"] == flow_calls[1]["id"] and flow_calls[1]["resume"]
        print("PASS actual Cospan Flow two-turn continue inherits isolated beta home", flush=True)

        server = cospan.parent.parent / "src" / "mcp" / "cospan-mcp.mjs"
        assert server.is_file()

        def rpc(method, params):
            message = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}) + "\n"
            response = run("alpha", [server], payload=message, no_bind=True)
            data = json.loads(response.stdout)
            assert "error" not in data and not data["result"].get("isError")
            return data["result"]

        tools = rpc("tools/list", {})["tools"]
        assert any(t["name"] == "cospan_ask" for t in tools)
        assert all("account" not in t["inputSchema"].get("properties", {}) for t in tools)
        result = rpc("tools/call", {"name": "cospan_ask", "arguments": {
            "cwd": str(workspace), "to": "codex", "prompt": "fixture MCP", "restricted": True,
        }})
        assert "CODEx_FIXTURE_OK" in json.dumps(result)
        assert calls()[-1]["slot"] == "alpha"
        print(f"PASS stdio MCP {len(tools)} tools (no account field), foreground ask in isolated alpha home", flush=True)
        assert not (root / "desktop" / "auth.json").exists()
        print("PASS default desktop home untouched; proxy loopback bypass preserved; no real harness", flush=True)


if __name__ == "__main__":
    main()
