"""Offline AGY bridge regression. Only the generated AGY fixture can be invoked."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import re
import shutil
import signal
import sqlite3
import subprocess
import sys
import tempfile
import time
import uuid


STUB = r'''
use std::{env, process};
fn main() {
    let result = process::Command::new(env::var_os("FIXTURE_PYTHON").unwrap())
        .arg(env::var_os("FIXTURE_SCRIPT").unwrap()).arg("--fixture")
        .args(env::args_os().skip(1)).status().unwrap();
    process::exit(result.code().unwrap_or(1));
}
'''


def emit(frame):
    print(json.dumps(frame), flush=True)


def fixture(args):
    if args == ["--version"]:
        print("1.6.4" if os.name == "nt" else "1.5.31")
        return
    root = Path(os.environ["FIXTURE_ROOT"]).resolve()
    assert Path.cwd().resolve() == root
    assert args[0].startswith("--gemini_dir=")
    home = Path(args[0].split("=", 1)[1]).resolve()
    assert home.parent.samefile(root / "data/agy-homes")
    if os.name == "nt":
        assert os.environ["AGY_CLI_FORCE_FILE_TOKEN_STORAGE"] == "1"
    app = home / "antigravity-cli"
    token = app / ("antigravity-oauth-token-unified" if os.name == "nt"
                   else "antigravity-oauth-token")
    auth = json.loads(token.read_text())
    group = auth["auth_method"]
    refresh = auth["token"]["refresh_token"]
    assert refresh.startswith(group)
    cid = os.environ["FIXTURE_ID"]
    mode = os.environ["FIXTURE_MODE"]
    if args[1:] == ["--check"]:
        assert refresh.endswith("-rotated")
        return
    assert "--sandbox" in args and "--dangerously-skip-permissions" not in args
    assert "--mode" in args and args[args.index("--mode") + 1] == "plan"
    assert "--account" not in args
    stream = args[args.index("--output-format") + 1] == "stream-json"
    prompt = sys.stdin.read()
    path = app / "conversations" / (cid + ".db")
    path.parent.mkdir(exist_ok=True)
    notes = app / "brain" / cid / "notes.md"
    summary = app / "conversation_summaries.db"
    if group == "gcp":
        assert "--conversation" not in args and "ORIGINAL_REQUEST" in prompt
        assert auth["project_id"] == "fixture-project" and auth["region"] == "global"
        with sqlite3.connect(path) as db:
            db.executescript("CREATE TABLE trajectory_meta(cascade_id TEXT); CREATE TABLE steps(content TEXT);")
            db.execute("INSERT INTO trajectory_meta VALUES(?)", [cid])
            db.execute("INSERT INTO steps VALUES('prior context')")
        with sqlite3.connect(summary) as db:
            db.execute("CREATE TABLE IF NOT EXISTS conversation_summaries(conversation_id TEXT PRIMARY KEY,title TEXT,last_modified_time TEXT,workspace_uris TEXT,last_user_input_time TEXT,app_data_dir TEXT)")
            db.execute("INSERT INTO conversation_summaries VALUES (?,'title',CURRENT_TIMESTAMP,'[]',CURRENT_TIMESTAMP,'antigravity-cli')", [cid])
        notes.parent.mkdir(parents=True)
        notes.write_text("prior notes")
    else:
        assert group == "consumer" and args[args.index("--conversation") + 1] == cid
        assert notes.read_text() == "prior notes"
        assert "ORIGINAL_REQUEST" not in prompt
        with sqlite3.connect(summary) as db:
            row = db.execute("SELECT app_data_dir FROM conversation_summaries WHERE conversation_id=?", [cid]).fetchone()
            assert row == ("antigravity-cli",)
        with sqlite3.connect(path) as db:
            turns = db.execute("SELECT content FROM steps ORDER BY rowid").fetchall()
            assert turns[0] == ("prior context",)
            assert ("Continue the interrupted request" if len(turns) == 1 else "NEXT_REQUEST") in prompt
            db.execute("INSERT INTO steps VALUES('consumer turn')")
    auth["token"]["refresh_token"] += "-rotated"
    token.write_text(json.dumps(auth))
    with (root / "trace").open("a") as trace:
        print(group, file=trace)
    if stream:
        emit({"event": "init", "init": {"conversation_id": cid}})
    if group == "gcp":
        if mode in ("timeout", "cancel"):
            if mode == "timeout":
                print('AGY_ERROR: {"status":"RESOURCE_EXHAUSTED","error_code":429,"retryable":true}', file=sys.stderr, flush=True)
            heartbeat = root / "beat"
            while True:
                heartbeat.write_text(str(time.monotonic()))
                time.sleep(0.03)
        print('AGY_ERROR: {"status":"RESOURCE_EXHAUSTED","error_code":429,"retryable":true}', file=sys.stderr)
        result = {"status": "ERROR", "error": "Quota exhausted in fake-agy", "conversation_id": cid}
    else:
        result = {"status": "SUCCESS", "response": "fixture complete", "conversation_id": cid}
    emit({"event": "result", "result": result} if stream else result)
    sys.exit(int(group == "gcp"))


def compile_stub(root):
    target = root / ("agy.exe" if os.name == "nt" else "agy")
    source = root / "fixture.rs"
    source.write_text(STUB)
    subprocess.run([os.environ.get("RUSTC", "rustc"), source, "-o", target], check=True, timeout=60)
    return target


def sandbox(root, acct, stub, node, mode):
    root.mkdir()
    cid = str(uuid.uuid4())
    env = {k: os.environ[k] for k in ("SystemRoot", "WINDIR", "COMSPEC", "PATHEXT", "TEMP", "TMP", "LANG") if k in os.environ}
    env.update({k: str(root) for k in ("HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "XDG_CONFIG_HOME")})
    system_paths = ([str(Path(env["SystemRoot"]) / "System32"), env["SystemRoot"]]
                    if os.name == "nt" else [os.defpath])
    deny = root / "deny.mjs"
    deny.write_text("throw Error('unexpected target in offline fixture');\n", encoding="utf-8")
    env.update({
        "PATH": os.pathsep.join([str(stub.parent), str(node.parent), *system_paths]),
        "AGY_BIN": str(Path(__file__).resolve().with_name("agy-bin.mjs")),
        "ACCT_BIN": str(acct), "ACCT_AGY_EXECUTABLE": str(stub),
        "ACCT_AGY_SLOT": "cloud", "ACCT_AGY_FALLBACK": "personal", "ACCT_DATA_DIR": str(root / "data"),
        "ACCT_AGY_TIMEOUT_SECS": "2" if mode == "timeout" else "20",
        "AGY_CLI_FORCE_FILE_TOKEN_STORAGE": "1", "CODEX_HOME": str(root / "unused"),
        "COSPAN_HOME": str(root / ".cospan"), "COSPAN_NO_UPDATE_CHECK": "1",
        "FIXTURE_PYTHON": sys.executable, "FIXTURE_SCRIPT": str(Path(__file__).resolve()),
        "FIXTURE_ROOT": str(root), "FIXTURE_ID": cid, "FIXTURE_MODE": mode,
    })
    for target in ("CODEX", "CLAUDE", "DSH", "PI", "GROK", "CODEBUDDY"):
        env[target + "_BIN"] = str(deny)
    for group, alias in [("gcp", "cloud"), ("consumer", "personal")]:
        auth = {"auth_method": group, "id_token": "header.eyJzdWIiOiIxMjMifQ.signature",
                "id_token_email": "fixture@example.test", "token": {"refresh_token": group}}
        if group == "gcp":
            auth.update({"project_id": "fixture-project", "region": "global"})
        source = root / (group + ".json")
        source.write_text(json.dumps(auth))
        subprocess.run([acct, "--data-dir", root / "data", "accounts", "import", "agy", source, "--alias", alias],
                       cwd=root, env=env, capture_output=True, check=True, timeout=12)
    return env, cid


def assert_rotated(root, env, alias):
    subprocess.run([env["ACCT_BIN"], "--data-dir", root / "data", "run", "agy", alias, "--no-job-bind", "--",
                    env["ACCT_AGY_EXECUTABLE"], "--check"], cwd=root, env=env, check=True, timeout=12)


def smoke(root, node, env, cid, cospan, format_name):
    def turn(job=None):
        prompt = "NEXT_REQUEST" if job else "ORIGINAL_REQUEST"
        if cospan:
            options = ["continue", "--id", job] if job else ["send", "--to", "agy", "--model", "gemini-4-hydrogen-medium", "--restricted", "--readonly"]
            cmd = [node, cospan, *options, "--wait", "--prompt", prompt]
            payload = ""
        else:
            cmd = [node, env["AGY_BIN"], "--model", "gemini-4-hydrogen-medium", "--output-format", format_name,
                   "--print-timeout", "5m", "--add-dir", str(root), "--mode", "plan", "--sandbox"]
            if job:
                cmd.extend(["--conversation", cid])
            payload = prompt
        result = subprocess.run(cmd, input=payload, cwd=root, env=env, text=True, capture_output=True, timeout=55)
        log = result.stdout + "\n" + result.stderr
        assert result.returncode == 0, log[-1800:]
        assert "fixture complete" in log and '"status": "ERROR"' not in result.stdout, log[-1400:]
        if cospan:
            match = re.search(r"\[cospan\]\s+job\s+([A-Za-z0-9_.:-]+)\s+started", log)
            assert match, log[-1000:]
            return match[1]
        return cid

    job = turn()
    turn(job)
    assert (root / "trace").read_text().splitlines() == ["gcp", "consumer", "consumer"]
    for alias in ["cloud", "personal"]:
        assert_rotated(root, env, alias)
    assert not (root / ".gemini").exists()
    print("ok", env["FIXTURE_MODE"], "cospan" if cospan else format_name,
          "same ID, GCP -> consumer -> consumer, no replay, both rotations, default home untouched", flush=True)


def retry_policy(root, node, env, cid, enabled):
    # Omit process-level overrides so the bridge must read the selected
    # device's preference, just like a desktop-controlled workflow.
    env.pop("ACCT_AGY_TIMEOUT_SECS", None)
    if enabled:
        result = subprocess.run(
            [env["ACCT_BIN"], "--data-dir", root / "data", "--json", "settings", "agy-retry",
             "--enabled", "true", "--timeout-secs", "2"], cwd=root, env=env,
            capture_output=True, text=True, check=True, timeout=10,
        )
        assert json.loads(result.stdout)["data"] == {"enabled": True, "timeout_secs": 2}
        smoke(root, node, env, cid, None, "stream-json")
        prior = (root / "beat").read_text()
        time.sleep(.3)
        assert (root / "beat").read_text() == prior
        print("ok device policy enabled, timed-out source stopped writing before handoff", flush=True)
        return
    args = ["--model", "fixture", "--output-format", "stream-json", "--mode", "plan", "--sandbox"]
    result = subprocess.run([node, env["AGY_BIN"], *args], cwd=root, env=env,
                            input="ORIGINAL_REQUEST", capture_output=True, text=True, timeout=12)
    assert result.returncode == 1 and cid in result.stdout
    assert (root / "trace").read_text().splitlines() == ["gcp"]
    assert_rotated(root, env, "cloud")
    assert not (root / ".gemini").exists()
    print("ok device policy disabled, no transfer after 429 with a configured fallback", flush=True)


def cancel(root, node, env, through_bridge):
    args = ["--model", "fixture", "--output-format", "stream-json", "--mode", "plan", "--sandbox"]
    if through_bridge:
        cmd = [node, env["AGY_BIN"], *args]
    else:
        cmd = [env["ACCT_BIN"], "--data-dir", root / "data", "run", "agy", "cloud", "--",
               env["ACCT_AGY_EXECUTABLE"], *args]
    child = subprocess.Popen(cmd, cwd=root, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                             stderr=subprocess.PIPE, start_new_session=True)
    child.stdin.write(b"ORIGINAL_REQUEST")
    child.stdin.close()
    beat = root / "beat"
    try:
        for _ in range(300):
            if beat.exists() and beat.stat().st_size:
                break
            time.sleep(.02)
        assert beat.exists()
        if through_bridge:
            child.terminate()
        else:
            os.killpg(child.pid, signal.SIGINT)
        assert child.wait(timeout=5) == (143 if through_bridge else 130)
        previous = beat.read_text()
        time.sleep(.35)
        assert beat.read_text() == previous
        assert_rotated(root, env, "cloud")
        assert (root / "trace").read_text().splitlines() == ["gcp"]
        print("ok cancel", "TERM bridge 143" if through_bridge else "INT acct 130", "no remaining writes", flush=True)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--acct", required=True, type=Path)
    parser.add_argument("--cospan", type=Path, help="Optional checkout's bin/cospan.mjs")
    opts = parser.parse_args()
    acct = opts.acct.resolve(strict=True)
    node = Path(os.environ.get("FIXTURE_NODE") or shutil.which("node")).resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix="acct-agy-qa-") as tmp:
        directory = Path(tmp).resolve()
        if os.name == "nt":
            # The developer's node directory may also contain real agent shims.
            node = Path(shutil.copyfile(node, directory / "node.exe"))
        stub = compile_stub(directory)
        cases = [("quota", "stream-json"), ("quota", "json"), ("timeout", "stream-json")]
        if opts.cospan:
            cases.append(("quota", "cospan"))
        for mode, output in cases:
            root = directory / (mode + "-" + output)
            env, cid = sandbox(root, acct, stub, node, mode)
            smoke(root, node, env, cid, opts.cospan.resolve(strict=True) if output == "cospan" else None, output)
        for enabled in (False, True):
            root = directory / ("policy-on" if enabled else "policy-off")
            env, cid = sandbox(root, acct, stub, node, "timeout" if enabled else "quota")
            retry_policy(root, node, env, cid, enabled)
        if os.name == "posix":
            for bridge in (False, True):
                root = directory / ("cancel-bridge" if bridge else "cancel-cli")
                env, _ = sandbox(root, acct, stub, node, "cancel")
                cancel(root, node, env, bridge)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--fixture"]:
        fixture(sys.argv[2:])
    else:
        main()
