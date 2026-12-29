"""One-time Codex grant-overlap diagnostic over explicitly selected trusted nodes.

The challenge and equality proofs travel through stdin/stdout only; neither is
printed or stored by this coordinator. This is a point-in-time diagnostic, not
a distributed refresh lock.
"""
from __future__ import annotations

import argparse
import collections
import json
import re
import secrets
import subprocess
from pathlib import Path


NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,79}\Z")
HOST = re.compile(r"(?:[A-Za-z0-9][A-Za-z0-9_.-]{0,79}@)?[A-Za-z0-9][A-Za-z0-9_.-]{0,127}\Z")
PROOF = re.compile(r"[0-9a-f]{64}\Z")
REASONS = {
    "not_logged_in",
    "unreadable_or_unsafe",
    "unsupported_or_invalid_auth",
    "changed_during_audit",
}


def collect(label: str, command: list[str], challenge: bytes) -> tuple[list[dict], str | None]:
    try:
        result = subprocess.run(
            command,
            input=challenge,
            capture_output=True,
            timeout=30,
            check=False,
            **({"creationflags": subprocess.CREATE_NO_WINDOW} if hasattr(subprocess, "CREATE_NO_WINDOW") else {}),
        )
        if result.returncode or len(result.stdout) > 2_000_000:
            return [], "请求失败或返回过大"
        envelope = json.loads(result.stdout)
        if not isinstance(envelope, dict) or envelope.get("ok") is not True or envelope.get("command") != "accounts":
            return [], "不支持该只读诊断或回执不可信"
        slots = envelope.get("data", {}).get("slots")
        if not isinstance(slots, list) or not slots or len(slots) > 1000:
            return [], "账号清单缺失或超出诊断范围"
        seen = set()
        checked = []
        for row in slots:
            if not isinstance(row, dict):
                return [], "账号回执格式有误"
            name, scope = row.get("alias"), row.get("scope")
            proof, reason = row.get("proof"), row.get("reason")
            if (not isinstance(name, str) or not name or len(name) > 256
                    or any(ord(c) < 32 for c in name) or scope not in ("desktop", "headless")
                    or (scope, name) in seen):
                return [], "账号回执不明确"
            seen.add((scope, name))
            if proof is not None:
                if not isinstance(proof, str) or not PROOF.fullmatch(proof) or reason is not None:
                    return [], "凭据比较回执无效"
            elif not isinstance(reason, str) or reason not in REASONS:
                return [], "未确认凭据状态"
            checked.append({"node": label, "alias": name, "scope": scope, "proof": proof, "reason": reason})
        return checked, None
    except (OSError, subprocess.TimeoutExpired, UnicodeError, ValueError, AttributeError):
        # Never echo a subprocess's bytes or errors: they may contain proofs.
        return [], "设备没有返回可核实的诊断"


def summarize(rows: list[dict], failures: list[dict]) -> dict:
    proofs = collections.defaultdict(list)
    unknown = list(failures)
    absent = []
    for row in rows:
        ref = {k: row[k] for k in ("node", "alias", "scope")}
        if row["proof"] is not None:
            proofs[row["proof"]].append(ref)
        elif row["reason"] == "not_logged_in":
            absent.append(ref)
        else:
            unknown.append({**ref, "reason": row["reason"]})
    return {
        "sampled_grants": sum(map(len, proofs.values())),
        "overlaps": [members for members in proofs.values() if len(members) > 1],
        "not_logged_in": absent,
        "unconfirmed": unknown,
        "complete_for_observed_slots": not unknown,
        "scope": "当次已纳管、可核实的本地授权；不是跨设备刷新锁或独立授权证明",
    }


def ssh_node(value: str) -> tuple[str, str]:
    label, separator, host = value.partition("=")
    if not separator or not NAME.fullmatch(label) or not HOST.fullmatch(host):
        raise argparse.ArgumentTypeError("要求 名称=已配置的 SSH 主机别名 或 名称=user@host")
    return label, host


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--acct", type=Path, help="同时纳入本机明确指定的 acct 可执行文件")
    parser.add_argument("--ssh", type=ssh_node, action="append", default=[],
                        help="明确指定已授权且已有可信 SSH 主机密钥的节点；远端 acct 必须在 PATH")
    opts = parser.parse_args()
    labels = (["local"] if opts.acct else []) + [label for label, _ in opts.ssh]
    if not labels or len(labels) > 16 or len(set(labels)) != len(labels):
        parser.error("请明确选择 1–16 个互不重复的节点标签")
    commands = []
    if opts.acct:
        commands.append(("local", [str(opts.acct.resolve(strict=True)), "--json", "accounts", "audit-codex-grants"]))
    for label, host in opts.ssh:
        commands.append((label, [
            "ssh", "-T", "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=yes",
            "-o", "ClearAllForwardings=yes", "-o", "ConnectTimeout=10", host,
            "acct", "--json", "accounts", "audit-codex-grants",
        ]))
    challenge = secrets.token_hex(32).encode("ascii") + b"\n"
    rows, failures = [], []
    for label, command in commands:
        observed, error = collect(label, command, challenge)
        rows.extend(observed)
        if error:
            failures.append({"node": label, "reason": error})
    answer = summarize(rows, failures)
    # The returned structure contains only node/slot references, not proofs.
    print(json.dumps(answer, ensure_ascii=False, indent=2))
    return 2 if failures or answer["unconfirmed"] else (3 if answer["overlaps"] else 0)


if __name__ == "__main__":
    raise SystemExit(main())
