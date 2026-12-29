import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { cargoPackages, collect, inventory, packageNotices } from "./collect-licenses.mjs";

function fixture(t) {
  const dir = mkdtempSync(join(tmpdir(), "acct-notices-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("walks normal and build edges from the package, handling shared dependencies and cycles", () => {
  const packages = ["app", "core", "macro", "dev", "other"].map(name => ({ id: name, name }));
  const node = (id, ...edges) => ({ id, deps: edges.map(([pkg, kind]) => ({ pkg, dep_kinds: [{ kind }] })) });
  const nodes = [
    node("app", ["core", null], ["macro", "build"], ["dev", "dev"]),
    node("core", ["macro", null]), node("macro", ["core", null]), node("other"), node("dev"),
  ];
  const data = { packages, workspace_members: ["app", "other"], resolve: { nodes } };
  assert.deepEqual(cargoPackages(data, "app"), packages.slice(0, 3));
  assert.throws(() => cargoPackages(data, "missing"), /Missing Cargo/);
});

test("retains nested attribution and multiple license files but emits identical text once", t => {
  const directory = fixture(t);
  mkdirSync(join(directory, "third_party", "math"), { recursive: true });
  writeFileSync(join(directory, "LICENSE"), "See LICENSE-BSD and third_party/math/LICENSE\n");
  writeFileSync(join(directory, "LICENSE-BSD"), "BSD text\r\n");
  writeFileSync(join(directory, "third_party", "math", "LICENSE"), "BSD text\n");
  writeFileSync(join(directory, "NOTICE.txt"), "Contributor attribution\n");
  const pkg = { directory, ecosystem: "cargo", name: "demo", version: "1", targets: new Set(["cli"]) };
  const report = inventory(new Map([["cargo:demo@1", pkg]]));
  const files = report.dependencies[0].notices;
  assert.equal(files.length, 4);
  assert.equal(report.texts.size, 3);
  assert.equal(files.find(f => f.name === "LICENSE-BSD").section,
    files.find(f => f.name === "third_party/math/LICENSE").section);
  assert.ok(!JSON.stringify(report.dependencies).includes(directory));
});

test("rejects missing text, binary data and declared licenses outside the package", t => {
  const parent = fixture(t);
  const directory = join(parent, "pkg");
  mkdirSync(directory);
  writeFileSync(join(parent, "LICENSE"), "Unrelated");
  writeFileSync(join(directory, "NOTICE"), "Not a stand-alone grant");
  assert.throws(() => inventory(new Map([["demo", { directory, targets: [] }]])), /Missing third-party/);
  assert.throws(() => packageNotices({ directory, declaredFile: "../LICENSE" }), /outside/);
  writeFileSync(join(directory, "LICENSE"), Buffer.from([0, 1, 2]));
  assert.throws(() => packageNotices({ directory }), /binary/);
});

test("recovers pinned root license and attribution for an offline crate, rejects revision and header changes", t => {
  const directory = fixture(t);
  mkdirSync(join(directory, "src"));
  const vcsPath = join(directory, ".cargo_vcs_info.json");
  const lib = join(directory, "src", "lib.rs");
  const crate = { directory, ecosystem: "cargo", name: "accesskit_winit", version: "0.34.3",
    license: "Apache-2.0", targets: new Set(["desktop/x86_64-pc-windows-msvc"]) };
  const packages = new Map([["cargo:accesskit_winit@0.34.3", crate]]);
  const vcs = { git: { sha1: "6d0a5fef47a2b4a4395b8689eb6db9d35874f7f8" }, path_in_vcs: "adapters/winit" };
  const header = "// Copyright 2022 The AccessKit Authors. All rights reserved.\n" +
    "// Licensed under the Apache License, Version 2.0 (found in\n" +
    "// the LICENSE-APACHE file).\n\n";
  writeFileSync(vcsPath, JSON.stringify(vcs));
  writeFileSync(lib, header + "fn example() {}\n");
  const notices = inventory(packages).dependencies[0].notices;
  assert.deepEqual(notices.map(n => n.name), ["LICENSE-APACHE", "src/lib.rs (license header)"]);
  assert.equal(notices[0].sha256, "62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a");
  assert.match(notices[0].origin, /6d0a5fef47a2b4a4395b8689eb6db9d35874f7f8\/LICENSE-APACHE$/);
  writeFileSync(lib, header.replace("2022", "2023") + "fn example() {}\n");
  assert.throws(() => inventory(packages), /Unexpected upstream attribution/);
  writeFileSync(vcsPath, JSON.stringify({ ...vcs, git: { sha1: "changed" } }));
  assert.throws(() => inventory(packages), /Unexpected upstream revision/);
  writeFileSync(vcsPath, JSON.stringify({ ...vcs, path_in_vcs: "other" }));
  assert.throws(() => inventory(packages), /Unexpected upstream revision/);
  assert.throws(() => inventory(new Map([["unknown", { ...crate, version: "0.34.4" }]])), /Missing third-party/);
});

test("asn1-rs-impl fallback preserves both exact license texts and checks archive, declaration, and revision", t => {
  const directory = fixture(t);
  const vcsPath = join(directory, ".cargo_vcs_info.json");
  const vcs = {
    git: { sha1: "a20e5f7319c896737ad0f2557037817b91ad854f" },
    path_in_vcs: "impl",
  };
  writeFileSync(vcsPath, JSON.stringify(vcs));
  const pkg = {
    directory, ecosystem: "cargo", name: "asn1-rs-impl", version: "0.2.0",
    license: "MIT/Apache-2.0",
    integrity: "sha256:7b18050c2cd6fe86c3a76584ef5e0baf286d038cda203eb6223df2cc413565f7",
    targets: new Set(["cli/x86_64-pc-windows-msvc"]),
  };
  const from = value => inventory(new Map([["cargo:asn1-rs-impl@0.2.0", value]]));
  const report = from(pkg);
  const notices = report.dependencies[0].notices;
  assert.deepEqual(notices.map(n => [n.name, n.sha256]), [
    ["LICENSE-APACHE", "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2"],
    ["LICENSE-MIT", "a5c61b93b6ee1d104af9920cf020ff3c7efe818e31fe562c72261847a728f513"],
  ]);
  assert.match(notices[1].origin,
    /rusticata\/asn1-rs\/blob\/a20e5f7319c896737ad0f2557037817b91ad854f\/LICENSE-MIT$/);
  assert.ok([...report.texts.values()].some(v => v.text.includes("Copyright (c) 2017 Pierre Chifflier")));
  assert.throws(() => from({ ...pkg, integrity: "sha256:" + "0".repeat(64) }), /Unexpected archive checksum/);
  assert.throws(() => from({ ...pkg, license: "MIT" }), /Unexpected archive checksum or declared license/);
  writeFileSync(vcsPath, JSON.stringify({ ...vcs, path_in_vcs: "other" }));
  assert.throws(() => from(pkg), /Unexpected upstream revision/);
  writeFileSync(vcsPath, JSON.stringify({ ...vcs, git: { sha1: "unknown" } }));
  assert.throws(() => from(pkg), /Unexpected upstream revision/);
});

test("unsupported target or missing Windows desktop target stops before Cargo runs", t => {
  const out = fixture(t);
  assert.throws(() => collect(out, { out, targets: ["other"] }), /Unsupported release/);
  assert.throws(() => collect(out, { out, targets: ["aarch64-unknown-linux-musl"] }), /Windows desktop/);
});
