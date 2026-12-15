import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { cargoPackages, collect, inventory, npmSources, packageNotices } from "./collect-licenses.mjs";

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

test("reads installed non-dev lock entries and refuses a mismatched npm installation", t => {
  const desktop = fixture(t);
  const path = join(desktop, "node_modules", "runtime");
  mkdirSync(path, { recursive: true });
  writeFileSync(join(desktop, "package.json"), JSON.stringify({ dependencies: { runtime: "1.0.0" } }));
  const packages = {
    "node_modules/runtime": { version: "1.0.0", integrity: "sha512-fixture", license: "MIT" },
    "node_modules/build": { version: "2.0.0", dev: true },
    "node_modules/optional": { version: "3.0.0", devOptional: true },
  };
  writeFileSync(join(desktop, "package-lock.json"), JSON.stringify({ lockfileVersion: 3, packages }));
  for (const version of ["1.0.0", "2.0.0"]) {
    writeFileSync(join(path, "package.json"), JSON.stringify({ name: "runtime", version }));
    if (version === "1.0.0") assert.deepEqual(npmSources(desktop).map(x => x.name), ["runtime"]);
    else assert.throws(() => npmSources(desktop), /does not match/);
  }
});

test("unsupported target or missing Windows desktop target stops before Cargo runs", t => {
  const out = fixture(t);
  assert.throws(() => collect(out, { out, targets: ["other"] }), /Unsupported release/);
  assert.throws(() => collect(out, { out, targets: ["aarch64-unknown-linux-musl"] }), /Windows desktop/);
});
