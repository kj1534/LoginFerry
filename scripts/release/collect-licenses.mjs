// Node 24. Run after npm ci and before loading any private signing key.
// A package's SPDX label alone does not preserve its copyright statements.
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { lstatSync, mkdirSync, readdirSync, readFileSync, realpathSync, writeFileSync } from "node:fs";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { parseArgs } from "node:util";

const projectRoot = fileURLToPath(new URL("../../", import.meta.url));
const standard = ["x86_64-pc-windows-msvc", "x86_64-unknown-linux-musl", "aarch64-unknown-linux-musl"];
const supported = new Set([...standard, "aarch64-pc-windows-msvc"]);
const sha = data => createHash("sha256").update(data).digest("hex");
const json = file => JSON.parse(readFileSync(file, "utf8"));
const compare = (a, b) => a < b ? -1 : a > b ? 1 : 0;

function within(folder, path) {
  const rel = relative(realpathSync(folder), realpathSync(path));
  if (!rel || rel === ".." || rel.startsWith(".." + sep) || isAbsolute(rel)) {
    throw Error("The license source is outside its package");
  }
  return rel.replaceAll("\\", "/");
}

// Walk from the distributed binary. Include build helpers and macros
// conservatively. Skip unrelated roots and dependencies used only by tests.
export function cargoPackages(metadata, name) {
  const nodes = new Map(metadata.resolve.nodes.map(node => [node.id, node]));
  const entry = metadata.packages.find(pkg => pkg.name === name && metadata.workspace_members.includes(pkg.id));
  if (!entry) throw Error("Missing Cargo workspace package " + name);
  const visited = new Set();
  function walk(id) {
    if (visited.has(id)) return;
    visited.add(id);
    for (const dep of nodes.get(id).deps) {
      if (dep.dep_kinds.some(kind => kind.kind !== "dev")) walk(dep.pkg);
    }
  }
  walk(entry.id);
  return metadata.packages.filter(pkg => visited.has(pkg.id));
}

function crateChecksums(lock) {
  // Only consume Cargo's generated package name, version and checksum fields.
  const sums = new Map();
  for (const block of readFileSync(lock, "utf8").split(/^\[\[package\]\]\s*$/m).slice(1)) {
    const sum = block.match(/^checksum = "([a-f0-9]{64})"$/m)?.[1];
    if (sum) sums.set(block.match(/^name = "([^"]+)"$/m)[1] + "@" +
      block.match(/^version = "([^"]+)"$/m)[1], sum);
  }
  return sums;
}

function cargoSources(project, name, manifest, target, offline) {
  const args = ["metadata", "--format-version", "1", "--locked",
    "--filter-platform", target, "--manifest-path", manifest];
  if (offline) args.push("--offline");
  const stdout = execFileSync("cargo", args, {
    cwd: project, encoding: "utf8", maxBuffer: 64 * 1024 * 1024, stdio: ["ignore", "pipe", "inherit"],
  });
  const packages = cargoPackages(JSON.parse(stdout), name);
  const checksums = crateChecksums(join(project, dirname(manifest), "Cargo.lock"));
  const result = [];
  for (const pkg of packages) {
    if (!pkg.source) {
      const file = within(project, pkg.manifest_path);
      if (file.startsWith("crates/acct-") || file === "apps/desktop/src-tauri/Cargo.toml") continue;
      throw Error("Unreviewed local dependency " + pkg.name);
    }
    if (pkg.source !== "registry+https://github.com/rust-lang/crates.io-index") {
      throw Error("Unreviewed source for " + pkg.name);
    }
    const checksum = checksums.get(pkg.name + "@" + pkg.version);
    if (!checksum) throw Error("No lock checksum for " + pkg.name);
    result.push({
      ecosystem: "cargo", name: pkg.name, version: pkg.version, license: pkg.license,
      integrity: "sha256:" + checksum, directory: dirname(pkg.manifest_path), declaredFile: pkg.license_file,
      source: "https://crates.io/api/v1/crates/" + pkg.name + "/" + pkg.version + "/download",
    });
  }
  return result;
}

export function npmSources(desktop) {
  const lock = json(join(desktop, "package-lock.json"));
  if (lock.lockfileVersion !== 3) throw Error("Expected package-lock v3");
  const packages = [];
  for (const [key, info] of Object.entries(lock.packages)) {
    if (!key || info.dev) continue;
    const directory = join(desktop, key);
    if (!lstatSync(directory, { throwIfNoEntry: false }) && (info.optional || info.devOptional)) continue;
    const rel = within(desktop, directory);
    if (rel !== key || !key.startsWith("node_modules/")) throw Error("Unexpected npm package path");
    const pkg = json(join(directory, "package.json"));
    const expected = info.name ?? key.split("node_modules/").at(-1);
    if (!info.integrity || pkg.name !== expected || pkg.version !== info.version) {
      throw Error("npm installation does not match package-lock for " + expected);
    }
    packages.push({
      ecosystem: "npm", name: pkg.name, version: pkg.version, directory,
      integrity: info.integrity, license: info.license ?? pkg.license ?? null,
      source: "https://www.npmjs.com/package/" + pkg.name + "/v/" + pkg.version,
    });
  }
  const required = json(join(desktop, "package.json")).dependencies;
  for (const name of Object.keys(required)) {
    if (!packages.some(pkg => pkg.name === name)) throw Error("Missing production dependency " + name);
  }
  return packages;
}

const title = name => /^(?:licen[sc]es?|unlicen[sc]e|copying|copyright|notices?|patents|third[-_ ]party[-_ ](?:licenses?|notices?))(?:$|[-_. ])/i.test(name);
const textFile = name => !/\.(?:c|cpp|h|rs|js|ts|py|png|svg|dll|exe|o|a|lib|wasm)$/i.test(name);

function readMaterial(file) {
  const stat = lstatSync(file);
  if (!stat.isFile() || stat.size > 4 * 1024 * 1024) throw Error("Invalid notice file");
  const text = new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(file)).replace(/\r\n?/g, "\n");
  if (!text.trim() || text.includes("\0")) throw Error("Empty or binary notice file");
  return text;
}

export function packageNotices(pkg) {
  const results = new Map();
  function include(path) {
    const name = within(pkg.directory, path);
    results.set(name, { name, text: readMaterial(path) });
  }
  function walk(folder, licenses = false) {
    for (const item of readdirSync(folder, { withFileTypes: true })) {
      if (item.name === "node_modules" || item.name === ".git") continue;
      const file = join(folder, item.name);
      if (item.isDirectory()) walk(file, licenses || /^licen[sc]es?$/i.test(item.name));
      else if ((licenses || title(item.name)) && textFile(item.name)) include(file);
    }
  }
  walk(pkg.directory);
  if (pkg.declaredFile) include(resolve(pkg.directory, pkg.declaredFile));
  return [...results.values()].sort((a, b) => compare(a.name, b.name));
}

// Six crates omit workspace license files. Bind each record to its published
// VCS revision. Other locked crates carry byte-identical copies of three
// upstream files. The WebView2 bindings share the same MIT text in both commits.
const missing = new Map([
  ["alloc-stdlib@0.3.0", {
    commit: "0a81fd6928ea3b33c8cd484aa4575d50ffb98012",
    repo: "dropbox/rust-alloc-no-stdlib", sibling: "alloc-no-stdlib@3.0.0",
    files: { LICENSE: "c0c56f26d9c051cac4d200c34c84e7ae9aaa853e01a982a1df08b09931e518ae" },
  }],
  ["tauri-plugin@2.8.1", {
    commit: "e8a798648533627cda58889c09ec970a47e56dc8",
    repo: "tauri-apps/tauri", sibling: "tauri@2.13.0",
    files: {
      "LICENSE-APACHE-2.0": "0d542e0c8804e39aa7f37eb00da5a762149dc682d7829451287e11b938e94594",
      "LICENSE-MIT": "9dd42ea92cff2ede5cd477cbfcce051b2d0115c0ac7f368ee88cb545055dff1d",
    },
  }],
  ["selectors@0.41.0", {
    commit: "34d25f741765a0bdb894f8271852e633299352d8",
    repo: "servo/stylo", sibling: "cssparser@0.38.0",
    files: { LICENSE: "fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85" },
  }],
]);
for (const [id, commit] of [
  ["webview2-com@0.39.1", "edc2caf886175ccaebe86078c9cfe1ae2a187328"],
  ["webview2-com-sys@0.39.1", "edc2caf886175ccaebe86078c9cfe1ae2a187328"],
  ["webview2-com-macros@0.8.1", "dffa41a8a46d3f5565eefbff2de57d38d399f158"],
]) {
  missing.set(id, { commit, repo: "wravery/webview2-rs",
    files: { LICENSE: "0dcf41516e608bbcb6cdc5229feb7b86fe4a643b85e7df251133c93408fdac73" } });
}

function upstreamNotices(pkg, packages) {
  const id = pkg.name + "@" + pkg.version;
  const rule = missing.get(id);
  if (pkg.ecosystem !== "cargo" || !rule) return [];
  const vcs = json(join(pkg.directory, ".cargo_vcs_info.json"));
  if (vcs.git?.sha1 !== rule.commit) throw Error("Unexpected upstream revision for " + id);
  const url = "https://github.com/" + rule.repo + "/blob/" + rule.commit + "/";
  const items = [];
  for (const [name, expected] of Object.entries(rule.files)) {
    const path = rule.sibling ? join(packages.get("cargo:" + rule.sibling).directory, name)
      : fileURLToPath(new URL("./collect-licenses.webview2.txt", import.meta.url));
    const text = readMaterial(path);
    if (sha(text) !== expected) throw Error("Unexpected upstream license for " + id);
    // selectors carries the MPL notice in lib.rs. Supply that header and the
    // complete MPL 2.0 text distributed with the sibling CSS parser.
    if (pkg.name === "selectors") {
      const header = readMaterial(join(pkg.directory, "lib.rs")).match(/^\/\*[\s\S]*?\*\//)?.[0];
      if (!header?.includes("mozilla.org/MPL/2.0/") || !text.includes("Mozilla Public License Version 2.0")) {
        throw Error("Missing MPL 2.0 terms for " + id);
      }
      items.push({ name: "lib.rs (license header)", text: header, origin: url + "selectors/lib.rs" });
      items.push({ name: "MPL 2.0", text, origin: "https://mozilla.org/MPL/2.0/ (text from cssparser 0.38.0)" });
    } else items.push({ name, text, origin: url + name });
  }
  return items;
}

function unique(packages, list, target) {
  for (const pkg of list) {
    const key = pkg.ecosystem + ":" + pkg.name + "@" + pkg.version;
    const known = packages.get(key);
    if (known && known.integrity !== pkg.integrity) throw Error("Conflicting sources for " + key);
    if (!known) packages.set(key, { ...pkg, targets: new Set() });
    packages.get(key).targets.add(target);
  }
}

// These components are linked by the toolchain or shipped in a crate's
// precompiled archive. Their notices are separate from the Rust wrappers.
function supplement(file, name, expected) {
  const text = readMaterial(fileURLToPath(new URL("./collect-licenses." + file + ".txt", import.meta.url)));
  if (sha(text) !== expected) throw Error("Unexpected release material: " + name);
  return { name, text };
}

function runtimeSources(packages, out) {
  const entries = [];
  const targets = [...new Set([...packages.values()].flatMap(pkg => [...pkg.targets]))].sort();
  const linux = targets.filter(t => t.endsWith("-linux-musl"));
  const windows = targets.filter(t => t.endsWith("-windows-msvc"));
  const desktop = windows.filter(t => t.startsWith("desktop/"));
  if (linux.length) {
    // Rust 1.95.0's src/ci/docker/scripts/musl.sh pins the 1.2.5 source,
    // with toolchain patches. The archive hash identifies the upstream base.
    entries.push({
      ecosystem: "runtime", name: "musl", version: "1.2.5 (upstream base)", targets: linux,
      license: "see upstream COPYRIGHT",
      source: "https://www.musl-libc.org/releases/musl-1.2.5.tar.gz",
      integrity: "sha256:a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4",
      files: [supplement("musl", "COPYRIGHT", "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af")],
    });
  }
  if (desktop.length) {
    const bindings = packages.get("cargo:webview2-com-sys@0.39.1");
    if (!bindings) throw Error("Review WebView2 SDK version before release");
    const loaders = desktop.map(target => {
      const arm = target.includes("aarch64");
      const file = (arm ? "arm64" : "x64") + "/WebView2LoaderStatic.lib";
      const expected = arm ? "4a1ca4b518337c508aa0d778b220c6e59558fce21f4fd0d79a6ea944dd9d5208"
        : "89c6b872783b8f6c3cedbff618adb42082d455c615453ae10cfc753f1e8f25d8";
      if (sha(readFileSync(join(bindings.directory, file))) !== expected) throw Error("Unexpected WebView2 loader");
      return { file, sha256: expected };
    });
    entries.push({
      ecosystem: "runtime", name: "Microsoft.Web.WebView2", version: "1.0.3800.47", targets: desktop,
      license: "see SDK license and notices", loaders,
      source: "https://api.nuget.org/v3-flatcontainer/microsoft.web.webview2/1.0.3800.47/microsoft.web.webview2.1.0.3800.47.nupkg",
      integrity: "sha256:56c9f26bdd07916a2d1949fb58a5c7e434dfa1173577dca879206050c4e718db",
      files: [
        // A single trailing space is absent in the checked-in notice.
        { ...supplement("webview2-sdk-license", "LICENSE.txt", "2b39e78c5ea2ac66e1351236372b7d676ceca22b432fd9275f10b77f64abc3ef"),
          sourceSha256: "0af8f1b807512aae39c2ac1aa4d0cae65cabecb6fd554b8439a5162a0d6eca55" },
        supplement("webview2-sdk-notice", "NOTICE.txt", "106423785c5b7eba0a8e61d1837f2132e9c828e20ad530f565d981c1df60dd90"),
      ],
    });
  }
  const sysroot = execFileSync("rustc", ["--print", "sysroot"], { encoding: "utf8" }).trim();
  const files = ["Apache-2.0.txt", "MIT.txt"].map(name => ({
    name, text: readMaterial(join(sysroot, "share/doc/rust/licenses", name)),
  }));
  for (const [system, group] of [["Linux", linux], ["Windows", windows]]) {
    if (!group.length) continue;
    const file = "Rust-" + system + "-LICENSE.html";
    const path = join(out, file);
    const stat = lstatSync(path, { throwIfNoEntry: false });
    if (stat && (!stat.isFile() || stat.size < 1000)) throw Error("Invalid Rust library copyright file");
    const hash = stat && sha(readFileSync(path));
    entries.push({
      ecosystem: "runtime", name: "Rust standard library (" + system + ")", targets: group,
      license: "Apache-2.0 OR MIT", source: "https://github.com/rust-lang/rust", files,
      version: hash === "90567e2718bf7fd65a71a3a43c5596488e80e5f51ed02bfea6fec54458b5f3d1" ? "1.95.0"
        : hash === "68129500b616d5838629e68f55ff3aed5e096dacf60ce9eb41bbe599a563afa6" ? "1.98.1"
          : "see build toolchain",
      copyright: hash ? { file, sha256: hash } : { file, missing: true },
    });
  }
  return entries;
}

export function inventory(packages, runtimes = []) {
  const texts = new Map();
  const dependencies = [];
  const missingText = [];
  const sorted = [...packages.keys()].sort().map(key => packages.get(key));
  for (const pkg of [...sorted, ...runtimes]) {
    let files = pkg.files ?? packageNotices(pkg);
    if (!files.length) files = upstreamNotices(pkg, packages);
    if (!pkg.files && !files.some(file => /licen[sc]e|copying|mpl 2\.0/i.test(file.name))) {
      missingText.push(pkg.ecosystem + ":" + pkg.name + "@" + pkg.version);
    }
    const notices = files.map(({ name, text, origin, sourceSha256 }) => {
      const hash = sha(text);
      if (!texts.has(hash)) texts.set(hash, { number: texts.size + 1, text });
      return { name, origin, sourceSha256, section: texts.get(hash).number, sha256: hash };
    });
    const { ecosystem, name, version, source, integrity, license } = pkg;
    dependencies.push({ ecosystem, name, version, source, integrity, license, targets: [...pkg.targets].sort(),
      loaders: pkg.loaders, copyright: pkg.copyright, notices });
  }
  if (missingText.length) throw Error("Missing third-party license text for " + missingText.join(", "));
  if (!dependencies.length) throw Error("No third-party dependencies resolved");
  return { dependencies, texts };
}

function render({ dependencies, texts }, notes, projectLicense) {
  const lines = ["LoginFerry（号渡） | Third-party notices", "", ...notes, "",
    "Project license", "", projectLicense, "", "Dependency index", ""];
  for (const dep of dependencies) {
    lines.push(dep.ecosystem + " " + dep.name + " " + dep.version + " — " + (dep.license || "see license text"),
      "  " + dep.source, "  " + dep.targets.join(", "));
    if (dep.copyright) lines.push("  " + dep.copyright.file + (dep.copyright.missing ? " (not supplied)" : ""));
    for (const file of dep.notices) {
      lines.push("  [" + file.section + "] " + file.name + (file.origin ? " — " + file.origin : ""));
    }
    lines.push("");
  }
  for (const { number, text } of texts.values()) lines.push("===== [" + number + "] =====", "", text, "");
  return lines.join("\n");
}

export function collect(project, { out, targets = standard, cliOnly = false, offline = false }) {
  if (!out) throw Error("Provide --out-dir <directory>");
  if (!targets.length || targets.some(target => !supported.has(target))) throw Error("Unsupported release target");
  const windows = targets.filter(t => t.endsWith("-pc-windows-msvc"));
  if (!cliOnly && !windows.length) throw Error("Specify a Windows desktop target or --cli-only");
  const packages = new Map();
  const inputs = ["Cargo.lock"];
  for (const target of new Set(targets)) {
    unique(packages, cargoSources(project, "acct-cli", "Cargo.toml", target, offline), "cli/" + target);
  }
  if (!cliOnly) {
    inputs.push("apps/desktop/src-tauri/Cargo.lock", "apps/desktop/package-lock.json");
    for (const target of new Set(windows)) {
      unique(packages, cargoSources(project, "account-switcher-desktop",
        "apps/desktop/src-tauri/Cargo.toml", target, offline), "desktop/" + target);
    }
    unique(packages, npmSources(join(project, "apps/desktop")), "desktop/frontend");
  }
  const audit = inventory(packages, runtimeSources(packages, out));
  const notes = [
    "Scope: locked Cargo dependencies reachable through normal or build edges for the named targets.",
    "Build helpers, macros and packaged optional components may be included even when not linked.",
    ...cliOnly ? [] : ["The desktop includes installed non-dev npm lock entries, including optional type peers."],
    "Source archive URLs identify the exact dependency releases. License texts are grouped by SHA-256.",
    "The JSON manifest lists archive integrity, target membership and hashes of the UTF-8/LF texts.",
    "Runtime entries identify additional upstream material and refer to separate Rust library notices.",
    ...targets.some(t => t.endsWith("-linux-musl")) ?
      ["The Linux release uses Rust 1.95.0's patched musl base. Check the toolchain for custom builds."] : [],
    "System DLLs, installer engines and separately installed applications are outside this inventory.",
  ];
  const body = render(audit, notes, readMaterial(join(project, "LICENSE")));
  const manifest = {
    schema: 1, scope: notes, inputs: inputs.map(file => ({ file, sha256: sha(readFileSync(join(project, file))) })),
    notices: { file: "THIRD-PARTY-NOTICES.txt", sha256: sha(body), sections: audit.texts.size },
    dependencies: audit.dependencies,
  };
  mkdirSync(out, { recursive: true });
  writeFileSync(join(out, manifest.notices.file), body, "utf8");
  writeFileSync(join(out, "THIRD-PARTY-MANIFEST.json"), JSON.stringify(manifest, null, 2) + "\n", "utf8");
  console.log("Collected", packages.size, "packages,", audit.dependencies.length - packages.size, "runtime entries and",
    audit.texts.size, "distinct texts.");
  return manifest;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  const { values } = parseArgs({ options: {
    "out-dir": { type: "string" }, target: { type: "string", multiple: true },
    "cli-only": { type: "boolean" }, offline: { type: "boolean" },
  } });
  collect(projectRoot, { out: values["out-dir"], targets: values.target, cliOnly: values["cli-only"], offline: values.offline });
}
