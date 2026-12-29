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

// Reviewed local CPUI security backport. Hash a sorted UTF-8/LF tree rather
// than a registry archive, so Windows/Git newline conversion is harmless.
function vendoredCpui(pkg) {
  const directory = dirname(pkg.manifest_path);
  const entries = [];
  function walk(folder, prefix = "") {
    for (const item of readdirSync(folder, { withFileTypes: true })) {
      const name = prefix + item.name;
      const path = join(folder, item.name);
      if (item.isDirectory()) walk(path, name + "/");
      else if (item.isFile()) {
        const text = new TextDecoder("utf-8", { fatal: true }).decode(readFileSync(path)).replace(/\r\n/g, "\n");
        entries.push(name + "\0" + sha(text));
      } else throw Error("Unexpected entry in vendored CPUI source");
    }
  }
  walk(directory);
  const digest = sha(entries.sort().join("\n"));
  if (digest !== "b2bfbf2f2c51f8cec22124e0cb5ba3551e33b759cc6bc011d7d6ec51fa307ce1") {
    throw Error("Review the vendored CPUI source before packaging");
  }
  return {
    ecosystem: "cargo", name: pkg.name, version: pkg.version, license: pkg.license,
    integrity: "sha256-tree-utf8-lf:" + digest, directory, declaredFile: pkg.license_file,
    source: "https://github.com/DEEIX-AI/cpui/commit/a0adfef861300091566f426cef600517fadc05d8",
  };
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
      if (file.startsWith("crates/acct-") || file === "apps/desktop-native/Cargo.toml") continue;
      if (file === "apps/desktop-native/vendor/cpui-desktop/Cargo.toml" &&
          pkg.name === "cpui-desktop" && pkg.version === "0.4.3") {
        result.push(vendoredCpui(pkg));
        continue;
      }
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

// Workspace licenses omitted from published crates require an exact reviewed
// revision and a verified offline copy (or a byte-identical locked sibling).
const missing = new Map([
  // asn1-rs-impl omits both workspace license files from its published
  // proc-macro archive. These are the exact root blobs at its published VCS
  // revision; LICENSE-MIT preserves the Pierre Chifflier attribution.
  ["asn1-rs-impl@0.2.0", {
    repo: "rusticata/asn1-rs",
    commit: "a20e5f7319c896737ad0f2557037817b91ad854f",
    path: "impl",
    license: "MIT/Apache-2.0",
    integrity: "sha256:7b18050c2cd6fe86c3a76584ef5e0baf286d038cda203eb6223df2cc413565f7",
    material: "asn1-rs-",
    files: {
      "LICENSE-APACHE": "a60eea817514531668d7e00765731449fe14d059d3249e0bc93b36de45f759f2",
      "LICENSE-MIT": "a5c61b93b6ee1d104af9920cf020ff3c7efe818e31fe562c72261847a728f513",
    },
  }],
  ["alloc-stdlib@0.3.0", {
    commit: "0a81fd6928ea3b33c8cd484aa4575d50ffb98012",
    repo: "dropbox/rust-alloc-no-stdlib", sibling: "alloc-no-stdlib@3.0.0",
    files: { LICENSE: "c0c56f26d9c051cac4d200c34c84e7ae9aaa853e01a982a1df08b09931e518ae" },
  }],
  ["selectors@0.41.0", {
    commit: "34d25f741765a0bdb894f8271852e633299352d8",
    repo: "servo/stylo", sibling: "cssparser@0.38.0",
    files: { LICENSE: "fab3dd6bdab226f1c08630b1dd917e11fcb4ec5e1e020e2c16f83a0a13863e85" },
  }],
]);
// Both AccessKit revisions have the identical root licensing blobs. Preserve
// the Chromium and kurbo attribution from the published source headers too.
const accesskitFiles = {
  "LICENSE-APACHE": "62c7a1e35f56406896d7aa7ca52d0cc0d272ac022b5d2796e7d6905db8a3636a",
  "LICENSE-MIT": "23f18e03dc49df91622fe2a76176497404e46ced8a715d9d2b67a7446571cca3",
  "LICENSE.chromium": "845022e0c1db1abb41a6ba4cd3c4b674ec290f3359d9d3c78ae558d4c0ed9308",
};
const accesskitRevision = "6d0a5fef47a2b4a4395b8689eb6db9d35874f7f8";
const accesskitHeader = "78bd5a262a7b130ff777290d7a9a4adc27c1a8dd2ff687ab3ab552c112740a75";
const chromium2018 = "52fddd483a5a23183bf13f7638fe94bdd096d3e4970344ccd69f0fe58ccb5929";
for (const [id, path, commit, headers] of [
  ["accesskit@0.25.2", "accesskit", "f3026222559c7f5f46d8f25cb7404de68eb149f0", {
    "src/lib.rs": chromium2018,
    "src/geometry.rs": "04075897691a2996ba2e8f5589eee2ffcd5f4f5a8155635b998737a13bfa21c7",
  }],
  ["accesskit_consumer@0.39.3", "accesskit_consumer", accesskitRevision, {
    "src/lib.rs": accesskitHeader,
    "src/node.rs": "bd141bd313b5c832fe4c0fd4d23654e989a5f847ab8f165df65b2f37ac21cc33",
    "src/iterators.rs": chromium2018,
  }],
  ["accesskit_windows@0.35.3", "adapters/windows", accesskitRevision, {
    "src/lib.rs": accesskitHeader,
    "src/node.rs": "028854c22f502254c0bcc5f29addadd9312e22115a23027fc390875bc85796a6",
  }],
  ["accesskit_winit@0.34.3", "adapters/winit", accesskitRevision, {
    "src/lib.rs": "feedfbcbb30aaf4bf0d0cc39d2ab6edf35e157dd3e598e734407c22b685e9018",
  }],
]) {
  // The winit adapter is Apache-only and carries no Chromium-derived source.
  const files = id.startsWith("accesskit_winit@")
    ? { "LICENSE-APACHE": accesskitFiles["LICENSE-APACHE"] } : accesskitFiles;
  missing.set(id, { repo: "AccessKit/accesskit", commit, path, files, headers, material: "accesskit-" });
}

function upstreamNotices(pkg, packages) {
  const id = pkg.name + "@" + pkg.version;
  const rule = missing.get(id);
  if (pkg.ecosystem !== "cargo" || !rule) return [];
  if ((rule.integrity && pkg.integrity !== rule.integrity) ||
      (rule.license && pkg.license !== rule.license)) {
    throw Error("Unexpected archive checksum or declared license for " + id);
  }
  const vcs = json(join(pkg.directory, ".cargo_vcs_info.json"));
  if (vcs.git?.sha1 !== rule.commit || (rule.path && vcs.path_in_vcs !== rule.path)) {
    throw Error("Unexpected upstream revision for " + id);
  }
  const url = "https://github.com/" + rule.repo + "/blob/" + rule.commit + "/";
  const items = [];
  for (const [name, expected] of Object.entries(rule.files)) {
    const sibling = rule.sibling && packages.get("cargo:" + rule.sibling);
    if (rule.sibling && !sibling) throw Error("Missing upstream license sibling for " + id);
    if (!sibling && !rule.material) throw Error("Missing reviewed offline license for " + id);
    const path = sibling ? join(sibling.directory, name)
      : fileURLToPath(new URL("./collect-licenses." + rule.material + name + ".txt", import.meta.url));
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
  for (const [name, expected] of Object.entries(rule.headers ?? {})) {
    const path = join(pkg.directory, name);
    within(pkg.directory, path);
    const header = readMaterial(path).match(/^(?:(?:\/\/(?![\/!])[^\n]*\n)|\n)+/)?.[0].trimEnd();
    if (!header?.includes("Copyright") || sha(header) !== expected) {
      throw Error("Unexpected upstream attribution for " + id + "/" + name);
    }
    items.push({ name: name + " (license header)", text: header, origin: url + rule.path + "/" + name });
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
  if (linux.length) {
    // The supported 1.95.0 and 1.100.1 Rust build scripts pin the 1.2.5 source,
    // with toolchain patches. The archive hash identifies the upstream base.
    entries.push({
      ecosystem: "runtime", name: "musl", version: "1.2.5 (upstream base)", targets: linux,
      license: "see upstream COPYRIGHT",
      source: "https://www.musl-libc.org/releases/musl-1.2.5.tar.gz",
      integrity: "sha256:a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4",
      files: [supplement("musl", "COPYRIGHT", "f9bc4423732350eb0b3f7ed7e91d530298476f8fec0c6c427a1c04ade22655af")],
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
          : hash === "626556344c12679d7cab2c1aa2ce80de01937b62c2c88c62f0650a469be18799" ? "1.100.1"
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
  const lines = ["LoginFerry | Third-party notices", "", ...notes, "",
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
    inputs.push("apps/desktop-native/Cargo.lock");
    for (const target of new Set(windows)) {
      unique(packages, cargoSources(project, "account-switcher-desktop",
        "apps/desktop-native/Cargo.toml", target, offline), "desktop/" + target);
    }

  }
  const audit = inventory(packages, runtimeSources(packages, out));
  const notes = [
    "Scope: locked Cargo dependencies reachable through normal or build edges for the named targets.",
    "Build helpers, macros and packaged optional components may be included even when not linked.",

    "Source archive URLs identify the exact dependency releases. The reviewed CPUI backport records its upstream patch and a normalized source-tree hash. License texts are grouped by SHA-256.",
    "The JSON manifest lists archive integrity, target membership and hashes of the UTF-8/LF texts.",
    "Runtime entries identify additional upstream material and refer to separate Rust library notices.",
    ...targets.some(t => t.endsWith("-linux-musl")) ?
      ["The Linux CLI uses its Rust target's patched musl base. See the accompanying Rust-Linux-LICENSE.html and build toolchain for the precise revision."] : [],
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
