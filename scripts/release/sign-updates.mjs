// Only this step needs the private signing key. No app, test runner or compiler receives it.
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { createRequire } from "node:module";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

function decode(text) {
  if (!/^[A-Za-z0-9+/]+={0,2}$/.test(text)) throw Error("Invalid base64");
  return Buffer.from(text, "base64");
}

// Tauri 2 uses a Minisign ED (prehashed) signature and signs its trusted comment separately.
// Check both before a manifest can be uploaded. The native app verifies them again with minisign-verify.
export function verifyUpdate(payload, signature, publicKey, version, file) {
  const [, key] = decode(publicKey.trim()).toString().split(/\r?\n/);
  const [, body, trusted, seal] = decode(signature.trim()).toString().split(/\r?\n/);
  const pk = decode(key), packet = decode(body);
  if (pk.length !== 42 || pk.toString("ascii",0,2) !== "Ed" || packet.length !== 74 ||
      packet.toString("ascii",0,2) !== "ED" || !pk.subarray(2,10).equals(packet.subarray(2,10))) {
    throw Error("Unexpected signing key or signature format");
  }
  const comment = trusted?.match(/^trusted comment: (.+)$/)?.[1];
  const versions = comment?.split("\t").filter(item => item.startsWith("version:"));
  if (versions?.length !== 1 || versions[0] !== "version:" + version) {
    throw Error("Signed version does not match the desktop version");
  }
  const filenames = comment?.split("\t").filter(item => item.startsWith("file:"));
  if (filenames?.length !== 1 || filenames[0] !== "file:" + file) {
    throw Error("Signed filename does not match the installer");
  }
  const keyObject = createPublicKey({
    format: "der", type: "spki",
    key: Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), pk.subarray(10)]),
  });
  const sig = packet.subarray(10);
  if (!verify(null, createHash("blake2b512").update(payload).digest(), keyObject, sig) ||
      !verify(null, Buffer.concat([sig, Buffer.from(comment)]), keyObject, decode(seal))) {
    throw Error("The updater signature or trusted comment is invalid");
  }
}

function windowsTargets(version, arch, files) {
  if (!["x86_64", "aarch64"].includes(arch)) throw Error("Unknown Windows architecture");
  const prefix = "AccountSwitcher_" + version + "_" + (arch === "x86_64" ? "x64" : "arm64");
  const nsis = prefix + "-setup.exe";
  const msi = files.find(file => file.startsWith(prefix) && /^_[a-zA-Z-]+\.msi$/.test(file.slice(prefix.length)));
  if (files.length !== 2 || !files.includes(nsis) || !msi) throw Error("Both NSIS and MSI are required for this version and architecture");
  return [nsis, msi];
}

export function updateManifest({ version, repo, arch, installers, publicKey }) {
  if (!/^\d+\.\d+\.\d+$/.test(version) || !/^[\w.-]+\/[\w.-]+$/.test(repo)) throw Error("Invalid release identity");
  const base = "windows-" + arch;
  windowsTargets(version, arch, installers.map(entry => entry.file));
  const platforms = {};
  for (const { file, signature, data } of installers) {
    const target = base + (file.endsWith(".msi") ? "-msi" : "-nsis");
    verifyUpdate(data, signature, publicKey, version, file);
    platforms[target] = { signature, url: "https://github.com/" + repo + "/releases/download/v" + version + "/" + file };
  }
  platforms[base] = platforms[base + "-nsis"];
  return { version, pub_date: new Date().toISOString(), platforms };
}

async function sign(directory, repo) {
  const { TAURI_SIGNING_PUBLIC_KEY: publicKey, TAURI_UPDATER_ENDPOINT: endpoint } = process.env;
  if (!process.env.TAURI_SIGNING_PRIVATE_KEY?.trim() || !process.env.TAURI_SIGNING_PRIVATE_KEY_PASSWORD ||
      !publicKey?.trim() || !repo || endpoint !== "https://github.com/" + repo + "/releases/latest/download/latest.json") {
    throw Error("Set the Tauri signing key, password, public key and matching release endpoint");
  }
  const require = createRequire(new URL("./package.json", import.meta.url));
  const cli = require("@tauri-apps/cli");
  const { version } = require("../../apps/desktop-native/installer/tauri.conf.json");
  const expected = JSON.parse(readFileSync(join(directory, "update-config.json"), "utf8"));
  if (expected.version !== version || expected.pubkey !== publicKey.trim() || expected.endpoint !== endpoint) {
    throw Error("The signed source differs from the build configuration");
  }
  const names = windowsTargets(version, expected.arch,
    readdirSync(directory).filter(name => name.endsWith("-setup.exe") || name.endsWith(".msi")));
  const build = [...names, "AccountSwitcher-LICENSE.txt", "Rust-Linux-LICENSE.html", "Rust-Windows-LICENSE.html",
    "THIRD-PARTY-NOTICES.txt", "THIRD-PARTY-MANIFEST.json",
    "acct-" + expected.arch + "-pc-windows-msvc.zip",
    "acct-x86_64-unknown-linux-musl.tar.gz", "acct-aarch64-unknown-linux-musl.tar.gz"];
  const checksum = file => createHash("sha256").update(readFileSync(join(directory, file))).digest("hex") + "  " + file;
  const before = new Set(readFileSync(join(directory, "SHA256SUMS.txt"), "utf8").split(/\r?\n/));
  if (!build.every(file => before.has(checksum(file)))) throw Error("A release asset differs from its build checksum");
  const installers = [];
  for (const file of names) {
    const path = join(directory, file);
    if (!await cli.run(["signer", "sign", "--app-version", version, path], "tauri")) throw Error("Signing failed");
    installers.push({ file, signature: readFileSync(path + ".sig", "utf8").trim(), data: readFileSync(path) });
  }
  const manifest = updateManifest({ version, repo, arch: expected.arch, publicKey, installers });
  writeFileSync(join(directory, "latest.json"), JSON.stringify(manifest, null, 2) + "\n");
  const assets = [...build, "latest.json", ...names.map(name => name + ".sig")].sort();
  const sums = assets.map(checksum);
  writeFileSync(join(directory, "SHA256SUMS.txt"), sums.join("\n") + "\n");
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  if (!process.argv[2] || !process.argv[3]) throw Error("Usage: node sign-updates.mjs <output-dir> <owner/repo>");
  await sign(resolve(process.argv[2]), process.argv[3]);
}
