import { generateKeyPairSync, sign, createHash } from "node:crypto";
import { test } from "node:test";
import assert from "node:assert/strict";
import { verifyUpdate, updateManifest } from "./sign-updates.mjs";

const data = Buffer.from("fixture");
const b64 = text => Buffer.from(text).toString("base64");
const pair = generateKeyPairSync("ed25519");
const keyId = Buffer.alloc(8, 1);
const raw = pair.publicKey.export({ format: "der", type: "spki" }).subarray(-32);
const publicKey = b64("untrusted comment: fixture\n" + b64(Buffer.concat([Buffer.from("Ed"), keyId, raw])));
const signature = sign(null, createHash("blake2b512").update(data).digest(), pair.privateKey);
const packet = b64(Buffer.concat([Buffer.from("ED"), keyId, signature]));
const comment = "timestamp:1\tfile:test\tversion:0.3.0";
const sealFor = value => b64(sign(null, Buffer.concat([signature,Buffer.from(value)]), pair.privateKey));
const proof = (text, original=comment) => b64(["untrusted comment: fixture", packet, "trusted comment: " + text, sealFor(original)].join("\n"));
const encoded = proof(comment);
const options = {
  repo:"example/release", version:"0.3.0", arch:"x86_64", publicKey,
  installers:["AccountSwitcher_0.3.0_x64-setup.exe","AccountSwitcher_0.3.0_x64_zh-CN.msi"]
    .map(file=>{ const value=comment.replace("file:test","file:"+file); return {file,signature:proof(value,value),data}; }),
};

test("binds each installer to its Windows bundle type and uses NSIS as fallback", () => {
  const manifest = updateManifest(options);
  assert.equal(manifest.platforms["windows-x86_64"].url,manifest.platforms["windows-x86_64-nsis"].url);
  assert.match(manifest.platforms["windows-x86_64-msi"].url, /\/releases\/download\/v0\.3\.0\/.*\.msi$/);
  assert.throws(()=>updateManifest({...options,installers:options.installers.slice(1)}));
  assert.throws(()=>updateManifest({...options,arch:"aarch64"}));
  assert.throws(()=>updateManifest({...options,installers:options.installers.map((entry,i)=>({...entry,signature:options.installers[1-i].signature}))}));
});

test("rejects missing and altered signed versions, replaced payloads and altered seals", () => {
  verifyUpdate(data, encoded, publicKey, "0.3.0", "test");
  assert.throws(()=>verifyUpdate(data, encoded, publicKey, "0.3.1", "test"));
  assert.throws(()=>verifyUpdate(data, encoded, publicKey, "0.3.0", "other"));
  assert.throws(()=>verifyUpdate(data, proof("timestamp:1"), publicKey, "0.3.0", "test"));
  assert.throws(()=>verifyUpdate(data, proof(comment.replace("timestamp:1","timestamp:2")), publicKey,"0.3.0","test"));
  assert.throws(()=>verifyUpdate(Buffer.from("modified"), encoded, publicKey, "0.3.0", "test"));
  assert.throws(()=>verifyUpdate(data, "", publicKey,"0.3.0","test"));
});
