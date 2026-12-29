// Synthetic visual/interaction smoke for the actual embedded Web assets.
// Run with Node 22+ (WebSocket), a Chromium executable and optional screenshot folder:
// node host-overview-smoke.mjs "C:\Program Files\Google\Chrome\Application\chrome.exe" D:\path\screenshots
// This mock loopback API contains no real account, login, invitation or Host state.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, readFile, writeFile, mkdir, rm, realpath } from "node:fs/promises";
import { createServer } from "node:http";
import { tmpdir } from "node:os";
import { join, dirname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";

const chrome = process.argv[2];
assert(chrome, "Pass a local Chromium executable");
const output = process.argv[3];
const base = dirname(fileURLToPath(import.meta.url));
const profile = await mkdtemp(join(await realpath(tmpdir()), "loginferry-web-smoke-"));
const routes = new Map([
  ["/", ["text/html", "index.html"]],
  ["/app.css", ["text/css", "app.css"]],
  ["/app.js", ["text/javascript", "app.js"]],
  ["/icon.svg", ["image/svg+xml", "icon.svg"]],
]);
const hostile = "<img src=x onerror=window.__lf_test_injected=true>";
const now = 1798444800;
const account = { provider: "agy", scope: "desktop", alias: "[隐藏别名 #1]", active: true, project_id: "sample-project", project_name: "LEGACY PRIVATE NOTE CANARY", location: "eu" };
const snapshot = { os:"windows", arch:"x86_64", acct_version:"0.4.0", activities:[
  {harness:"codex",state:"managed_busy",process_count:1,managed_busy:true},
  {harness:"agy",state:"process_present",process_count:2,managed_busy:null},
  {harness:"pi",state:"idle_observed",process_count:0,managed_busy:false}
], accounts:[account], provider_errors:[{ provider:"codex", code:"blocked" }],
privacy:{hidden_aliases:1,hidden_project_ids:0,hidden_project_names:1,hidden_locations:0} };
const host = {
  name:"演示 Host", endpoint:"127.0.0.1:34177", running:true, checked_at:now,
  devices:[
    {name:hostile, online:true, revoked:false, last_seen:now-5, snapshot},
    {name:"离线 Linux", online:false, revoked:false, last_seen:now-600, snapshot:{...snapshot, os:"linux", activities:[], accounts:[
      {provider:"codex",scope:"headless",alias:"office-lab",active:true,project_id:null,project_name:null,location:null}
    ],provider_errors:[],privacy:{hidden_aliases:0,hidden_project_ids:0,hidden_project_names:0,hidden_locations:0}}},
    {name:"待上报设备", online:false, revoked:false, last_seen:null, snapshot:null},
    {name:"旧设备", online:false, revoked:true, last_seen:now-60, snapshot:null},
  ],
};
const calls = [];
let failHost = false;
let hostMode = true;
const server = createServer(async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
  if (req.method === "GET" && routes.has(req.url)) {
    const [type, file] = routes.get(req.url);
    res.setHeader("Content-Type", type+"; charset=utf-8");
    res.end(await readFile(join(base,file)));
    return;
  }
  calls.push(req.url);
  assert.equal(req.method,"POST");
  const origin = "http://"+req.headers.host;
  assert.equal(req.headers.origin,origin);
  const chunks = [];
  for await (const chunk of req) chunks.push(chunk);
  const body = JSON.parse(Buffer.concat(chunks));
  res.setHeader("Content-Type","application/json");
  if (req.url === "/api/pair") {
    assert.equal(body.code,"FIXT-UREC-ODE2-0000");
    res.end(JSON.stringify({ session:"synthetic-session",seconds:900,host_overview:hostMode }));
  } else {
    assert.equal(req.headers["x-acct-session"],"synthetic-session");
    if (req.url === "/api/host-overview" && hostMode) {
      assert.deepEqual(body,{});
      if (failHost) { res.statusCode=503;res.end(JSON.stringify({error:"host_state_invalid"})); }
      else res.end(JSON.stringify(host));
    } else if (req.url === "/api/status") {
      res.end(JSON.stringify({accounts:[{name:"local-only",id:"synthetic-local",provider:"codex",scope:"headless",active:false,project:false}],failed:[]}));
    } else { res.statusCode=404;res.end(JSON.stringify({error:"not_found"})); }
  }
});
await new Promise((ok, bad) => {server.once("error",bad);server.listen(0,"127.0.0.1",ok);});
const address="http://127.0.0.1:"+server.address().port;
const child=spawn(chrome,["--headless=new","--disable-gpu","--no-first-run","--no-default-browser-check","--disable-background-networking","--disable-sync","--disable-component-update","--remote-debugging-address=127.0.0.1","--remote-debugging-port=0","--user-data-dir="+profile,"about:blank"],{windowsHide:true,stdio:"ignore"});
const sleep=ms=>new Promise(ok=>setTimeout(ok,ms));
async function until(task, label) {
  for (let n=0;n<100;n+=1) { try { const result=await task(); if(result) return result; } catch {} await sleep(50); }
  throw new Error("Timed out: "+label);
}
let socket;
try {
  const port=await until(async ()=>(await readFile(join(profile,"DevToolsActivePort"),"utf8")).split(/\r?\n/)[0],"DevTools port");
  const target=await until(async ()=>(await (await fetch("http://127.0.0.1:"+port+"/json/list")).json()).find(x=>x.type==="page"),"DevTools tab");
  socket=new WebSocket(target.webSocketDebuggerUrl);
  await new Promise((ok,bad)=>{socket.addEventListener("open",ok,{once:true});socket.addEventListener("error",bad,{once:true});});
  let sequence=0;
  const pending=new Map();
  socket.addEventListener("message",event=>{
    const data=JSON.parse(event.data);
    if (!data.id || !pending.has(data.id)) return;
    const [ok,bad]=pending.get(data.id);pending.delete(data.id);
    if(data.error)bad(new Error(data.error.message));else ok(data.result);
  });
  const command=(method,params={})=>new Promise((ok,bad)=>{
    const id=++sequence;pending.set(id,[ok,bad]);socket.send(JSON.stringify({id,method,params}));
  });
  const js=async expression=>{
    const response=await command("Runtime.evaluate",{expression,returnByValue:true});
    if(response.exceptionDetails) throw new Error("Browser evaluation failed: "+expression);
    return response.result.value;
  };
  await command("Page.enable");
  await command("Emulation.setDeviceMetricsOverride",{width:390,height:844,deviceScaleFactor:1,mobile:true});
  const colors=async value=>command("Emulation.setEmulatedMedia",{features:[{name:"prefers-color-scheme",value}]});
  await colors("light");
  const pair=async()=>{
    await command("Page.navigate",{url:address});
    await until(()=>js("document.readyState === 'complete' && typeof document.querySelector('#pair-form')?.onsubmit === 'function'"),"page ready");
    await js("document.querySelector('#code').value='FIXT-UREC-ODE2-0000';document.querySelector('#connect').click()");
  };
  await pair();
  await until(()=>js("document.querySelector('#host-rows').children.length===4 && !document.querySelector('#host-overview').hidden"),"Host rows");
  const rendered=await js("document.querySelector('#host-overview').innerText");
  for (const text of ["纳管设备","刷新时在线","刷新时离线","待上报","已撤销","上报时默认","状态读取时间","Codex：读取被阻止","Codex 受管任务忙碌","AGY 检测到进程","Pi 观察时未见忙碌","活动状态：未上报（未知）","sample-project","[项目备注已隐藏]","地区：eu","[隐藏别名 #1]","隐藏别名 1 项","别名序号仅用于本次名单展示",hostile]) assert(rendered.includes(text),text);
  assert(!rendered.includes("LEGACY PRIVATE NOTE CANARY"));
  assert.equal(await js("document.querySelector('#host-rows img')!==null || !!window.__lf_test_injected"),false);
  assert.equal(await js("document.querySelector('#host-rows button')!==null"),false);
  assert.equal(await js("document.querySelector('#roster').hidden"),true);
  assert.equal(calls.filter(x=>x==="/api/status").length,0);
  // Confirm the hostile device label as literal text and the account privacy
  // marker independently, then use ordinary labels for visual screenshots.
  host.devices[0].name="开发机 · Windows";
  account.alias="GCP 研发示例";
  account.project_name="[项目备注已隐藏]";
  snapshot.privacy.hidden_aliases=0;
  await js("document.querySelector('#refresh-host').click()");
  await until(()=>js("document.querySelector('#host-rows').innerText.includes('GCP 研发示例')"),"normal visual fixture");
  async function shot(name) {
    if (output) { await mkdir(output,{recursive:true});const result=await command("Page.captureScreenshot",{format:"png",captureBeyondViewport:false});await writeFile(join(output,name),Buffer.from(result.data,"base64")); }
  }
  for (const [width,height,color] of [[390,844,"light"],[360,780,"dark"],[768,1024,"light"]]) {
    await command("Emulation.setDeviceMetricsOverride",{width,height,deviceScaleFactor:1,mobile:true});
    await colors(color);
    assert(await js("document.documentElement.scrollWidth <= innerWidth"),"No horizontal overflow");
    await shot("host-web-"+width+"x"+height+"-"+color+".png");
  }
  await command("Emulation.setDeviceMetricsOverride",{width:390,height:844,deviceScaleFactor:1,mobile:true});
  await colors("light");
  await js("window.scrollTo(0, document.documentElement.scrollHeight)");
  await shot("host-web-390x844-history-light.png");
  // On a failed refresh, an older online row cannot masquerade as current.
  failHost=true;
  await js("document.querySelector('#refresh-host').click()");
  await until(()=>js("document.querySelector('#host-summary').innerText.includes('本次读取失败')"),"typed failure");
  assert.equal(await js("document.querySelector('#host-rows').children.length"),0);
  // Local controls only appear after the user switches to the separate view.
  await js("document.querySelector('#view-local').click()");
  await until(()=>js("document.querySelector('#rows').innerText.includes('local-only')"),"local view");
  assert.equal(await js("document.querySelector('#host-overview').hidden"),true);
  assert.equal(await js("document.querySelector('#rows button')!==null"),true);
  // Non-Host server defaults to local view, without attempting the Host route.
  hostMode=false;
  const hostCallsBefore=calls.filter(x=>x==="/api/host-overview").length;
  await pair();
  await until(()=>js("document.querySelector('#rows').innerText.includes('local-only')"),"default local view");
  assert.equal(await js("document.querySelector('#mode').hidden"),true);
  assert.equal(calls.filter(x=>x==="/api/host-overview").length,hostCallsBefore);
  console.log("Actual embedded assets: mobile/tablet rendering, XSS, failure clearing, Host/local separation, default local mode passed (synthetic API).");
} finally {
  socket?.close();
  child.kill();
  if (child.exitCode===null) await Promise.race([new Promise(ok=>child.once("exit",ok)),sleep(3000)]);
  server.closeAllConnections();
  await new Promise(ok=>server.close(ok));
  // Only remove the exact smoke-profile under the known temp root; never the
  // user's installed Chromium profile or any arbitrary supplied directory.
  const root=await realpath(tmpdir());
  assert(profile.startsWith(root+sep+"loginferry-web-smoke-"));
  await rm(profile,{recursive:true,force:true,maxRetries:10,retryDelay:100}).catch(error=>console.warn("Temporary synthetic profile retained:",error.code));
}
