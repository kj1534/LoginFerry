import { writeFileSync } from "node:fs";
import { join } from "node:path";
import { beforeAll, beforeEach, afterAll, expect, it } from "vitest";
import { browser, executable } from "./browser.mjs";

let page, firstRun = true;
const run = it.skipIf(!executable);
const js = code => page.evaluate(code);
const wait = async condition => {
  for (let i = 0; i < 120; i++) {
    if (await js(condition)) return;
    await new Promise(done => setTimeout(done, 60));
  }
  throw Error("Missing " + condition + " " + JSON.stringify(page.errors));
};
beforeAll(async () => {
  if (!executable) return;
  page = await browser();
}, 25000);

beforeEach(async () => {
  if (!page) return;
  // Each scenario starts from a fresh demo module graph and storage.
  if (!firstRun) {
    await js('localStorage.clear(); sessionStorage.clear(); history.replaceState(null, "", "/")');
    await page.reload();
  }
  firstRun = false;
  await wait('document.querySelectorAll(".sidebar-nav-item--device").length === 4');
  await js('window.q = s => document.querySelector(s); window.all = s => Array.from(document.querySelectorAll(s)); true');
  await js('import("/src/state/snapshotStore.ts").then(m => { window.store = m.snapshotStore; })');
}, 25000);
afterAll(async () => { await page?.close(); }, 10000);

run("opens the last item from the keyboard and returns focus on Escape", async () => {
  await js('q(".account-line [aria-haspopup]").focus()');
  await page.key("ArrowUp", 38);
  await wait('!!q("[role=menu]")');
  expect(await js('document.activeElement === all("[role=menuitem]").at(-1)')).toBe(true);
  await page.key("Home", 36);
  expect(await js('document.activeElement === q("[role=menuitem]")')).toBe(true);
  await page.key("ArrowDown", 40);
  expect(await js('document.activeElement === all("[role=menuitem]")[1]')).toBe(true);
  await page.key("End", 35);
  expect(await js('document.activeElement === all("[role=menuitem]").at(-1)')).toBe(true);
  await page.key("Escape", 27);
  expect(await js('document.activeElement === q(".account-line [aria-haspopup]")')).toBe(true);
  await page.key("ArrowDown", 40);
  await page.key("Tab", 9);
  expect(await js('!q("[role=menu]") && document.activeElement !== document.body')).toBe(true);
});

const click = selector => js('q(' + JSON.stringify(selector) + ').click()');
const show = async hash => {
  await js('location.hash = ' + JSON.stringify("#/" + hash));
  await wait(hash === "overview" ? '!!q("#overview-panel")' :
    hash === "settings" ? '!!q("#settings-panel")' : '!!q(".device-section .device-heading")');
  await js('q(".main-pane").scrollTop = 0');
};
const frames = () => js('new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(() => resolve(true))))');

const expectFixedFrame = async () => {
  expect(await js('document.documentElement.scrollHeight === innerHeight && document.documentElement.scrollTop === 0')).toBe(true);
  expect(await js('q(".sidebar").getBoundingClientRect().top === 0 && q(".ops-bar-shell").getBoundingClientRect().bottom === innerHeight')).toBe(true);
};

// Only captures this isolated, in-memory fixture when explicitly requested.
const capture = async name => {
  const dir = process.env.DESKTOP_TEST_SCREENSHOT_DIR;
  if (!dir) return;
  await frames();
  const { data } = await page.send("Page.captureScreenshot", { format: "png" });
  writeFileSync(join(dir, name + ".png"), Buffer.from(data, "base64"));
};

for (const [width, height] of [[900,600], [960,640], [1000,640], [1280,840]]) {
  run("keeps status, quota, switching and menus visible at " + width + " × " + height, async () => {
    await page.resize(width, height);
    await show("overview");
    await wait('!!q(".account-line")');
    expect(await js('q("[data-device=local] [data-scope=headless] .using-state").innerText')).toBe("默认槽");
    expect(await js('q("[data-device=local] [data-scope=headless] .using-state").getBoundingClientRect().bottom < q(".ops-bar").getBoundingClientRect().top')).toBe(true);
    expect(await js("document.title")).toBe("LoginFerry（号渡）");
    expect(await js('q(".sidebar-brand").textContent')).toBe("LoginFerry");
    expect(await js('q(".sidebar-brand").scrollWidth <= q(".sidebar-brand").clientWidth && q(".brand-mark").clientWidth === 32')).toBe(true);
    await capture("overview-" + width);
    await click(".toolbar-buttons .btn--primary");
    await wait('q(".batch-result")?.textContent.includes("已刷新")');
    await frames();
    expect(await js('all(".account-line .quota-bar").length > 5 && all(".account-line .quota-bar").every(e => e.clientWidth >= 22 && e.parentElement.scrollWidth <= e.parentElement.clientWidth + 1)')).toBe(true);
    expect(await js('all(".main-pane,.account-head,.account-line,.sidebar,.device-heading,.account-filters").every(e=>e.scrollWidth<=e.clientWidth+1)')).toBe(true);
    await expectFixedFrame();
    await capture("quota-" + width);
    await click("#overview-panel-codex");
    await click(".account-line .reset-credits summary");
    await wait('q(".reset-credits[open]")?.innerText.includes("部分明细未返回")');
    await click("#overview-panel-agy");
    await wait('!!q("[data-alias=spare]")');
    await click("[data-alias=spare] [aria-haspopup]");
    await wait('!!q(".popover-menu")');
    expect(await js('all("[role=menuitem]").every(item=>[item.getAttribute("aria-labelledby"),item.getAttribute("aria-describedby")].filter(Boolean).every(ids=>ids.split(" ").every(id=>!!document.getElementById(id))))')).toBe(true);
    expect(await js('all(".popover-menu").every(menu=>{const b=menu.getBoundingClientRect();return b.left>=0&&b.right<=innerWidth&&b.top>=0&&b.bottom<=innerHeight})')).toBe(true);
    await page.key("Escape",27);
    await capture("agy-" + width);
    await click("#overview-panel-magpie");
    await click(".toolbar-buttons .btn--primary");
    await wait('!!q(".magpie-ledger-table")');
    await expectFixedFrame();
    expect(await js('q(".main-pane").scrollWidth <= q(".main-pane").clientWidth')).toBe(true);
    await show("settings");
    await wait('!!q(".data-table")');
    await frames();
    expect(await js('q(".main-pane").scrollWidth <= q(".main-pane").clientWidth')).toBe(true);
    await capture("settings-" + width);
  });
}

run("locks the default slot and carries the clicked alias through check, write and confirmation", async () => {
  await page.resize(1000,640);
  await show("device/local");
  await js(`(() => {
    const curr=store.getState(),snapshot=structuredClone(curr.snapshots.local);
    snapshot.accounts.data.accounts.find(r=>r.scope==="headless" && r.active).alias="cw";
    snapshot.status.data.providers.codex.headless_slots[0].alias="cw";
    store.applyUpsert({nodes:curr.nodes,snapshot});
    window.calls=[];
  })()`);
  await stubIPC('if(command==="switch_codex") calls.push(args.request)');
  await wait('q("[data-alias=cw] .using-state")?.textContent==="默认槽"');
  expect(await js('!!q("[data-alias=cw] .switch-account")')).toBe(false);
  expect(await js('document.body.innerText')).not.toMatch(/\bactive\b|会话恢复|续聊|复制跨号/);
  await capture("default-cw");
  await click("[data-alias=secondary] .switch-account");
  await wait('!!q("dialog .btn--primary:not([aria-disabled])")');
  expect(await js('all(".switch-compare strong").map(el=>el.innerText)')).toEqual(["cw","secondary"]);
  expect(await js('q("dialog select")')).toBeNull();
  await capture("switch-cw");
  await click("dialog .btn--primary");
  await wait('q("dialog")?.innerText.includes("切换完成")');
  expect(await js('calls.map(r=>[r.scope,r.alias,r.dry_run])')).toEqual([["headless-default","secondary",true],["headless-default","secondary",false]]);
  expect(await js('q("dialog").innerText')).not.toMatch(/会话恢复|续聊|复制跨号/);
  await page.key("Escape",27);
  await wait('q("[data-alias=secondary] .using-state")?.textContent==="默认槽"');
});

run("keeps headless intent and hides unsupported import scope, restores modal focus", async () => {
  await show("device/local");
  await js('window.openerButton=q(".add-account"); openerButton.focus(); openerButton.click()');
  await wait('!!q("dialog[open]")');
  await js('all("dialog [role=radio]").find(el=>el.textContent.includes("隔离")).click()');
  expect(await js('q("dialog [aria-label=\\"Codex 作用域\\"] [aria-checked=true]").textContent')).toContain("隔离");
  await js('q("dialog [aria-label=供应商] button").focus()');
  await page.key("ArrowDown",40);
  expect(await js('document.activeElement.textContent')).toBe("AGY");
  await page.key("ArrowUp",38);
  await js('all("dialog [role=radio]").find(el=>el.textContent==="从文件导入").click()');
  await wait('!!q("dialog input[name=importPath]")');
  expect(await js('q("dialog [aria-label=\\"Codex 作用域\\"]") === null')).toBe(true);
  expect(await js('q("dialog").matches(":modal")')).toBe(true);
  await page.key("Escape",27);
  await wait('!q("dialog")');
  expect(await js('document.activeElement === openerButton')).toBe(true);
});

run("guards the active panel against shortcuts during preflight and keeps the chosen target", async () => {
  await show("overview");
  await click("#overview-panel-codex");
  await click(".account-line[data-alias=desktop] .switch-account");
  await wait('!!q("dialog .btn--primary:not([aria-disabled])")');
  await page.key("2",50,2);
  expect(await js('q("#overview-panel-codex").ariaSelected')).toBe("true");
  await page.key("Escape",27);
  await wait('!q("dialog")');
});

run("distinguishes a partial provider error and a flag-only recovery from an empty state", async () => {
  await show("device/local");
  await js('store.refreshNode("local")');
  await js('(()=>{const state=store.getState(),snapshot=structuredClone(state.snapshots.local);snapshot.quota.data.codex[0].error={code:"QUOTA_NETWORK",message:"演示额度异常",details:null};snapshot.status.data.recovery_required=true;store.applyUpsert({nodes:state.nodes,snapshot})})()');
  await wait('q(".main-pane").innerText.includes("网络连接失败")');
  expect(await js('!!q(".main-pane [role=meter]")')).toBe(true);
  await js('all(".main-pane button").find(e=>e.textContent==="查看详情").click()');
  await wait('!!q(".recovery-row")');
  expect(await js('q(".recovery-row").innerText')).toContain("没有返回事务");
  await click("#ops-panel-processes");
  await js('all(".main-pane button").find(e=>e.textContent==="查看详情").click()');
  await wait('!!q(".recovery-row")');
  await js('store.refreshNode("local").then(()=>true)');
});

run("shows quota unknown separately from zero and blocks stale annotation edits", async () => {
  await show("device/local");
  await js('store.refreshNode("local")');
  await js('(()=>{const state=store.getState(),snapshot=structuredClone(state.snapshots.local);snapshot.quota.data.codex[0].windows["5h"].remaining_pct=0;snapshot.quota.data.codex[0].windows["7d"]=null;store.applyUpsert({nodes:state.nodes,snapshot})})()');
  await wait('!!q("[role=meter][aria-valuenow=\\"0\\"]")');
  expect(await js('q("[aria-valuetext=额度已耗尽]").role')).toBe("meter");
  expect(await js('q(".account-table").innerText')).toContain("未知");
  await show("settings");
  await click("#settings-panel-preferences");
  await wait('all("button").some(e=>e.textContent==="编辑原文" && !e.disabled)');
  await js('all("button").find(e=>e.textContent==="编辑原文").click()');
  await wait('!!q("textarea")');
  const before = await js('q("textarea").value');
  await js('q("input[name=magpie_annotations_path]").parentElement.querySelector("button").click()');
  await wait('!!q("input[name=magpie_annotations_path]").value');
  await js('all("button").find(e=>e.textContent==="保存设置").click()');
  await wait('document.body.innerText.includes("路径已更改")');
  expect(await js('q("textarea").value')).toBe(before);
  expect(await js('all("button").find(e=>e.textContent==="保存").disabled')).toBe(true);
  expect(page.errors).toEqual([]);
});

async function stubIPC(body) {
  await js('(async()=>{ const {demoInvoke}=await import("/src/lib/demo.ts"); window.__TAURI_INTERNALS__={ invoke: async (command,args)=>{'
    + body + '; return demoInvoke(command,args); } }; })()');
}

async function enterLoginAlias(alias) {
  await show("device/local");
  await click(".add-account");
  await wait('!!q("dialog input[name=alias]")');
  await js('q("dialog input[name=alias]").focus()');
  await page.send("Input.insertText", { text: alias });
}

run("uses browser authorization on the local device and checks the new account without a full refresh", async () => {
  await enterLoginAlias("browser-demo");
  await js("window.calls=[]");
  await stubIPC("calls.push(command)");
  try {
    await click("dialog .btn--primary");
    await wait('!q("dialog") && q(".account-table").innerText.includes("browser-demo")');
    expect(await js('calls.filter(c => ["account_login","open_node_terminal","refresh_node_state","refresh_node","account_verify"].includes(c))'))
      .toEqual(["account_login", "refresh_node_state"]);
    expect(await js('q(".account-head").innerText')).toContain("额度");
    expect(await js('store.getState().snapshots.local.retainedQuotaAt == null')).toBe(true);
  } finally { await js("delete window.__TAURI_INTERNALS__"); }
});

run("finishes background authorization without closing another dialog", async () => {
  await enterLoginAlias("background-demo");
  await stubIPC(`
    if(command==="account_login") return new Promise(resolve=>{
      window.completeBrowser = async () => resolve(await demoInvoke(command,args));
    });
  `);
  try {
    await click("dialog .btn--primary");
    await wait('!!window.completeBrowser && q("dialog .dialog-foot button")?.innerText==="转到后台等待"');
    await click("dialog .dialog-foot button");
    await wait('!q("dialog")');
    await show("overview");
    await js("completeBrowser()");
    await wait('document.body.innerText.includes("background-demo 已登录")');
    await show("device/local");
    await wait('q(".account-table").innerText.includes("background-demo")');
  } finally { await js("delete window.__TAURI_INTERNALS__"); }
});

run("keeps failed browser authorization actionable without claiming the existing alias just signed in", async () => {
  await page.resize(960, 640);
  await enterLoginAlias("primary");
  await stubIPC('if(command==="account_login")return {ok:false,data:null,error:"等待浏览器授权超时，请刷新状态后重试。",exit_code:null}');
  try {
    await click("dialog .btn--primary");
    await wait('q("dialog")?.innerText.includes("等待浏览器授权超时")');
    expect(await js('q("dialog [data-login=terminal]").disabled')).toBe(false);
    expect(await js('q("dialog").getBoundingClientRect().bottom <= innerHeight && q("dialog").scrollWidth <= q("dialog").clientWidth')).toBe(true);
    await capture("login-failure-960");
    await stubIPC('if(command==="account_login") throw Error("private_native_response")');
    await click("dialog .btn--primary");
    await wait('q("dialog")?.innerText.includes("未收到完整的登录结果")');
    expect(await js('q("dialog").innerText')).not.toMatch(/private_native_response|浏览器登录未完成/);
    await page.key("Escape", 27);
    await wait('!q("dialog")');
  } finally { await js("delete window.__TAURI_INTERNALS__"); }
});

run("polls a new terminal alias read-only and never verifies or requests quota automatically", async () => {
  await enterLoginAlias("terminal-demo");
  await js("window.calls=[]");
  await stubIPC("calls.push(command)");
  try {
    await click("dialog [data-login=terminal]");
    await wait('q(".login-attempt")?.innerText.includes("自动检查")');
    await wait('q(".login-attempt")?.innerText.includes("已添加 terminal-demo")');
    expect(await js('calls.filter(c => ["list_node_accounts","refresh_node_state","account_verify","refresh_node"].includes(c))'))
      .toEqual(["list_node_accounts", "refresh_node_state"]);
    expect(await js('q(".account-table").innerText')).toContain("terminal-demo");
  } finally { await js("delete window.__TAURI_INTERNALS__"); }
}, 12000);

run("does not auto-verify an existing terminal alias or claim a replaced credential", async () => {
  await enterLoginAlias("primary");
  await js("window.calls=[]");
  await stubIPC("calls.push(command)");
  try {
    await click("dialog [data-login=terminal]");
    await wait('q(".login-attempt")?.innerText.includes("无法自动确认")');
    await new Promise(resolve => setTimeout(resolve, 2200));
    expect(await js('calls.filter(c => ["account_verify","list_node_accounts","refresh_node_state"].includes(c))')).toEqual([]);
    expect(await js('q(".login-attempt").innerText')).not.toContain("已在终端完成登录");
  } finally { await js("delete window.__TAURI_INTERNALS__"); }
}, 10000);

run("shows a partial quota failure only in the affected row, then retries only that alias", async () => {
  await page.resize(1280,840);
  await show("device/local");
  await click("#overview-panel-agy");
  await js("window.reads=[];window.fail=true");
  await stubIPC(`
    if(command==="query_quota"){
      const result=await demoInvoke(command,args);
      reads.push(args.query.alias);
      if(window.fail && args.query.alias==="spare"){
        result.ok=false;
        result.data.agy[0].error={code:"CREDENTIAL_INVALID",message:"https://example.invalid/private",details:null};
      }
      return result;
    }
  `);
  await click(".toolbar-buttons .btn--primary");
  await wait('q("[data-alias=spare]")?.innerText.includes("需重新登录")');
  expect(await js("reads.sort()")).toEqual(["active","spare"]);
  expect(await js('q(".batch-result").innerText')).toContain("1 项失败");
  expect(await js('document.body.innerText')).not.toMatch(/https:\/\/example|读取不完整|\bactive\b/);
  expect(await js('q("[data-alias=active]").querySelectorAll("[role=meter]").length')).toBeGreaterThan(0);
  await capture("partial-quota-1280");
  await js('window.fail=false; window.reads=[]; q(".batch-result .btn").click()');
  await wait('q(".batch-result")?.innerText.includes("已刷新 1 项") && !q(".row-error")');
  expect(await js("reads")).toEqual(["spare"]);
});

run("keeps state and quota independent, including retained observations and reset credits", async () => {
  await show("device/local");
  await js("window.reads=[]");
  await stubIPC('if(["refresh_node_state","query_quota","refresh_node","fleet_refresh","query_doctor"].includes(command))reads.push([command,args.query])');
  await click(".toolbar-buttons [data-action=refresh-state]");
  await wait('reads.length > 0 && !store.getState().refreshing');
  expect(await js('reads.map(([c])=>c)')).toEqual(["refresh_node_state"]);
  expect(await js('q(".account-table").innerText')).toContain("尚未查询");
  await js('window.reads=[]');
  await click("[data-scope=desktop][data-alias=primary] .read-one");
  await wait('!!q(".account-line .reset-credits summary")');
  expect(await js("reads")).toEqual([["query_quota",{provider:"codex",alias:"primary",scope:"desktop"}]]);
  expect(await js('q(".reset-credits summary").innerText')).toBe("重置卡 2 张");
  expect(await js('q("[data-scope=headless][data-alias=primary]").innerText')).toContain("尚未查询");
  await js("window.reads=[]");
  await click(".toolbar-buttons [data-action=refresh-state]");
  await wait('reads.length > 0 && !store.getState().refreshing');
  expect(await js('q(".reset-credits summary").innerText')).toBe("重置卡 2 张");
  await js(`(() => {
    const state=store.getState(), snapshot=structuredClone(state.snapshots.local);
    const slot=snapshot.quota.data.codex.find(row => row.scope==="desktop" && row.alias==="primary");
    slot.rate_limit_reset_credits={available_count:4,credits:null};
    store.applyUpsert({nodes:state.nodes,snapshot});
  })()`);
  await click(".reset-credits summary");
  await wait('q(".reset-credits")?.innerText.includes("未返回明细")');
  expect(await js('q(".reset-credits summary").innerText')).toBe("重置卡 4 张");
  await click("[data-scope=headless][data-alias=primary] .read-one");
  await wait('q("[data-scope=headless] .reset-credits")?.innerText.includes("重置卡 0 张")');
  expect(await js('!!q("[data-scope=desktop][data-alias=desktop] .reset-credits")')).toBe(false);
  await click(".ops-bar button");
  await wait('!!q(".issues-panel")');
  await js('window.reads=[];all(".issues-panel button").find(b=>b.textContent==="开始体检").click()');
  await wait('!!q(".health-check-row")');
  expect(await js('reads.map(([c])=>c)')).toEqual(["query_doctor"]);
});

run("distinguishes two AGY aliases with the same email, excludes GCP from consumer quota and switches by alias", async () => {
  await page.resize(960,640);
  await show("device/local");
  await click("#overview-panel-agy");
  await js(`(() => {
    const state=store.getState(),snapshot=structuredClone(state.snapshots.local);
    const accounts=snapshot.accounts.data.accounts.filter(row=>row.provider==="agy");
    const paid=accounts.find(row=>row.alias==="gcp-fallback"),personal=accounts.find(row=>row.alias==="spare");
    paid.email=personal.email;
    Object.assign(paid,{auth_method:"gcp",project_id:"project-demo-2026",location:"global"});
    snapshot.status.data.providers.agy.active=paid.alias;
    store.applyUpsert({nodes:state.nodes,snapshot});
    window.switches=[];
  })()`);
  await wait('q("[data-alias=gcp-fallback] .using-state")?.textContent==="使用中"');
  expect(await js('q("[data-alias=gcp-fallback]").innerText')).toContain("project-demo-2026 · global");
  expect(await js('q("[data-alias=gcp-fallback]").innerText')).toContain("订阅额度不适用");
  expect(await js('q("[data-alias=gcp-fallback]").querySelectorAll(".quota-bar,.read-one,.switch-account").length')).toBe(0);
  expect(await js('q("[data-alias=gcp-fallback] .email").innerText===q("[data-alias=spare] .email").innerText')).toBe(true);
  await expectFixedFrame();
  await capture("agy-gcp-960");
  await stubIPC('if(command==="switch_agy") switches.push(args.request.alias)');
  await click("[data-alias=spare] .switch-account");
  await wait('!!q("dialog .btn--primary:not([aria-disabled])")');
  expect(await js("switches")).toEqual(["spare"]);
  expect(await js('all(".switch-compare strong").map(e=>e.innerText)')).toEqual(["gcp-fallback","spare"]);
});

run("retains failed switch feedback when the target disappears during the follow-up reading", async () => {
  await page.resize(960, 640);
  await show("overview");
  await click("#overview-panel-codex");
  await stubIPC(`
    if(command==="switch_codex" && !args.request.dry_run) {
      return {ok:false,data:null,error:"CREDENTIAL_INVALID",exit_code:4};
    }
    if(command==="refresh_node_state") {
      const state=await demoInvoke(command,args);
      state.accounts.data.accounts=state.accounts.data.accounts.filter(row=>row.alias!=="desktop");
      return state;
    }
  `);
  try {
    await click(".account-line[data-alias=desktop] .switch-account");
    await wait('!!q("dialog .btn--primary:not([aria-disabled])")');
    await click("dialog .btn--primary");
    await wait('q("dialog")?.innerText.includes("已不在候选列表")');
    expect(await js('q("dialog").innerText')).toContain("账号登录状态已失效");
    expect(await js('q("dialog").innerText')).toContain("重新登录");
    expect(await js('q("dialog").innerText')).not.toContain("重新检查");
    await capture("switch-failure-960");
    await page.key("Escape", 27);
    await wait('!q("dialog") && document.body.innerText.includes("切换未完成")');
  } finally { await js("delete window.__TAURI_INTERNALS__"); }
});

run("only requests a mock desktop launch after explicit user action and identity readback", async () => {
  await page.resize(1280, 840);
  await show("overview");
  await click("#overview-panel-codex");
  await js("window.starts=[]");
  await stubIPC('if(command==="service_codex" && args.request.action==="start") starts.push(args.request)');
  try {
    await click(".account-line[data-alias=desktop] .switch-account");
    await wait('!!q("dialog .btn--primary:not([aria-disabled])")');
    await click("dialog .btn--primary");
    await wait('q("dialog")?.innerText.includes("设备已读回当前账号")');
    expect(await js('q("dialog").innerText')).not.toContain("ChatGPT");
    expect(await js("starts.length")).toBe(0);
    expect(await js('all(".switch-compare strong").map(el => el.innerText)')).toEqual(["primary", "desktop"]);
    await capture("switch-success-1280");
    await js('all("dialog button").find(el => el.textContent==="打开 Codex 桌面端").click()');
    await wait('q("dialog")?.innerText.includes("已检测到 Codex 进程")');
    expect(await js("starts")).toEqual([{ node_id: "local", action: "start", expected_endpoint: "local" }]);
    expect(page.errors).toEqual([]);
  } finally { await js("delete window.__TAURI_INTERNALS__"); }
});

for (const [change, edit, warning] of [
  ["rename and regroup", { name: "新名称", group: "新分组" }, null],
  ["new target", { target: { kind: "ssh", host: "other" } }, "设备连接已变更"],
  ["new executable", { acct_bin: "/opt/other/acct" }, "设备连接已变更"],
  ["removal", null, "设备已移除"],
]) {
  run("tracks terminal login by connection after " + change, async () => {
    await show("device/local");
    await stubIPC('if(command==="open_node_terminal") return new Promise(resolve=>window.releaseLogin=resolve)');
    try {
      await click(".add-account");
      await wait('!!q("dialog input[name=alias]")');
      await js('q("dialog input[name=alias]").focus()');
      await page.send("Input.insertText", { text: "login-test" });
      await click("dialog [data-login=terminal]");
      await wait("!!window.releaseLogin");
      await js(`(() => {
        const edit = ${JSON.stringify(edit)};
        store.applyNodes(store.getState().nodes.flatMap(node =>
          node.id !== "local" ? [node] : edit ? [{ ...node, ...edit }] : []));
      })()`);
      if (warning) await wait('!q("dialog")');
      await js("releaseLogin(null)");
      if (warning) {
        await wait(`document.body.innerText.includes("终端已打开，但${warning}，本次登录未跟踪")`);
      } else {
        await wait('!q("dialog") && q(".login-attempt")?.innerText.includes("login-test")');
      }
      expect(await js('import("/src/state/pendingLogin.ts").then(m => m.hasPendingLogin("local"))'))
        .toBe(warning === null);
    } finally { await js("delete window.__TAURI_INTERNALS__"); }
  });
}

run("preflight runs once, debounces from the last edit and does not substitute a removed target", async () => {
  await show("overview");
  await click("#overview-panel-codex");
  await js('window.calls=[]');
  await stubIPC('if(command==="switch_codex") calls.push(args.request)');
  try {
    await click(".account-line[data-alias=desktop] .switch-account");
    await wait('!!q("dialog .btn--primary:not([aria-disabled])")');
    expect(await js("calls.length")).toBe(1);
    await js('q("dialog details:has(select)").open=true; const select=q("dialog details select"); select.value="__custom__"; select.dispatchEvent(new Event("change",{bubbles:true}));');
    await wait('!!q("dialog input[name=source_owner]")');
    await js('q("dialog input[name=source_owner]").focus()');
    for (const text of ["a","b","c"]) {
      await page.send("Input.insertText",{text});
      await new Promise(resolve => setTimeout(resolve,105));
    }
    expect(await js("calls.length")).toBe(1);
    await wait("calls.length === 2");
    expect(await js("calls[1].source_owner")).toBe("abc");
    await js('(async()=>{ const {snapshotStore:s}=await import("/src/state/snapshotStore.ts"); const state=s.getState(), snapshot=structuredClone(state.snapshots.local); snapshot.accounts.data.accounts.find(a=>a.alias==="desktop").alias="changed";s.applyUpsert({nodes:state.nodes,snapshot}); })()');
    await wait('q("dialog")?.innerText.includes("已不在候选列表")');
    expect(await js('!!q("dialog .switch-compare select")')).toBe(false);
    expect(await js('all(".switch-compare strong").at(-1).innerText')).toBe("desktop");
    expect(await js('q("dialog .btn--primary").ariaDisabled')).toBe("true");
    expect(await js("calls.length")).toBe(2);
  } finally {
    await js('delete window.__TAURI_INTERNALS__');
    await page.key("Escape",27);
    await js('import("/src/state/snapshotStore.ts").then(({snapshotStore:s})=>s.refreshNode("local")).then(()=>true)');
  }
});

run("prevents Escape from interrupting a save and allows keyboard navigation between all add modes", async () => {
  await show("device/local");
  await stubIPC('if(command==="account_save") await new Promise(resolve=>window.releaseSave=resolve)');
  try {
    await click(".add-account");
    await wait('!!q("dialog[open]")');
    await js('q("dialog [aria-label=添加方式] button").focus()');
    await page.key("ArrowRight",39);
    expect(await js('document.activeElement.textContent')).toBe("保存当前登录");
    await page.key("ArrowRight",39);
    expect(await js('document.activeElement.textContent')).toBe("从文件导入");
    await page.key("ArrowLeft",37);
    await js('q("dialog input[name=alias]").focus()');
    await page.send("Input.insertText",{text:"browser-save"});
    await click("dialog .btn--primary");
    await wait('!!window.releaseSave');
    await page.key("Escape",27);
    expect(await js('q("dialog").open && q("dialog .dialog-foot button").disabled')).toBe(true);
    await js('releaseSave()');
    await wait('!q("dialog")');
  } finally { await js('delete window.__TAURI_INTERNALS__'); }
});

run("discards an old device verification result after navigation", async () => {
  await show("device/local");
  await stubIPC('if(command==="account_verify") await new Promise(resolve=>window.releaseVerify=resolve)');
  try {
    await click("[data-alias=spare] button[aria-haspopup]");
    await wait('!!q("[role=menuitem]")');
    await click("[role=menuitem]");
    await wait("!!window.releaseVerify");
    await js('location.hash="#/device/wsl%3AUbuntu"');
    await wait('q("h1").innerText.includes("Ubuntu")');
    await js("releaseVerify()");
    await frames();
    expect(await js('document.body.innerText.includes("账号可以正常使用")')).toBe(false);
  } finally { await js('delete window.__TAURI_INTERNALS__'); }
});

run("updates an existing local schedule without expanding its account selection", async () => {
  await js('import("/src/lib/demo.ts").then(m=>m.demoInvoke("schedule_warmup_enable",{request:{node_id:"local",interval_mins:60,cron:null,all:false,aliases:["primary"]}}))');
  await show("settings");
  await click("#settings-panel-automation");
  await wait('q("[name=warmup_interval]")?.value==="60" && !q("[name=warmup_interval]").disabled');
  await js('const menu = q("[name=warmup_interval]"); menu.value="240"; menu.dispatchEvent(new Event("change",{bubbles:true}));true');
  await js('all("button").find(b=>b.textContent==="更新定时预热").click()');
  await wait('document.body.innerText.includes("定时预热已更新")');
  expect(await js('import("/src/lib/demo.ts").then(m=>m.demoInvoke("schedule_warmup_status",{node_id:"local"})).then(r=>r.data)'))
    .toMatchObject({ all:false, accounts:["primary"], interval_mins:240 });
});

run("prevents saving fallback preferences and reloads the real settings on retry", async () => {
  const { identifier } = await page.send("Page.addScriptToEvaluateOnNewDocument", {
    source: 'window.writes=0; window.__TAURI_INTERNALS__={invoke:async(command,args)=>{'
      + 'if(command==="get_preferences") throw Error("preferences unavailable");'
      + 'if(command==="update_preferences") writes++;'
      + 'return (await import("/src/lib/demo.ts")).demoInvoke(command,args); }};',
  });
  try {
    await page.reload();
    await wait('document.body.innerText.includes("桌面偏好读取失败")');
    await js('window.q=s=>document.querySelector(s); window.all=s=>Array.from(document.querySelectorAll(s)); true');
    await show("settings");
    await click("#settings-panel-preferences");
    await frames();
    expect(await js('all("button").some(e=>e.textContent==="保存设置" && !e.disabled)')).toBe(false);
    expect(await js("writes")).toBe(0);
    await js('delete window.__TAURI_INTERNALS__; all("button").find(b=>b.textContent==="重新读取").click()');
    await wait('!!q("input[name=magpie_annotations_path]")');
    expect(await js('document.body.innerText.includes("桌面偏好读取失败")')).toBe(false);
  } finally {
    await page.send("Page.removeScriptToEvaluateOnNewDocument", { identifier });
    await js("delete window.__TAURI_INTERNALS__");
  }
});

run("recovers after an operation log rejection without displaying a false empty state", async () => {
  await show("settings");
  await stubIPC('if(command==="list_operations") throw Error("demo failure")');
  try {
    await click("#settings-panel-operations");
    await wait('document.body.innerText.includes("没能读取操作记录")');
    expect(await js('document.body.innerText.includes("还没有操作记录")')).toBe(false);
  } finally { await js('delete window.__TAURI_INTERNALS__'); }
  await js('all("button").find(b=>b.textContent==="重新读取").click()');
  await wait('!!q("#settings-panel table")');
  expect(await js('document.body.innerText.includes("没能读取操作记录")')).toBe(false);
  expect(page.errors).toEqual([]);
});

run("allows local reads, rename and a switch while a slow SSH read is still outstanding", async () => {
  const { identifier } = await page.send("Page.addScriptToEvaluateOnNewDocument", {
    source: `window.calls=[];window.__TAURI_INTERNALS__={invoke:async(command,args)=>{
      calls.push([command,args]);
      if(command==="refresh_node_state" && args.node_id==="ssh:office-linux") await new Promise(resolve=>window.releaseSSH=resolve);
      return (await import("/src/lib/demo.ts")).demoInvoke(command,args);
    }}`,
  });
  try {
    await page.resize(1050,670);
    await page.reload();
    await js('window.q=s=>document.querySelector(s);window.all=s=>Array.from(document.querySelectorAll(s)); true');
    await wait('!!window.releaseSSH && !!q("[data-device=local] [data-alias=primary]")');
    expect(await js('calls.some(([c])=>["fleet_refresh","refresh_node","query_quota","query_doctor","open_node_terminal"].includes(c))')).toBe(false);
    expect(await js('q("[data-device=local] .switch-account").ariaDisabled')).toBeNull();
    await click("[data-device=local] [data-scope=headless][data-alias=primary] .read-one");
    await wait('!!q("[data-device=local] [data-scope=headless] .quota-bar")');
    await js('window.calls=[]');
    await click("[data-device=local] [data-scope=headless][data-alias=primary] [aria-haspopup]");
    await wait('!!q("[role=menuitem]")');
    await js('all("[role=menuitem]").find(item=>item.textContent.includes("重命名")).click()');
    await wait('!!q("dialog input[name=alias]")');
    await js('const field = q("dialog input[name=alias]");field.focus();field.select();true');
    await page.send("Input.insertText",{text:"cw"});
    await js('all("dialog .dialog-foot button").find(b=>b.textContent==="保存").click()');
    await wait('!q("dialog") && q("[data-device=local] [data-alias=cw] .using-state")?.textContent==="默认槽"');
    expect(await js('calls.map(([command])=>command)')).toEqual(["account_rename"]);
    expect(await js('!!q("[data-alias=cw] .quota-bar") && !!q("[data-scope=desktop][data-alias=primary]")')).toBe(true);
    expect(await js('all(".sidebar-devices li")[2].innerText')).toContain("读取中");
    await capture("local-ready-slow-ssh");
    await click("[data-device=local] [data-alias=secondary] .switch-account");
    await wait('!!q("dialog .btn--primary:not([aria-disabled])")');
    await click("dialog .btn--primary");
    await wait('q("dialog")?.innerText.includes("切换完成")');
    await page.key("Escape",27);
    expect(await js('all(".sidebar-devices li")[2].innerText')).toContain("读取中");
    await js("releaseSSH()");
    await wait('all(".sidebar-devices li")[2].innerText.includes("离线")');
    expect(await js('q("[data-device=local] [data-alias=secondary] .using-state").innerText')).toBe("默认槽");
  } finally {
    await page.send("Page.removeScriptToEvaluateOnNewDocument", { identifier });
    await js("delete window.__TAURI_INTERNALS__");
  }
});

async function addSsh(name) {
  await page.resize(960,640);
  await show("settings");
  await click("#settings-panel-nodes");
  await click(".section-header button");
  await wait('!!q("dialog input[name=host]")');
  for (const key of ["name","host"]) {
    await js('q("dialog input[name='+key+']").focus()');
    await page.send("Input.insertText",{text:name});
  }
  await click("dialog .btn--primary");
  await wait('!!q(".check-feedback")');
}

run("blocks manual SSH saves before verification, installs from a confirmed source and validates again", async () => {
  await js('window.installs=[];window.saves=[]');
  await stubIPC('if(command==="install_remote_acct") installs.push(args.request);if(command==="upsert_node")saves.push(args.node)');
  await addSsh("new-lab");
  await wait('q(".check-feedback")?.innerText.includes("安装 acct")');
  expect(await js('store.getState().nodes.some(n=>n.id==="ssh:new-lab")')).toBe(false);
  expect(await js('q("dialog").innerText.match(/缺少 acct/g)?.length')).toBe(1);
  expect(await js('q("dialog").innerText')).not.toContain("技术详情");
  await capture("manual-missing-acct");
  await click(".check-feedback .btn--secondary");
  await wait('all("dialog[open]").length===2');
  expect(await js('all("dialog[open]").at(-1).innerText')).toContain("随附离线包");
  expect(await js('installs')).toEqual([]);
  await capture("manual-install-confirm");
  await js('all("dialog[open]").at(-1).querySelector(".btn--primary").click()');
  await wait('!!q(".installed-ok")');
  expect(await js('q("dialog input[name=acct_bin]").value')).toBe("/home/demo/.local/bin/acct");
  expect(await js('installs.length')).toBe(1);
  await click("dialog .btn--primary");
  await wait('!q("dialog") && !!q("[data-device=\'ssh:new-lab\'] .account-line")');
  expect(await js('saves.map(n=>n.acct_bin??null)')).toEqual([null,"/home/demo/.local/bin/acct"]);
  expect(await js('store.getState().nodes.filter(n=>n.id==="ssh:new-lab").length')).toBe(1);
});

run("does not offer an unusable install button if no release source matches", async () => {
  await stubIPC('if(command==="install_source")return null;if(command==="install_remote_acct")throw Error("unexpected install")');
  await addSsh("another-lab");
  await wait('q(".check-feedback")?.innerText.includes("无匹配安装包")');
  expect(await js('q(".check-feedback").innerText')).toContain("指定已有路径");
  expect(await js('q(".check-feedback").innerText')).not.toContain("安装 acct");
  expect(await js('store.getState().nodes.length')).toBe(4);
  await capture("manual-no-source");
});

run("keeps missing components visible in scan and allows a verified addition after install", async () => {
  await page.resize(1100,780);
  await show("settings");
  await click("#settings-panel-nodes");
  await click("#settings-panel details summary");
  await js('all("button").find(b=>b.textContent==="开始扫描").click()');
  await wait('q(".discovery-table")?.innerText.includes("安装 acct")');
  await js('window.row=()=>all(".discovery-table tbody tr").find(tr=>tr.innerText.includes("new-lab")); row().scrollIntoView({block:"center"})');
  expect(await js('row().innerText.match(/缺少 acct/g)?.length')).toBe(1);
  expect(await js('row().querySelector("input").disabled')).toBe(true);
  await capture("scan-missing-acct");
  await js('all(".discovery-table button").find(b=>b.textContent==="安装 acct").click()');
  await wait('q("dialog")?.innerText.includes("随附离线包")');
  await click("dialog .btn--primary");
  await wait('!q("dialog") && !row().querySelector("input").disabled');
  await js('row().querySelector("input").click()');
  await wait('all("button").some(b=>b.textContent==="添加所选设备 (1)" && !b.disabled)');
  await js('all("button").find(b=>b.textContent==="添加所选设备 (1)").click()');
  await wait('store.getState().nodes.some(n=>n.id==="ssh:new-lab")');
  expect(await js('row().innerText')).toContain("已添加");
  expect(page.errors).toEqual([]);
});

run("offers one upgrade when an older CLI rejects a targeted read and does not repeat the bad request", async () => {
  await page.resize(1180,740);
  await show("device/local");
  await js('window.unsupportedReads=[];');
  await stubIPC('if(command==="query_quota"){unsupportedReads.push(args);return {ok:false,data:null,error:"Invalid target: 此设备上的 acct 不支持直接查额，请更新至 0.2.0 或更高版本",exit_code:null}}');
  await click(".account-line .read-one");
  await wait('q(".connection-actions")?.innerText.includes("更新 acct")');
  expect(await js('q(".account-table").innerText')).not.toContain("请重试额度");
  expect(await js('all(".connection-actions").length')).toBe(1);
  expect(await js('unsupportedReads.length')).toBe(1);
  expect(await js('!!q(".account-line .read-one")')).toBe(false);
  await capture("component-update");
});

const byLabel = text => js('all("button").find(button=>button.textContent===' + JSON.stringify(text) + ').click()');
const changeNumber = (name, value) => js('(()=>{const field=q("[name=' + name + ']");'
  + 'Object.getOwnPropertyDescriptor(HTMLInputElement.prototype,"value").set.call(field,' + JSON.stringify(String(value))
  + ');field.dispatchEvent(new Event("input",{bubbles:true}));})()');

run("automatic quota uses the saved interval, ignores fresh readings on focus and preserves manual control", async () => {
  await page.resize(1200,780);
  await show("settings");
  await click("#settings-panel-automation");
  await wait('!!q("[name=agy_retry_enabled]")');
  expect(await js('["auto_quota","auto_save_logins","close_to_tray","agy_retry_enabled"].map(n=>q("[name="+n+"]").checked)')).toEqual([false,false,false,false]);
  await js('window.queries=[];window.saves=[];window.start=Date.now()');
  await stubIPC('if(command==="query_quota") queries.push(JSON.stringify(args));'
    + 'if(command==="account_save_if_new"){ saves.push([args.provider,args.expected_node.id]);'
    + 'if(args.provider==="codex")return {ok:true,data:{saved:true,alias:"new-local"}}; }');
  await click("[name=auto_quota]");
  await click("[name=auto_save_logins]");
  await changeNumber("quota_interval_mins", 3);
  expect(await js('q("[name=quota_interval_mins]").ariaInvalid')).toBe("true");
  await changeNumber("quota_interval_mins", 15);
  await byLabel("保存桌面自动化设置");
  await wait('queries.length>2 && saves.length===2 && !Object.values(store.getState().quotaReads).some(r=>r.state==="reading")');
  expect(await js("saves")).toEqual([["codex","local"],["agy","local"]]);
  expect(await js("queries.join(' ')")).not.toMatch(/magpie|gcp-fallback|lab-win|office-linux/);
  expect(await js("queries.length===new Set(queries).size")).toBe(true);
  await js('window.count=queries.length; dispatchEvent(new Event("focus"))');
  await frames();
  expect(await js("queries.length===count")).toBe(true);
  await js('Date.now=()=>start+16*60_000; dispatchEvent(new Event("focus"))');
  await wait('queries.length>count');
  await click("[name=auto_quota]");
  await click("[name=auto_save_logins]");
  await byLabel("保存桌面自动化设置");
  await wait('document.body.innerText.includes("桌面自动化设置已保存")');
  await js('window.count=queries.length; Date.now=()=>start+65*60_000; dispatchEvent(new Event("focus"))');
  await frames();
  expect(await js("queries.length===count")).toBe(true);
  await click("[name=agy_retry_enabled]");
  await changeNumber("agy_retry_seconds", 210);
  await byLabel("保存 AGY 设置");
  await wait('document.body.innerText.includes("已设置异常重试上限")');
  await click("#settings-panel-nodes");
  await click("#settings-panel-automation");
  await wait('q("[name=agy_retry_seconds]")?.value==="210"');
  await capture("automation-1200");
});

run("startup waits for the actual local snapshot and reuses polling cooldown after a provider limit", async () => {
  const { identifier } = await page.send("Page.addScriptToEvaluateOnNewDocument", {
    source: 'window.queries=[];window.__TAURI_INTERNALS__={invoke:async(command,args)=>{'
      + 'const {demoInvoke}=await import("/src/lib/demo.ts");'
      + 'if(command==="get_preferences")return {...await demoInvoke(command,args),auto_quota:true,quota_interval_mins:5};'
      + 'if(command==="refresh_node_state" && args.node_id==="local")await new Promise(resolve=>window.ready=resolve);'
      + 'if(command==="query_quota"){ queries.push(JSON.stringify(args)); return {ok:false,data:null,error:"HTTP 429",exit_code:4}; }'
      + 'return demoInvoke(command,args); }};',
  });
  try {
    await page.reload();
    await wait('!!window.ready');
    expect(await js('queries.some(q=>q.includes("local"))')).toBe(false);
    await js("ready()");
    await wait('queries.some(q=>q.includes("local"))');
    await frames();
    const count = await js("queries.length");
    await js('window.start=Date.now(); Date.now=()=>start+7*60_000; dispatchEvent(new Event("focus"))');
    await frames();
    expect(await js("queries.length")).toBe(count);
  } finally { await page.send("Page.removeScriptToEvaluateOnNewDocument",{identifier}); }
});

run("custom warmup accepts jitter only below the interval and keeps the selected aliases", async () => {
  await page.resize(900,600);
  await show("settings");
  await click("#settings-panel-automation");
  await wait('!!q("[name=warmup_interval]") && !q("[name=warmup_interval]").disabled');
  await js('const menu=q("[name=warmup_interval]");menu.value="minutes";menu.dispatchEvent(new Event("change",{bubbles:true}));true');
  await changeNumber("warmup_minutes", 150);
  await changeNumber("warmup_jitter", 150);
  expect(await js('document.body.innerText.includes("小于预热间隔")')).toBe(true);
  await changeNumber("warmup_jitter", 12);
  await click('[aria-label="选择预热账号"] input');
  await js('all("[aria-label=预热目标] input").at(-1).click()');
  await js('q("[name=warmup_jitter]").scrollIntoView({block:"center"})');
  await capture("schedule-900");
  await js('all("button").find(b=>/^(更新|开启)定时预热$/.test(b.textContent)).click()');
  await wait('document.body.innerText.includes("最多延迟 12 分钟")');
  const schedule = await js('import("/src/lib/demo.ts").then(m=>m.demoInvoke("schedule_warmup_status",{node_id:"local"})).then(r=>r.data)');
  expect(schedule).toMatchObject({all:false,interval_mins:150,jitter_mins:12,accounts:["primary"]});
});

run("backup checks the file before a separately confirmed restore and never retains the passphrase", async () => {
  await page.resize(1200,780);
  await show("settings");
  await click("#settings-panel-maintenance");
  await wait('document.body.innerText.includes("本机还没有备份")');
  await js("window.backupSteps=[]");
  await stubIPC('if(command==="backup_action") backupSteps.push(args.request.action)');
  await byLabel("创建加密备份");
  await click("dialog .btn--primary");
  await wait('q("dialog").innerText.includes("UTF-8")');
  expect(await js("backupSteps")).toEqual([]);
  await js('q("[name=backup_pass]").value=q("[name=backup_confirm]").value="for testing 2026"');
  await click("dialog .btn--primary");
  await wait('!q("dialog") && document.body.innerText.includes("校验与恢复")');
  await capture("maintenance-1200");
  await byLabel("校验与恢复");
  await js('q("[name=backup_pass]").value="for testing 2026"');
  await click("dialog .btn--primary");
  await wait('q("dialog")?.innerText.includes("校验通过")');
  expect(await js("backupSteps")).toEqual(["create","check"]);
  await capture("backup-confirm-1200");
  await click("dialog .btn--primary");
  await wait('!q("dialog") && document.body.innerText.includes("已恢复 1")');
  expect(await js("backupSteps")).toEqual(["create","check","restore"]);
  expect(await js('document.body.innerHTML+JSON.stringify(localStorage)+JSON.stringify(sessionStorage)')).not.toContain("for testing 2026");
});

run("batch updates only approved devices, rechecks sources and isolates a disconnected host", async () => {
  await page.resize(1120,720);
  await show("settings");
  await click("#settings-panel-maintenance");
  await js("window.installs=[]");
  await stubIPC('if(command==="install_remote_acct") installs.push(args.request.candidate.id)');
  await js('all("input[name=batch_node]").forEach(input=>input.click())');
  await byLabel("检查所选设备（3）");
  await wait('q("dialog .btn--primary")?.textContent==="确认更新 2 台" && !q("dialog .btn--primary").disabled');
  expect(await js("installs")).toEqual([]);
  await capture("batch-confirm-1120");
  await click("dialog .btn--primary");
  await wait('q("dialog")?.innerText.includes("更新结果")');
  expect(await js("installs")).toEqual(["local","wsl:Ubuntu"]);
  await byLabel("重新检查失败项");
  await wait('q("dialog")?.innerText.includes("office-linux") && !q("dialog .btn--primary")');
  expect(await js("installs")).toHaveLength(2);
});

run("desktop resume is opt-in, follows a verified switch and never resends an unconfirmed turn", async () => {
  await page.resize(1200,780);
  await show("device/local");
  await js("window.calls=[]");
  await stubIPC('if(command==="switch_codex") calls.push(args.request.dry_run?"plan":"switch");'
    + 'if(command==="desktop_resume_plan") calls.push("resume-plan");'
    + 'if(command==="desktop_resume"){calls.push(command);return {ok:true,data:{thread_id:"demo-thread",turn_id:"demo-turn",confirmed:false}};}');
  await click(".account-line[data-alias=desktop] .switch-account");
  await wait('!!q("[name=desktop_resume]")');
  expect(await js("calls")).toEqual(["plan"]);
  await click("[name=desktop_resume]");
  await wait('!!q("[name=resume_turn]")');
  expect(await js('q("dialog .btn--primary").ariaDisabled')).toBe("true");
  await click("[name=resume_turn]");
  await wait('q("dialog .btn--primary").ariaDisabled===null');
  await js('Promise.all(q("dialog").getAnimations({subtree:true}).map(animation=>animation.finished.catch(()=>{})))');
  await click(".resume-option + details summary");
  expect(await js('q(".resume-option + details").innerText')).toContain("可回桌面尝试继续");
  expect(await js('q(".resume-option + details").innerText')).not.toMatch(/只能用原账号|仅允许原账号/);
  await capture("resume-1200");
  await page.resize(900,600);
  await js('q(".resume-option + details").scrollIntoView({block:"center"})');
  await capture("resume-900");
  await click("dialog .btn--primary");
  await wait('q("dialog")?.innerText.includes("尚未确认")');
  await frames();
  expect(await js("calls")).toEqual(["plan","resume-plan","switch","desktop_resume"]);
});

run("WSL and its Windows host have distinct identities and a bridge failure cannot install Linux acct", async () => {
  await page.resize(1120,740);
  await show("settings");
  await click("#settings-panel-nodes");
  await click("#settings-panel details summary");
  await byLabel("开始扫描");
  await wait('q(".discovery-table")?.innerText.includes("另存为 Windows")');
  await js('all(".discovery-table button").find(b=>b.textContent==="另存为 Windows").click()');
  await wait('q("[name=os_hint]")?.value==="wsl-windows"');
  await capture("bridge-1120");
  await js("window.attempt=null");
  await stubIPC('if(command==="upsert_node"){ window.attempt=args.node; return {nodes:[],snapshot:null,rejected_probe:{'
    + 'candidate:args.node,os:"linux",arch:"x86_64",ok:false,acct_available:false,connectivity:{state:"unreachable"}}}; }');
  await click("dialog .btn--primary");
  await wait('q("dialog")?.innerText.includes("无法确认 Windows 互操作")');
  expect(await js("attempt.id.startsWith('wsl-windows:')")).toBe(true);
  expect(await js('q("dialog").innerText')).not.toContain("安装 acct");
});


const media = value => page.send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value }] });
const contrastOf = selector => js('((el)=>{'
  + 'const rgb=s=>s.match(/[0-9.]+/g).map(Number);'
  + 'const luma=c=>c.slice(0,3).map(x=>x/255).map(x=>x<=.04045?x/12.92:((x+.055)/1.055)**2.4).reduce((n,c,i)=>n+c*[.2126,.7152,.0722][i],0);'
  + 'const fg=luma(rgb(getComputedStyle(el).color));let bg;'
  + 'for(let p=el;p;p=p.parentElement){const c=rgb(getComputedStyle(p).backgroundColor); if(c.length===3 || c[3]===1){bg=luma(c);break;}}'
  + 'return (Math.max(fg,bg)+.05)/(Math.min(fg,bg)+.05);})(q(' + JSON.stringify(selector) + '))');

for (const theme of ["light","dark"]) {
  run("rendered " + theme + " theme keeps save actions legible, tooltips on screen and the minimum window usable", async () => {
    try {
      await media(theme);
      await page.resize(1200,780);
      await show("overview");
      await wait('!!q(".save-login")');
      await page.key("Tab",9);
      await js('q(".toolbar-buttons [data-action=refresh-state]").focus()');
      await frames();
      expect(await js('q("[role=tooltip]").textContent')).toContain("额度需单独刷新");
      expect(await js('(()=>{const b=q("[role=tooltip]").getBoundingClientRect();return b.width>100&&b.left>=0&&b.bottom<innerHeight})()')).toBe(true);
      await capture("refresh-" + theme);
      await click("#overview-panel-agy");
      await frames();
      expect(await contrastOf(".save-login")).toBeGreaterThanOrEqual(4.5);
      await click(".save-login");
      await wait('!!q("dialog .btn--primary")');
      expect(await contrastOf("dialog .btn--primary")).toBeGreaterThanOrEqual(4.5);
      await capture("save-" + theme);
      await page.key("Escape",27);
      await wait('!q("dialog")');
      await page.resize(900,600);
      await show("settings");
      for (const tab of ["automation","maintenance","preferences","operations"]) {
        await click("#settings-panel-" + tab);
        await frames();
        expect(await js('q(".main-pane").scrollWidth <= q(".main-pane").clientWidth+1')).toBe(true);
        await capture(tab + "-" + theme + "-900");
      }
      await page.send("Emulation.setDeviceMetricsOverride", { width:960,height:624,mobile:false,deviceScaleFactor:1.25 });
      await show("overview");
      await click("#overview-panel-codex");
      await frames();
      expect(await js('all(".main-pane,.account-head,.account-line,.device-heading").every(el=>el.scrollWidth<=el.clientWidth+1)')).toBe(true);
      await capture("scaled-" + theme);
      expect(page.errors).toEqual([]);
    } finally { await media("light"); await page.resize(1200,780); }
  });
}

run("signed updates announce on launch, wait for consent and keep verification failures visible", async () => {
  const { identifier } = await page.send("Page.addScriptToEvaluateOnNewDocument", {
    source: 'window.installs=[];window.__TAURI_INTERNALS__={transformCallback:()=>1,invoke:async(command,args)=>{'
      + 'if(command==="desktop_info")return {version:"0.3.0",tray:true,updater:true};'
      + 'if(command==="check_desktop_update")return "0.3.1";'
      + 'if(command==="install_desktop_update"){installs.push(args.version);throw Error("更新签名与安装包或版本不符，已停止安装。");}'
      + 'return (await import("/src/lib/demo.ts")).demoInvoke(command,args); }};',
  });
  try {
    await page.reload();
    await js('window.q=s=>document.querySelector(s); window.all=s=>Array.from(document.querySelectorAll(s)); true');
    await wait('document.body.innerText.includes("发现桌面版 0.3.1")');
    await show("settings");
    await click("#settings-panel-maintenance");
    expect(await js('q("#settings-panel").innerText')).toContain("LoginFerry（号渡） 0.3.0");
    await byLabel("更新到 0.3.1");
    await wait('!!q("dialog")');
    expect(await js("installs")).toEqual([]);
    await capture("update-1200");
    await click("dialog .btn--primary");
    await wait('document.body.innerText.includes("更新签名与安装包或版本不符")');
    expect(await js("installs")).toEqual(["0.3.1"]);
  } finally { await page.send("Page.removeScriptToEvaluateOnNewDocument",{identifier}); }
});
