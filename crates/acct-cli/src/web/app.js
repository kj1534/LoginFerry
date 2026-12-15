"use strict";

(() => {
  const node = id => document.getElementById(id);
  const create = (tag, text, style) => {
    const el = document.createElement(tag);
    if (text !== undefined) el.textContent = text;
    if (style) el.className = style;
    return el;
  };
  const messages = {
    bad_code: "配对码有误。请核对终端里的 16 位配对码。",
    pair_locked: "尝试次数已达上限。请在电脑上重新运行 acct web。",
    already_paired: "配对码已使用。请在电脑上停止原服务，再运行 acct web。",
    expired: "连接已结束。请在电脑上重新运行 acct web。",
    wrong_origin: "请使用终端显示的 127.0.0.1 地址，并保持转发前后的端口相同。",
    slow_down: "操作过于频繁，请稍等几秒再试。",
    busy: "电脑还在处理上一项操作，请稍后再试。",
    stale: "账号或确认信息已变化。请刷新列表后重新选择。",
    project_billing: "此账号使用 GCP 项目计费，没有可读取的个人额度。",
    quota_failed: "暂时查不到额度。请在电脑上核对该账号的登录状态和网络。",
    blocked: "暂时无法切换。请在电脑上关闭相关会话，检查登录状态后再试。",
    switch_unconfirmed: "未确认切换结果。请刷新列表核对当前账号，避免重复切换。",
    network: "无法连接电脑。请确认 SSH 转发和电脑上的 acct web 仍在运行。",
  };
  let token = "";
  let expires = 0;
  let busy = false;
  let serial = 0;
  let choice = null;
  let ticketTimer;
  const dialog = node("confirm");
  const say = (text, warning = false) => {
    node("message").classList.toggle("warn", warning);
    node("message").textContent = text;
  };
  const finish = text => {
    serial += 1;
    token = "";
    expires = 0;
    choice = null;
    if (dialog.open) dialog.close();
    node("rows").replaceChildren();
    node("roster").hidden = node("end").hidden = true;
    node("pair").hidden = false;
    node("code").value = "";
    say(text, true);
  };
  async function api(action, body = {}) {
    const generation = serial;
    const headers = { "Content-Type": "application/json" };
    if (token) headers["X-Acct-Session"] = token;
    let response;
    let data;
    try {
      response = await fetch("/api/" + action, {
        method: "POST", headers, body: JSON.stringify(body),
        credentials: "omit", cache: "no-store", redirect: "error",
      });
      data = await response.json();
    } catch {
      throw new Error(action === "switch" ? messages.switch_unconfirmed : messages.network);
    }
    if (generation !== serial) throw new Error(messages.expired);
    if (!response.ok) {
      if (data.error === "expired") finish(messages.expired);
      throw new Error(messages[data.error] || "电脑无法处理这项请求，请检查连接后重试。");
    }
    return data;
  }
  async function run(button, pending, task, onError = error => say(error.message, true)) {
    if (busy) return;
    busy = true;
    say("");
    const label = button.textContent;
    button.textContent = pending;
    button.setAttribute("aria-busy", "true");
    const controls = [...document.querySelectorAll("button:enabled")];
    for (const control of controls) control.disabled = true;
    try {
      await task();
    } catch (error) {
      onError(error);
    } finally {
      busy = false;
      for (const control of controls) control.disabled = false;
      button.textContent = label;
      button.removeAttribute("aria-busy");
      if (dialog.open) node("cancel").focus();
    }
  }
  const scopeOf = row => row.provider === "agy" ? "AGY" : row.scope === "desktop" ? "Codex 桌面" : "Codex 隔离槽";
  const stamp = date => date.toLocaleTimeString("zh-CN", { hour: "2-digit", minute: "2-digit", hour12: false });
  function quotaView(windows) {
    const view = create("div", undefined, "values");
    for (const item of windows) {
      const line = create("div", undefined, "window");
      const amount = Math.round(item.remaining * 10) / 10;
      const meter = create("meter");
      meter.min = 0;
      meter.max = 100;
      meter.value = amount;
      meter.setAttribute("aria-label", item.name + "剩余额度");
      line.append(create("span", item.name), meter, create("strong", amount + "%"));
      if (item.reset) {
        const date = new Date(item.reset * 1000);
        line.append(create("small", (date.getMonth() + 1) + " 月 " + date.getDate() + " 日 " + stamp(date) + " 重置"));
      }
      view.append(line);
    }
    view.append(create("small", "剩余额度 · " + stamp(new Date()) + " 更新"));
    return view;
  }
  function account(row, current) {
    const item = create("li");
    const title = create("div", undefined, "title");
    title.append(create("strong", row.name));
    const isolated = row.scope === "headless";
    if (row.active) title.append(create("span", isolated ? "当前默认" : "当前登录", "current"));
    if (row.project) title.append(create("span", "项目计费", "project"));
    const actions = create("div", undefined, "actions");
    const values = create("div");
    values.setAttribute("aria-live", "polite");
    const note = create("p", "", "warn");
    note.setAttribute("role", "status");
    if (!row.project) {
      const check = create("button", "查额度");
      check.setAttribute("aria-label", "查询 " + row.name + " 的剩余额度");
      check.onclick = () => run(check, "查询中…", async () => {
        note.textContent = "";
        const data = await api("quota", { id: row.id });
        values.replaceChildren(quotaView(data.windows));
      }, error => { note.textContent = error.message; });
      actions.append(check);
    } else {
      values.append(create("small", "GCP 按项目计费，无个人额度。"));
    }
    if (!row.active) {
      const select = create("button", isolated ? "设为默认" : "切换", "outline");
      select.setAttribute("aria-label", (isolated ? "设为默认账号 " : "切换到 ") + row.name);
      select.onclick = () => run(select, "核对中…", async () => {
        note.textContent = "";
        const data = await api("prepare", { id: row.id });
        choice = { id: row.id, ticket: data.ticket };
        node("heading").textContent = isolated ? "更改默认隔离槽" : "切换 " + scopeOf(row) + " 账号";
        node("target").textContent = (current ? current.name + " → " : "") + row.name;
        node("impact").textContent = isolated
          ? "下次使用默认隔离槽时生效。桌面登录和已运行的任务保持不变。"
          : row.provider === "agy"
            ? "电脑将更新 AGY 登录。正在运行的后台服务可能重启，独立会话不会被强制关闭。"
            : "电脑将更新桌面登录和工作区。Codex 需保持关闭，切换后请自行打开。";
        node("apply").textContent = isolated ? "设为默认" : "确认切换";
        dialog.showModal();
        ticketTimer = setTimeout(() => {
          if (choice) {
            dialog.close();
            say("确认已过期，请重新选择账号。", true);
          }
        }, data.seconds * 1000);
      }, error => { note.textContent = error.message; });
      actions.append(select);
    }
    item.append(title, values, actions, note);
    return item;
  }
  async function refresh() {
    const data = await api("status");
    const list = node("rows");
    list.replaceChildren();
    for (const name of ["Codex 桌面", "Codex 隔离槽", "AGY"]) {
      const entries = data.accounts.filter(entry => scopeOf(entry) === name);
      if (!entries.length) continue;
      const group = create("section", undefined, "group");
      group.append(create("h2", name));
      const items = create("ul");
      const current = entries.find(entry => entry.active);
      entries.sort((a, b) => Number(b.active) - Number(a.active));
      for (const row of entries) items.append(account(row, current));
      group.append(items);
      list.append(group);
    }
    if (!data.accounts.length && !data.failed.length) {
      list.append(create("p", "电脑上还没有可用账号。请先在桌面应用或终端保存账号。", "empty"));
    }
    if (data.failed.length) {
      list.append(create("p", data.failed.map(s => s === "agy" ? "AGY" : "Codex").join("、") + " 账号列表读取失败。请在电脑上检查账号存储。", "warn"));
    }
  }
  const clock = () => {
    if (!token) return;
    const seconds = Math.ceil((expires - Date.now()) / 1000);
    if (seconds <= 0) return finish(messages.expired);
    node("time").textContent = "已配对 · " + Math.floor(seconds / 60) + ":" + String(seconds % 60).padStart(2, "0") + " 后断开";
  };
  node("pair-form").onsubmit = event => {
    event.preventDefault();
    run(node("connect"), "连接中…", async () => {
      const data = await api("pair", { code: node("code").value.trim() });
      token = data.session;
      expires = Date.now() + data.seconds * 1000;
      node("code").value = "";
      node("pair").hidden = true;
      node("roster").hidden = node("end").hidden = false;
      node("title").focus();
      clock();
      await refresh();
    });
  };
  node("refresh").onclick = () => run(node("refresh"), "刷新中…", refresh);
  node("end").onclick = () => run(node("end"), "断开中…", async () => {
    await api("end");
    finish("已断开，电脑上的服务已关闭。");
  });
  node("cancel").onclick = () => dialog.close();
  dialog.onclose = () => {
    clearTimeout(ticketTimer);
    choice = null;
    node("target").textContent = "";
  };
  node("apply").onclick = () => {
    if (!choice || busy) return;
    const request = choice;
    choice = null;
    dialog.close();
    run(node("refresh"), "切换中…", async () => {
      await api("switch", request);
      try {
        await refresh();
        say("账号已切换。");
      } catch {
        say("已切换，列表尚未更新，请刷新核对。", true);
      }
    });
  };
  window.addEventListener("pagehide", () => finish(messages.expired));
  setInterval(clock, 1000);
})();
