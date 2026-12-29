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
    provider_gate: "所选工具的维护保护暂不可用，本次操作未开始。请在电脑上检查维护状态后重试。",
    stale: "账号或确认信息已变化。请刷新列表后重新选择。",
    project_billing: "此账号使用 GCP 项目计费，没有可读取的个人额度。",
    shared_login_quota_unsafe: "AGY 共用登录暂不能安全查额。请在原生客户端查看额度，或选择独立授权的其他账号。",
    quota_failed: "暂时查不到额度。请在电脑上核对该账号的登录状态和网络。",
    blocked: "暂时无法切换。请在电脑上关闭相关会话，检查登录状态后再试。",
    switch_unconfirmed: "未确认切换结果。请刷新列表核对当前账号，避免重复切换。",
    network: "无法连接电脑。请确认 SSH 转发和电脑上的 acct web 仍在运行。",
    host_not_initialized: "这台电脑尚未配置 Host。请在电脑上配置 Host 后刷新。",
    host_busy: "Host 正在更新设备状态，请稍后刷新。",
    host_state_invalid: "Host 状态无法安全读取。请在电脑上检查 Host 状态与存储权限。",
    host_unavailable: "暂时无法读取 Host 状态，请在电脑上检查 Host 后刷新。",
    not_found: "当前服务未开启这项功能，请在电脑上核对启动方式。",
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
    node("host-summary").replaceChildren();
    node("host-rows").replaceChildren();
    node("mode").hidden = node("roster").hidden = node("host-overview").hidden = true;
    node("connected").hidden = node("end").hidden = true;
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
  function quotaView(data) {
    const view = create("div", undefined, "values");
    for (const item of data.windows) {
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
    if (data.is_codex) {
      const card = data.reset;
      if (!card) {
        view.append(create("small", "服务端未返回重置卡次数，不代表 0 次。"));
      } else {
        view.append(create("strong", "重置卡：" + card.available + " 次可用"));
        if (card.earned != null) view.append(create("small", "累计获得 " + card.earned + " 次（不是当前余额）"));
        const localTime = t => new Date(t * 1000).toLocaleString("zh-CN", { hour12: false });
        if (card.detail_checked != null) view.append(create("small", "明细读取于 " + localTime(card.detail_checked)));
        if (card.rows) {
          const state = { available:"可用", redeeming:"兑换中", redeemed:"已兑换" };
          card.rows.forEach((r, i) => {
            const expiry = r.expires != null ? "到期 " + localTime(r.expires) : r.no_expiry ? "无到期日" : r.invalid_expiry ? "无法识别到期时间" : "未提供到期时间";
            const kind = r.kind === "codex_rate_limits" ? "Codex 额度重置" : "类型未确认";
            view.append(create("small", "卡 " + (i+1) + " · " + kind + " · " + (state[r.status] || "状态未确认")
              + " · " + expiry + (r.granted == null ? "" : " · 获得于 " + localTime(r.granted))));
          });
          if (card.row_count > card.rows.length) view.append(create("small", "手机列出前 " + card.rows.length + " 条，服务端共返回 " + card.row_count + " 条。"));
          if (card.row_count === 0 && card.available > 0) view.append(create("small", "服务端返回了可用次数，逐卡清单为空，不能确认各卡到期日。"));
          else if (card.available > card.row_count) view.append(create("small", "可用次数多于返回的逐卡记录，以可用总次数为准。"));
        } else if (card.available > 0) view.append(create("small", "本次只有可用次数，没有逐卡到期明细。"));
        if (card.problem) view.append(create("small", "明细读取失败：" + card.problem + "。上面保留了本次已确认的余额。"));
      }
    }
    view.append(create("small", "查询完成 · " + stamp(new Date())));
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
    if (row.project) {
      values.append(create("small", "GCP 按项目计费，无个人额度。"));
    } else if (row.provider === "agy" && row.active) {
      values.append(create("small", "共用登录暂不能安全查额，请在原生客户端查看。"));
    } else {
      const check = create("button", "查额度");
      check.setAttribute("aria-label", "查询 " + row.name + " 的剩余额度");
      check.onclick = () => run(check, "查询中…", async () => {
        note.textContent = "";
        const data = await api("quota", { id: row.id });
        values.replaceChildren(quotaView(data));
      }, error => { note.textContent = error.message; });
      actions.append(check);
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
    for (const [provider, label] of [["codex", "Codex"], ["agy", "AGY"]]) {
      const rows = data.accounts.filter(entry => entry.provider === provider);
      if (!rows.length) continue;
      const group = create("section", undefined, "group");
      group.append(create("h2", label));
      const scopes = provider === "codex" ? [["desktop", "桌面与 CLI 共用"], ["headless", "独立 CLI 账号"]] : [[null, ""]];
      for (const [scope, name] of scopes) {
        const entries = rows.filter(row => !scope || row.scope === scope);
        if (!entries.length) continue;
        const section = scope ? create("section", undefined, "scope") : group;
        if (scope) section.append(create("h3", name));
        const items = create("ul");
        const current = entries.find(entry => entry.active);
        entries.sort((a, b) => Number(b.active) - Number(a.active));
        for (const row of entries) items.append(account(row, current));
        section.append(items);
        if (scope) group.append(section);
      }
      list.append(group);
    }
    if (!data.accounts.length && !data.failed.length) {
      list.append(create("p", "电脑上还没有可用账号。请先在桌面应用或终端保存账号。", "empty"));
    }
    if (data.failed.length) {
      list.append(create("p", data.failed.map(s => s === "agy" ? "AGY" : "Codex").join("、") + " 账号列表读取失败。请在电脑上检查账号存储。", "warn"));
    }
  }
  const hostStamp = value => {
    if (!Number.isSafeInteger(value) || value < 0) return "未知";
    const date = new Date(value * 1000);
    return Number.isNaN(date.getTime()) ? "未知" : date.toLocaleString("zh-CN", { hour12: false });
  };
  const hostProvider = provider => ({ agy: "AGY", codex: "Codex" })[provider] || "未知服务";
  function peerAccount(row) {
    const item = create("li", undefined, "peer-account");
    const title = create("div", undefined, "title");
    const alias = create("strong", row.alias);
    alias.dir = "auto";
    title.append(alias);
    if (row.active) {
      title.append(create("span", row.scope === "headless" ? "上报时默认" : "上报时当前", "current"));
    }
    item.append(title);
    if (row.project_id != null || row.project_name != null || row.location != null) {
      // Notes are never part of the shared display, even if an old/mocked
      // projection happens to carry a non-null string.
      for (const [name, value] of [["项目 ID", row.project_id], ["项目备注", row.project_name == null ? null : "[项目备注已隐藏]"], ["地区", row.location]]) {
        if (value != null) item.append(create("small", name + "：" + value));
      }
    }
    return item;
  }
  function peerActivity(snapshot) {
    const reported = snapshot.activities || [];
    if (!reported.length) return create("small", "活动状态：未上报（未知）", "peer-activity");
    const labels = { managed_busy: "受管任务忙碌", process_present: "检测到进程",
      idle_observed: "观察时未见忙碌", unknown: "未知", not_installed: "未检测到安装" };
    const lines = [["codex","Codex"],["agy","AGY"],["pi","Pi"]].map(([key,name]) => {
      const value = reported.find(item => item.harness === key);
      if (!value) return name + " 未知";
      const count = Number.isSafeInteger(value.process_count) && value.process_count > 0 &&
        ["managed_busy","process_present"].includes(value.state) ? "（" + value.process_count + " 个进程）" : "";
      return name + " " + (labels[value.state] || "未知") + count;
    });
    return create("small", "上报时活动：" + lines.join(" · "), "peer-activity");
  }
  function peerDevice(device) {
    const section = create("section", undefined, "peer-device");
    const heading = create("div", undefined, "title");
    const name = create("h2", device.name);
    name.dir = "auto";
    const status = device.revoked ? "已撤销" : device.online ? "刷新时在线" :
      device.last_seen == null ? "待上报" : "刷新时离线";
    heading.append(name, create("span", status, device.online && !device.revoked ? "current" : "peer-inactive"));
    section.append(heading);
    if (device.last_seen != null) section.append(create("small", "最后上报：" + hostStamp(device.last_seen)));
    if (device.revoked) {
      section.append(create("p", "此设备的授权已撤销，不再展示账号记录。"));
      return section;
    }
    if (!device.snapshot) {
      section.append(create("p", "尚无账号上报记录。请确认设备上的 Agent 已运行并与 Host 配对。"));
      return section;
    }
    const snapshot = device.snapshot;
    section.append(create("small", snapshot.os + " / " + snapshot.arch + " · acct " + snapshot.acct_version));
    if (!device.online) section.append(create("p", "以下为最后一次上报的记录，并非当前状态。", "peer-stale"));
    section.append(peerActivity(snapshot));
    section.append(create("small", "已上报 " + snapshot.accounts.length + " 项账号记录（不含读取受阻的供应商）。项目备注不共享；未上报不代表没有。"));
    const privacy = snapshot.privacy;
    if (privacy) {
      const counts = [["隐藏别名", privacy.hidden_aliases], ["隐藏项目 ID", privacy.hidden_project_ids],
        ["隐藏项目备注", privacy.hidden_project_names], ["隐藏地区", privacy.hidden_locations]]
        .filter(([, value]) => Number.isSafeInteger(value) && value > 0)
        .map(([label,value]) => label + " " + value + " 项");
      if (counts.length) section.append(create("small", counts.join(" · ") + "。别名序号仅用于本次名单展示，不是账号身份，名单变化后可能改变。"));
    }
    const errors = { unavailable: "暂不可用", not_installed: "未安装", blocked: "读取被阻止", failed: "读取失败" };
    for (const err of snapshot.provider_errors) {
      section.append(create("p", hostProvider(err.provider) + "：" + (errors[err.code] || "状态未知"), "warn"));
    }
    if (!snapshot.accounts.length) {
      section.append(create("p", snapshot.provider_errors.length ? "没有可显示的账号记录。" : "设备上报的账号列表为空。"));
      return section;
    }
    // The snapshot is only a report. No local row IDs, actions or switch tickets
    // are created from this data, even for a peer on the same physical computer.
    const groups = [
      ["codex", "desktop", "Codex · 桌面与 CLI 共用"],
      ["codex", "headless", "Codex · 独立 CLI"],
      ["agy", "desktop", "AGY · 共用登录"],
      ["agy", "headless", "AGY · 独立 CLI"],
    ];
    for (const [provider, scope, label] of groups) {
      const entries = snapshot.accounts.filter(row => row.provider === provider && row.scope === scope);
      if (!entries.length) continue;
      section.append(create("h3", label + " · " + entries.length + " 项"));
      const list = create("ul");
      entries.sort((a, b) => Number(b.active) - Number(a.active));
      for (const row of entries) list.append(peerAccount(row));
      section.append(list);
    }
    return section;
  }
  async function refreshHost() {
    const summary = node("host-summary");
    const rows = node("host-rows");
    summary.replaceChildren(create("p", "正在读取 Host 状态…"));
    rows.replaceChildren();
    try {
      const data = await api("host-overview");
      const online = data.devices.filter(device => device.online && !device.revoked).length;
      const revoked = data.devices.filter(device => device.revoked).length;
      const enrolled = data.devices.length - revoked;
      summary.replaceChildren();
      const name = create("strong", data.name);
      name.dir = "auto";
      summary.append(name, create("small", (data.running ? "Host 服务已启动" : "Host 服务未运行") + " · " + data.endpoint),
        create("p", "已配对 " + enrolled + " 台 · 刷新时在线 " + online + " 台" + (revoked ? " · 已撤销 " + revoked + " 台" : "")),
        create("small", "状态读取时间：" + hostStamp(data.checked_at)));
      if (!data.running) summary.append(create("small", "Host 已停止接收上报，保留的设备记录不是实时状态。", "warn"));
      if (!enrolled) rows.append(create("p", "尚无有效配对的设备。请在 Host 配对设备并等待 Agent 上报。", "empty"));
      for (const device of data.devices) rows.append(peerDevice(device));
    } catch (error) {
      if (token) {
        summary.replaceChildren(create("p", error.message, "warn"), create("small", "本次读取失败，不显示旧记录。"));
        rows.replaceChildren();
      }
      throw error;
    }
  }
  async function showView(view) {
    const host = view === "host";
    node("roster").hidden = host;
    node("host-overview").hidden = !host;
    node("view-host").setAttribute("aria-pressed", String(host));
    node("view-local").setAttribute("aria-pressed", String(!host));
    node(host ? "rows" : "host-summary").replaceChildren();
    if (!host) node("host-rows").replaceChildren();
    node(host ? "host-title" : "title").focus();
    if (host) await refreshHost();
    else await refresh();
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
      node("connected").hidden = node("end").hidden = false;
      node("mode").hidden = data.host_overview !== true;
      clock();
      await showView(data.host_overview === true ? "host" : "local");
    });
  };
  node("refresh").onclick = () => run(node("refresh"), "刷新中…", refresh);
  node("refresh-host").onclick = () => run(node("refresh-host"), "刷新中…", refreshHost, () => {});
  node("view-host").onclick = () => {
    if (node("host-overview").hidden) run(node("view-host"), "纳管设备", () => showView("host"), () => {});
  };
  node("view-local").onclick = () => {
    if (node("roster").hidden) run(node("view-local"), "本机账号", () => showView("local"));
  };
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
