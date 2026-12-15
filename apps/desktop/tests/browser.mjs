// Isolated browser profile, local fixture data, no browser driver or project dependency.
import { existsSync, mkdtempSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawn } from "node:child_process";
import { once } from "node:events";
import { setTimeout as delay } from "node:timers/promises";
import { createServer } from "vite";
import react from "@vitejs/plugin-react";

export const executable = [
  process.env.DESKTOP_TEST_BROWSER,
  "C:/Program Files/Google/Chrome/Application/chrome.exe",
  "C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe",
  "/usr/bin/chromium", "/usr/bin/google-chrome", "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
].find(file => file && existsSync(file));

// Windows GUI builds do not always forward the DevTools banner to stderr.
// Chromium writes this file inside the fresh profile when port 0 is used.
async function browserPort(profile, child) {
  const portFile = join(profile, "DevToolsActivePort");
  let failure;
  child.once("error", error => { failure = error; });
  for (let attempt = 0; attempt < 200; attempt++) {
    if (failure) throw failure;
    // On Windows the launcher can exit successfully before its browser process is ready.
    if (child.exitCode || child.signalCode) throw Error("Browser exited during startup");
    try {
      const port = Number(readFileSync(portFile, "utf8").split(/\r?\n/)[0]);
      if (Number.isInteger(port) && port > 0 && port <= 65535) return port;
    } catch (error) {
      if (error.code !== "ENOENT" && error.code !== "EBUSY") throw error;
    }
    await delay(50);
  }
  throw Error("Browser startup timed out");
}

async function stopBrowser(child, socket) {
  if (socket?.readyState === WebSocket.OPEN) {
    // Let child processes finish flushing the profile before deleting it on Windows.
    const closed = once(socket, "close");
    socket.send(JSON.stringify({ id: 0, method: "Browser.close" }));
    await Promise.race([closed, delay(3000, null, { ref: false })]);
  }
  if (!child?.pid || child.exitCode !== null || child.signalCode) return;
  const stopped = once(child, "exit");
  if (await Promise.race([stopped, delay(800, null, { ref: false })])) return;
  child.kill();
  await stopped;
}

export async function browser() {
  const profile = mkdtempSync(join(tmpdir(), "astra-ui-"));
  const server = await createServer({
    configFile: false, plugins: [react()], cacheDir: join(profile, "vite"), logLevel: "error",
    server: { host: "127.0.0.1", port: 0, watch: null, hmr: false },
  });
  let child, socket;
  const close = async () => {
    await stopBrowser(child, socket);
    socket?.close();
    await server.close();
    rmSync(profile, { recursive: true, force: true, maxRetries: 9, retryDelay: 100 });
  };
  try {
    await server.listen();
    child = spawn(executable, ["--headless=new", "--no-first-run", "--disable-background-networking",
      "--disable-default-apps", "--no-default-browser-check", "--remote-debugging-port=0",
      "--user-data-dir=" + profile, "about:blank"], { windowsHide: true, stdio: "ignore" });
    const port = await browserPort(profile, child);
    const list = await (await fetch("http://127.0.0.1:" + port + "/json/list")).json();
    socket = new WebSocket(list.find(t => t.type === "page").webSocketDebuggerUrl);
    await once(socket, "open");
    let sequence = 0;
    const pending = new Map();
    const errors = [];
    let loaded;
    const reload = () => new Promise((resolve, reject) => {
      loaded = resolve;
      send("Page.reload").catch(reject);
    });
    socket.onmessage = event => {
      const { id, error, result, method, params } = JSON.parse(event.data);
      if (method === "Page.loadEventFired") loaded?.();
      if (method === "Runtime.exceptionThrown") errors.push(params.exceptionDetails.exception?.description);
      if (method === "Runtime.consoleAPICalled" && params.type === "error") errors.push(params.args[0]?.value);
      const task = pending.get(id);
      if (!task) return;
      pending.delete(id);
      if (error) task.reject(Error(error.message));
      else task.resolve(result);
    };
    const send = (method, params = {}) => new Promise((resolve, reject) => {
      const id = ++sequence;
      pending.set(id, { resolve, reject });
      socket.send(JSON.stringify({ id, method, params }));
    });
    const evaluate = async expression => {
      const result = await send("Runtime.evaluate", { expression, awaitPromise: true, returnByValue: true });
      if (result.exceptionDetails) throw Error(result.exceptionDetails.exception?.description ?? result.exceptionDetails.text);
      return result.result.value;
    };
    const resize = (width, height) => send("Emulation.setDeviceMetricsOverride", { width, height, mobile: false, deviceScaleFactor: 1 });
    const key = async (key, code, modifiers = 0) => {
      for (const type of ["rawKeyDown", "keyUp"]) await send("Input.dispatchKeyEvent",
        { type, key, code: key, windowsVirtualKeyCode: code, modifiers });
    };
    await send("Page.enable");
    await send("Runtime.enable");
    await resize(1280, 840);
    await send("Page.navigate", { url: server.resolvedUrls.local[0] });
    return { send, evaluate, key, resize, errors, close, reload };
  } catch (error) {
    try { await close(); } catch (cleanup) { throw new AggregateError([error, cleanup], error.message); }
    throw error;
  }
}
