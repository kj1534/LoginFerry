#!/usr/bin/env node
// Set AGY_BIN to this file in the Cospan process. Every writer runs under
// acct's slot lock. Never call the shell, persist the prompt or replay it.
import { execFile, spawn } from 'node:child_process';
import { once } from 'node:events';
import { basename, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';

const uuid = /^[\da-f]{8}(?:-[\da-f]{4}){3}-[\da-f]{12}$/i;
const continuation = 'Continue the interrupted request from this conversation. Verify existing changes and completed steps before proceeding. Do not repeat completed external actions.';
const limit = 16 * 1024 * 1024;
const write = async text => {
  if (text && !process.stdout.write(text)) await once(process.stdout, 'drain');
};

// The native driver passes the prompt only via stdin. Reject positional
// prompts, short aliases and future flags until their replay semantics are known.
function options(args) {
  const valued = new Set(['--model','--output-format','--print-timeout','--add-dir','--conversation','--mode']);
  const flags = new Set(['--sandbox','--dangerously-skip-permissions']);
  const parsed = new Map();
  for (let i = 0; i < args.length; i += 1) {
    const name = args[i];
    if (parsed.has(name)) throw new Error('Repeated AGY option');
    if (flags.has(name)) parsed.set(name, true);
    else if (valued.has(name)) {
      const value = args[++i];
      if (!value || value.startsWith('-')) throw new Error('Missing AGY option value');
      parsed.set(name, value);
    } else throw new Error('Unexpected AGY option');
  }
  if (parsed.has('--sandbox') && parsed.has('--dangerously-skip-permissions')) throw new Error('Conflicting AGY permissions');
  return parsed;
}

export function configure(args, env) {
  const source = env.ACCT_AGY_SLOT;
  const fallback = env.ACCT_AGY_FALLBACK;
  const seconds = env.ACCT_AGY_RETRY_TIMEOUT_SECS || env.ACCT_AGY_TIMEOUT_SECS;
  const agy = env.ACCT_AGY_EXECUTABLE || (process.platform === 'win32' ? 'agy.exe' : 'agy');
  const parsed = options(args);
  const id = parsed.get('--conversation')?.toLowerCase();
  const format = parsed.get('--output-format');
  if (!source || source.startsWith('-') || fallback?.startsWith('-') || source === fallback ||
      (seconds != null && (!/^[1-9]\d*$/.test(seconds) || Number(seconds) > 86400)) ||
      !/^agy(?:\.exe)?$/i.test(basename(agy)) || (id && !uuid.test(id)) ||
      args.some(arg => /^--?gemini[_-]dir(?:=|$)/i.test(arg))) {
    throw new Error('Invalid AGY bridge configuration');
  }
  if (!['json', 'stream-json'].includes(format)) throw new Error('Expected the Cospan AGY driver');
  const childEnv = { ...env };
  delete childEnv.AGY_BIN;
  return { source, fallback, seconds, agy, id, format, env: childEnv, acct: env.ACCT_BIN || 'acct',
    prefix: env.ACCT_DATA_DIR ? ['--data-dir', env.ACCT_DATA_DIR] : [] };
}

function exhausted(error) {
  if (typeof error === 'string') {
    return /^(?:RESOURCE_EXHAUSTED\s*\(code 429\)|(?:HTTP )?429[: ]+RESOURCE_EXHAUSTED)(?:$|[.:]\s)/i.test(error.trim());
  }
  if (!error || typeof error !== 'object' || error.retryable === false) return false;
  if (error.code != null && ![429, '429'].includes(error.code)) return false;
  if (error.status != null && error.status !== 'RESOURCE_EXHAUSTED') return false;
  return (error.code != null && error.status != null) ||
    (typeof error.message === 'string' && exhausted(error.message));
}

// Keep only the terminal event until process exit. Cospan consumes the first
// terminal result it sees, so forwarding a retryable error would end the job.
export class Attempt {
  constructor(format, id) {
    this.format = format;
    this.ids = new Set(id ? [id] : []);
    this.terminal = '';
    this.invalid = false;
    this.success = false;
    this.quotaError = false;
    this.stderr = '';
  }

  observe(line) {
    if (!line.trim()) return line;
    let frame;
    try { frame = JSON.parse(line); }
    catch { this.invalid = true; return line; }
    const init = frame?.event === 'init';
    const terminal = frame?.event === 'result' || this.format === 'json';
    const body = init ? frame.init : (frame?.result || frame);
    const id = (frame?.[frame.event] ?? body)?.conversation_id;
    if (id != null) {
      if (typeof id === 'string' && uuid.test(id)) this.ids.add(id.toLowerCase());
      else this.invalid = true;
    }
    if (!terminal) {
      if (frame?.event === 'step_update' && frame.step_update && typeof frame.step_update === 'object' &&
          !Array.isArray(frame.step_update) && frame.step_update.error == null) {
        this.stderr = '';
      }
      return line;
    }
    if (this.terminal) {
      this.invalid = true;
      const previous = this.terminal;
      this.terminal = line;
      return previous;
    }
    this.terminal = line;
    this.success = body?.status === 'SUCCESS' || (!body?.error && body?.status !== 'ERROR');
    this.quotaError = body?.status === 'ERROR' && exhausted(body.error);
    this.genericQuotaError = body?.status === 'ERROR' && typeof body.error === 'string' &&
      /^quota exhausted(?:[.\s]|$)/i.test(body.error);
    return '';
  }

  retryId(exitCode) {
    if (this.invalid || this.success || this.ids.size !== 1 || exitCode == null ||
        /^acct: (?:could not persist|.*recovery.required|.*could not confirm)/im.test(this.stderr)) return null;
    if ([129,130,137,143].includes(exitCode)) return null;
    if (exitCode === 0 && !this.quotaError && !this.genericQuotaError) return null;
    // Only a standalone, structured native diagnostic is authoritative. A
    // subsequent 401/403, challenge or explicit refusal always vetoes retry.
    const generation = /^(?:[IWEF]\d{4} [\d:.]+\s+\d+ machine_generate\.go:\d+\] Run: attempt \d+ failed \(|machine_generate\.go:\d+: )([A-Z_]+) \(code (\d+)\)/;
    const diagnostic = this.stderr.split(/\r?\n/).findLast(line => line.startsWith('AGY_ERROR:') || generation.test(line));
    if (diagnostic?.startsWith('AGY_ERROR:')) {
      let native;
      try { native = JSON.parse(diagnostic.slice('AGY_ERROR:'.length)); }
      catch { return null; }
      if ((native?.retryable != null && native.retryable !== true) || native?.status !== 'RESOURCE_EXHAUSTED' ||
          ![429,'429'].includes(native?.error_code)) return null;
      if (!this.terminal || this.genericQuotaError) return [...this.ids][0];
    }
    // Prior retry logs are subordinate to a final native result (e.g. 403).
    if (this.terminal && !this.quotaError) return null;
    const timeout = exitCode === 124 && /^acct: AGY retry timed out after \d+s\. Stopped the process tree \(exit 124\)\.\r?$/m.test(this.stderr);
    const native = diagnostic?.match(generation);
    if (native && (native[1] !== 'RESOURCE_EXHAUSTED' || native[2] !== '429')) return null;
    return (timeout || native || this.quotaError) ? [...this.ids][0] : null;
  }
}

async function pipeFrames(stream, attempt) {
  stream.setEncoding('utf8');
  let buffer = '';
  for await (const chunk of stream) {
    buffer += chunk;
    if (attempt.format === 'stream-json') {
      let end;
      while ((end = buffer.indexOf('\n')) >= 0) {
        await write(attempt.observe(buffer.slice(0, end + 1)));
        buffer = buffer.slice(end + 1);
      }
    }
    if (buffer.length > limit) {
      attempt.invalid = true;
      await write(buffer);
      buffer = '';
    }
  }
  if (buffer) await write(attempt.observe(buffer));
}

async function run(config, slot, args, retry) {
  const attempt = new Attempt(config.format, options(args).get('--conversation')?.toLowerCase());
  const budget = config.seconds ? ['--retry-timeout-secs', config.seconds] : [];
  const argv = [...config.prefix, 'run', 'agy', slot, '--no-job-bind', ...budget, '--', config.agy, ...args];
  const child = spawn(config.acct, argv, {
    windowsHide: true, env: config.env, stdio: [retry ? 'pipe' : 'inherit', 'pipe', 'pipe'],
  });
  const cancel = signal => { attempt.invalid = true; child.kill(signal); };
  process.once('SIGINT', cancel);
  process.once('SIGTERM', cancel);
  if (retry) {
    child.stdin.on('error', () => { attempt.invalid = true; });
    child.stdin.end(continuation);
  }
  child.stderr.setEncoding('utf8');
  child.stderr.on('data', text => {
    attempt.stderr = (attempt.stderr + text).slice(-65536);
    process.stderr.write(text);
  });
  try {
    const [[code]] = await Promise.all([once(child, 'close'), pipeFrames(child.stdout, attempt)]);
    return { code: code ?? 1, retryId: attempt.retryId(code), terminal: attempt.terminal };
  } finally {
    process.removeListener('SIGINT', cancel);
    process.removeListener('SIGTERM', cancel);
  }
}

async function handoff(config, id, lookup) {
  const args = [...config.prefix, '--json', 'jobs', 'handoff-agy', '--require-consumer',
    '--from', config.source, '--to', config.fallback, '--conversation', id];
  if (lookup) args.push('--resolve-only');
  const { stdout } = await promisify(execFile)(config.acct, args, {
    env: config.env, windowsHide: true, maxBuffer: 128 * 1024,
  });
  const { ok, data } = JSON.parse(stdout);
  if (!ok || data?.conversation_id !== id || data.action !== (lookup ? 'resolve' : 'copy') ||
      typeof data.slot !== 'string' || !uuid.test(data.slot) ||
      (lookup && typeof data.migrated !== 'boolean')) throw new Error('Unexpected handoff result');
  return data;
}

export async function bridge(args, config, invoke = run, move = handoff, flush = write) {
  const previous = config.fallback && config.id ? await move(config, config.id, true) : null;
  const result = await invoke(config, previous?.slot ?? config.source, args, false);
  if (!config.seconds || !config.fallback || previous?.migrated || !result.retryId) {
    await flush(result.terminal);
    return result.code;
  }
  let target;
  try {
    target = await move(config, result.retryId, false);
  } catch (error) {
    await flush(result.terminal);
    throw error;
  }
  const resumeArgs = config.id ? args : [...args, '--conversation', result.retryId];
  process.stderr.write('acct: continuing this AGY conversation in the selected consumer slot.\n');
  const resumed = await invoke(config, target.slot, resumeArgs, true);
  await flush(resumed.terminal);
  return resumed.code;
}

async function main(args) {
  if (args.length === 1 && args[0] === '--version') {
    const agy = process.env.ACCT_AGY_EXECUTABLE || (process.platform === 'win32' ? 'agy.exe' : 'agy');
    if (!/^agy(?:\.exe)?$/i.test(basename(agy))) return 2;
    const probe = spawn(agy, args, { windowsHide: true, stdio: ['ignore', 'inherit', 'inherit'] });
    return (await once(probe, 'close'))[0] ?? 1;
  }
  const config = configure(args, process.env);
  if (config.fallback && !config.seconds) {
    const { stdout } = await promisify(execFile)(config.acct, [...config.prefix, '--json', 'settings', 'agy-retry'], {
      env: config.env, windowsHide: true, timeout: 10000, maxBuffer: 65536,
    });
    const { ok, data } = JSON.parse(stdout);
    if (!ok || typeof data?.enabled !== 'boolean' || !Number.isInteger(data.timeout_secs) ||
        data.timeout_secs < 1 || data.timeout_secs > 86400) throw new Error('Invalid AGY retry setting');
    if (data.enabled) config.seconds = String(data.timeout_secs);
  }
  return bridge(args, config);
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then(code => { process.exitCode = code; }).catch(() => {
    // execFile errors can include command arguments, account names and stderr.
    process.stderr.write('acct: AGY bridge failed. Check slot settings, pending recovery and handoff conflicts.\n');
    process.exitCode = 3;
  });
}
