import { execFile, type ChildProcess } from 'node:child_process';
import { dirname, basename, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { one, run } from '../db/index.js';
import { audit } from '../db/audit.js';
import { ingestReport } from '../reporting/ingest-report.js';

const here = dirname(fileURLToPath(import.meta.url));
const coreDir = resolve(here, '../../core');
const timeoutMs = 30 * 60 * 1000;
const processes = new Map<string, ChildProcess>();
const processTimeouts = new Map<string, NodeJS.Timeout>();

export function activeEngineRunCount(): number {
  return processes.size;
}

function engineCommand(): string {
  if (process.env.PENFLOW_PYTHON) return process.env.PENFLOW_PYTHON;
  return resolve(coreDir, process.platform === 'win32' ? '.venv/Scripts/python.exe' : '.venv/bin/python');
}

function reportFolderFromOutput(stdout: string, stderr: string): string | null {
  const match = `${stdout}\n${stderr}`.match(/\[\*\] report (?:saved|data):\s+([^\r\n]+)/);
  if (!match?.[1]) return null;
  const reportPath = match[1].trim();
  return basename(dirname(reportPath));
}

export function startEngineRun(input: {
  runId: string;
  targetUrl: string;
  only: string[];
  noAi: boolean;
  refreshAi: boolean;
  dryRun: boolean;
  model: string;
}): void {
  if (process.env.NODE_ENV === 'test') return;

  const serviceToken = process.env.PENFLOW_SERVICE_TOKEN;
  if (!serviceToken) {
    void run("UPDATE runs SET status = 'failed', finished_at = NOW(), stage = 'verify' WHERE id = $1", [input.runId]);
    return;
  }

  const args = [resolve(coreDir, 'main.py'), '--target', input.targetUrl, '--run-id', input.runId];
  if (input.only.length) args.push('--only', input.only.join(','));
  if (input.noAi) args.push('--no-ai');
  if (input.refreshAi) args.push('--refresh-ai');
  if (input.dryRun) args.push('--dry-run');

  let stdout = '';
  let stderr = '';
  let processError: Error | null = null;
  const child = execFile(engineCommand(), args, {
    cwd: coreDir,
    env: {
      ...process.env,
      PENFLOW_RUN_ID: input.runId,
      PENFLOW_API_URL: process.env.PENFLOW_API_URL ?? 'http://127.0.0.1:4000/api',
      PENFLOW_SERVICE_TOKEN: serviceToken,
      PENFLOW_LLM_MODEL: input.model,
    },
    windowsHide: true,
    maxBuffer: 1024 * 1024,
  }, (caught, childStdout, childStderr) => {
    stdout = childStdout;
    stderr = childStderr;
    if (caught) processError = caught;
  });

  processes.set(input.runId, child);
  const timeout = setTimeout(() => {
    void (async () => {
      const current = await one<{ status: string; owner_id: string }>('SELECT status, owner_id FROM runs WHERE id = $1', [input.runId]);
      if (!current || ['cancelled', 'complete', 'failed', 'stopped'].includes(current.status)) return;
      killProcessTree(child);
      processes.delete(input.runId);
      await run("UPDATE runs SET status = 'failed', finished_at = NOW() WHERE id = $1 AND status = 'running'", [input.runId]);
      await audit(current.owner_id, 'system', 'run_timed_out', input.runId, 'Engine timeout reached.', false, input.runId);
    })();
  }, timeoutMs);
  processTimeouts.set(input.runId, timeout);
  void run("UPDATE runs SET status = 'running', stage = 'recon', started_at = NOW() WHERE id = $1", [input.runId]);

  child.stdout?.on('data', (chunk: Buffer) => { stdout += chunk.toString(); });
  child.stderr?.on('data', (chunk: Buffer) => { stderr += chunk.toString(); });

  child.once('close', (code, signal) => {
    processes.delete(input.runId);
    const timeout = processTimeouts.get(input.runId);
    if (timeout) clearTimeout(timeout);
    processTimeouts.delete(input.runId);
    void (async () => {
      const current = await one<{ status: string; owner_id: string }>('SELECT status, owner_id FROM runs WHERE id = $1', [input.runId]);
      if (!current || ['cancelled', 'complete', 'failed', 'stopped'].includes(current.status)) return;

      const timedOut = signal === 'SIGTERM';
      if (processError || code !== 0) {
        await run("UPDATE runs SET status = 'failed', finished_at = NOW() WHERE id = $1 AND status = 'running'", [input.runId]);
        await audit(current.owner_id, 'system', timedOut ? 'run_timed_out' : 'run_failed', input.runId, timedOut ? 'Engine timeout reached.' : 'Engine process exited unsuccessfully.', false, input.runId);
      } else {
        await run("UPDATE runs SET status = 'complete', finished_at = NOW(), stage = 'verify' WHERE id = $1 AND status = 'running'", [input.runId]);
        const folder = reportFolderFromOutput(stdout, stderr);
        if (folder) {
          await ingestReport(input.runId, folder).catch(() => undefined);
        }
        await audit(current.owner_id, 'system', 'run_complete', input.runId, 'Engine process completed.', false, input.runId);
      }
    })();
  });

  child.once('error', (caught) => {
    processError = caught instanceof Error ? caught : new Error('Engine process failed.');
  });
}

export function cancelEngineRun(runId: string): boolean {
  const child = processes.get(runId);
  if (!child) return false;
  processes.delete(runId);
  const timeout = processTimeouts.get(runId);
  if (timeout) clearTimeout(timeout);
  processTimeouts.delete(runId);
  killProcessTree(child);
  return true;
}

function killProcessTree(child: ChildProcess): void {
  if (!child.pid) {
    child.kill();
    return;
  }
  if (process.platform === 'win32') {
    execFile('taskkill', ['/PID', String(child.pid), '/T', '/F'], {
      windowsHide: true,
      timeout: 10_000,
    }, () => undefined);
    return;
  }
  child.kill('SIGKILL');
}
