#!/usr/bin/env node
// Run the official MCP conformance suite through `keepgate run`, for both
// protocol eras and both legs, and compare the verdicts with a direct run.
//
//   node conformance/run.mjs --suite DIR --keepgate BIN [--out DIR] [--write-results]
//
// DIR is a checkout of github.com/modelcontextprotocol/conformance with
// `npm ci` done (which also builds dist/index.js). BIN is a keepgate binary.
//
// Each scenario runs in three arrangements:
//
//   direct    harness <─HTTP─> reference fixture
//   tunnel    harness <─HTTP─> front ══stdio══ back <─HTTP─> fixture
//   keepgate  harness <─HTTP─> front ══stdio══ keepgate run ══stdio══ back <─HTTP─> fixture
//
// `tunnel` shows that the HTTP<->stdio tunnel (bridge.mjs) is itself
// invisible to the suite. `keepgate` is the measurement.
//
// The run fails (exit 1) when:
//   * the tunnel alone changes any check of a scenario in scope, since the
//     measurement would then mean nothing;
//   * keepgate changes the status of any check, unless the change is listed
//     in expected.json with a reason;
//   * expected.json lists a change that no longer happens.

import { spawn } from 'node:child_process';
import {
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync
} from 'node:fs';
import net from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { isDeepStrictEqual } from 'node:util';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BRIDGE = path.join(HERE, 'bridge.mjs');
const REVISIONS = ['2025-11-25', '2026-07-28'];
const ARRANGEMENTS = ['direct', 'tunnel', 'keepgate'];

function parseArgs(argv) {
  const out = {};
  for (let i = 0; i < argv.length; i++) {
    const name = argv[i].replace(/^--/, '');
    if (name === 'write-results') out.writeResults = true;
    else out[name] = argv[++i];
  }
  return out;
}

const args = parseArgs(process.argv.slice(2));
if (!args.suite || !args.keepgate) {
  console.error(
    'usage: run.mjs --suite CONFORMANCE_CHECKOUT --keepgate KEEPGATE_BINARY [--out DIR] [--write-results]'
  );
  process.exit(2);
}
const SUITE = path.resolve(args.suite);
const KEEPGATE = path.resolve(args.keepgate);
const OUT = path.resolve(args.out ?? path.join(HERE, 'out'));
const CLI = path.join(SUITE, 'dist', 'index.js');
const TSX = path.join(SUITE, 'node_modules', '.bin', 'tsx');
const SERVER_FIXTURE = path.join(
  SUITE,
  'examples/servers/typescript/everything-server.ts'
);
const CLIENT_FIXTURE = path.join(
  SUITE,
  'examples/clients/typescript/everything-client.ts'
);
for (const needed of [CLI, TSX, SERVER_FIXTURE, CLIENT_FIXTURE, KEEPGATE]) {
  if (!existsSync(needed)) {
    console.error(`run.mjs: ${needed} does not exist`);
    process.exit(2);
  }
}
const expected = JSON.parse(
  readFileSync(path.join(HERE, 'expected.json'), 'utf8')
);

const background = [];
function start(command, commandArgs, options = {}) {
  const child = spawn(command, commandArgs, {
    stdio: ['ignore', 'ignore', 'inherit'],
    ...options
  });
  background.push(child);
  return child;
}
function stopAll() {
  for (const child of background) child.kill();
}
process.on('exit', stopAll);
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.on(signal, () => process.exit(1));
}

function freePort() {
  return new Promise((resolve) => {
    const server = net.createServer();
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      server.close(() => resolve(port));
    });
  });
}

async function waitForPort(port) {
  for (let attempt = 0; attempt < 150; attempt++) {
    const open = await new Promise((resolve) => {
      const socket = net.connect(port, 'localhost');
      socket.on('connect', () => (socket.destroy(), resolve(true)));
      socket.on('error', () => resolve(false));
    });
    if (open) return;
    await new Promise((resolve) => setTimeout(resolve, 200));
  }
  throw new Error(`nothing is listening on port ${port}`);
}

/** Run the conformance CLI and keep everything it printed. */
function conformance(cliArgs, logFile, env = {}) {
  return new Promise((resolve) => {
    const child = spawn(process.execPath, [CLI, ...cliArgs], {
      cwd: SUITE,
      env: { ...process.env, ...env },
      stdio: ['ignore', 'pipe', 'pipe']
    });
    let output = '';
    child.stdout.on('data', (chunk) => (output += chunk));
    child.stderr.on('data', (chunk) => (output += chunk));
    child.on('close', (code) => {
      writeFileSync(logFile, output);
      resolve({ code, output });
    });
  });
}

/** Read every checks.json under `dir` into scenario -> checks. */
function readChecks(dir) {
  const scenarios = new Map();
  const walk = (current) => {
    for (const entry of readdirSync(current, { withFileTypes: true })) {
      const full = path.join(current, entry.name);
      if (entry.isDirectory()) walk(full);
      else if (entry.name === 'checks.json') {
        const name = path
          .relative(dir, current)
          .split(path.sep)
          .join('/')
          .replace(/-\d{4}-\d\d-\d\dT\d\d-\d\d-\d\d-\d+Z$/, '')
          .replace(/^server-/, '');
        scenarios.set(name, JSON.parse(readFileSync(full, 'utf8')));
      }
    }
  };
  if (existsSync(dir)) walk(dir);
  return scenarios;
}

/** The part of a check that should not depend on when or where it ran. */
function stable(value, key) {
  if (Array.isArray(value)) return value.map((inner) => stable(inner));
  if (typeof value === 'object' && value !== null) {
    return Object.fromEntries(
      Object.entries(value)
        .filter(([name]) => name !== 'timestamp' && name !== 'date')
        .map(([name, inner]) => [name, stable(inner, name)])
    );
  }
  if (typeof value === 'string') {
    return value
      .replace(/(localhost|127\.0\.0\.1):\d+/g, '$1:PORT')
      .replace(/\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?Z/g, 'TIME')
      .replace(
        /[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/gi,
        'UUID'
      )
      .replace(/(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])/g, 'DIGEST')
      .replace(/(?<!\d)1[6-9]\d{11}(?!\d)/g, 'MILLIS');
  }
  if (typeof value === 'number' && key !== undefined && /^1[6-9]\d{11}$/.test(String(value))) {
    return 'MILLIS';
  }
  return value;
}

/** Where two JSON values differ, as JSON Pointer-like paths. */
function differences(before, after, at = '') {
  if (isDeepStrictEqual(before, after)) return [];
  const show = (value) => {
    const text = JSON.stringify(value);
    return text === undefined ? 'absent' : text.length > 120 ? `${text.slice(0, 117)}...` : text;
  };
  const both = (test) => test(before) && test(after);
  if (both(Array.isArray) && before.length === after.length) {
    return before.flatMap((inner, index) => differences(inner, after[index], `${at}/${index}`));
  }
  const plain = (v) => typeof v === 'object' && v !== null && !Array.isArray(v);
  if (both(plain)) {
    return [...new Set([...Object.keys(before), ...Object.keys(after)])]
      .sort()
      .flatMap((name) => differences(before[name], after[name], `${at}/${name}`));
  }
  // A typed proxy writes the members of an object in its own order. Inside a
  // string (an echoed argument, a raw event) that shows up as a different
  // string made of the same characters.
  const letters = (text) => [...text].sort().join('');
  if (both((v) => typeof v === 'string') && letters(before) === letters(after)) {
    return [`${at || '/'}: JSON members in a different order`];
  }
  return [`${at || '/'}: ${show(before)} -> ${show(after)}`];
}

function statuses(checks) {
  return checks.map((check) => `${check.id}=${check.status}`);
}

function tally(checks) {
  const count = (status) => checks.filter((c) => c.status === status).length;
  return { passed: count('SUCCESS'), failed: count('FAILURE') };
}

/** Scenarios a stdio gateway has no part in. */
function outOfScope(leg, scenario) {
  // OAuth between an HTTP client and HTTP servers, bound to the server's
  // origin. The tunnel changes the origin, and none of the exchange is MCP.
  return leg === 'client' && scenario.startsWith('auth/');
}

mkdirSync(OUT, { recursive: true });

// The fixture server, and a tunnel to it with and without keepgate.
const serverPort = await freePort();
start(TSX, [SERVER_FIXTURE], {
  cwd: SUITE,
  env: { ...process.env, PORT: String(serverPort) },
  stdio: 'ignore'
});
await waitForPort(serverPort);
const upstream = `http://localhost:${serverPort}`;
const tunnelPort = await freePort();
start(process.execPath, [
  BRIDGE, 'front', '--listen', String(tunnelPort), '--upstream', upstream
]);
const keepgatePort = await freePort();
const proxy = [KEEPGATE, 'run', '--'];
start(process.execPath, [
  BRIDGE, 'front', '--listen', String(keepgatePort), '--upstream', upstream,
  '--', ...proxy
]);
await waitForPort(tunnelPort);
await waitForPort(keepgatePort);

const serverUrls = {
  direct: `${upstream}/mcp`,
  tunnel: `http://localhost:${tunnelPort}/mcp`,
  keepgate: `http://localhost:${keepgatePort}/mcp`
};
const clientCommands = {
  direct: { command: `${TSX} ${CLIENT_FIXTURE}`, env: {} },
  tunnel: {
    command: `${process.execPath} ${BRIDGE} wrap ${TSX} ${CLIENT_FIXTURE}`,
    env: { BRIDGE_VIA: '' }
  },
  keepgate: {
    command: `${process.execPath} ${BRIDGE} wrap ${TSX} ${CLIENT_FIXTURE}`,
    env: { BRIDGE_VIA: proxy.join(' ') }
  }
};

const results = []; // one row per (revision, leg, scenario)
for (const revision of REVISIONS) {
  for (const leg of ['server', 'client']) {
    const runs = {};
    for (const arrangement of ARRANGEMENTS) {
      const dir = path.join(OUT, revision, leg, arrangement);
      rmSync(dir, { recursive: true, force: true });
      mkdirSync(dir, { recursive: true });
      const common = ['--requirements', revision, '-o', dir];
      process.stderr.write(`${revision} ${leg} ${arrangement} ... `);
      const started = Date.now();
      if (leg === 'server') {
        await conformance(
          ['server', '--url', serverUrls[arrangement], ...common],
          path.join(dir, 'run.log')
        );
      } else {
        const { command, env } = clientCommands[arrangement];
        await conformance(
          ['client', '--command', command, ...common],
          path.join(dir, 'run.log'),
          env
        );
      }
      runs[arrangement] = readChecks(dir);
      process.stderr.write(
        `${runs[arrangement].size} scenarios, ${Math.round((Date.now() - started) / 1000)}s\n`
      );
    }
    for (const [scenario, direct] of runs.direct) {
      results.push({
        revision,
        leg,
        scenario,
        direct,
        tunnel: runs.tunnel.get(scenario) ?? [],
        keepgate: runs.keepgate.get(scenario) ?? []
      });
    }
  }
}
stopAll();

// ─────────────────────────── compare ───────────────────────────

const problems = [];
const seenExpected = new Set();
const rows = [];
for (const result of results) {
  const { revision, leg, scenario, direct, tunnel, keepgate } = result;
  const key = `${revision}/${leg}/${scenario}`;
  const row = {
    revision,
    leg,
    scenario,
    direct: tally(direct),
    tunnel: tally(tunnel),
    keepgate: tally(keepgate),
    note: ''
  };
  rows.push(row);
  if (outOfScope(leg, scenario)) {
    row.scope = 'out';
    continue;
  }
  row.scope = 'in';

  if (!isDeepStrictEqual(statuses(direct), statuses(tunnel))) {
    problems.push(`${key}: the tunnel alone changes the checks, so this scenario cannot be measured`);
    row.note = 'TUNNEL DIFFERS';
    continue;
  }

  const want = expected.differences.find(
    (d) => d.revision === revision && d.leg === leg && d.scenario === scenario
  );
  const changed = [];
  const byId = (checks) => new Map(checks.map((c, i) => [`${c.id}#${i}`, c]));
  const directById = byId(direct);
  const keepgateById = byId(keepgate);
  for (const id of new Set([...directById.keys(), ...keepgateById.keys()])) {
    const before = directById.get(id)?.status ?? 'absent';
    const after = keepgateById.get(id)?.status ?? 'absent';
    if (before !== after) changed.push(`${id.replace(/#\d+$/, '')}: ${before} -> ${after}`);
  }
  if (changed.length) {
    row.changed = changed;
    if (want && isDeepStrictEqual([...want.checks].sort(), [...changed].sort())) {
      seenExpected.add(want);
      row.note = 'differs (expected)';
    } else {
      problems.push(`${key}: keepgate changes the checks:\n    ${changed.join('\n    ')}`);
      row.note = 'DIFFERS';
    }
  } else if (want) {
    // Listed, but nothing changed: reported below as stale.
  }

  // Beyond pass and fail: do the checks record the same observed data? The
  // comparison is with the tunnel-only run, so that only the proxy differs.
  row.detailChanges = [];
  tunnel.forEach((check, index) => {
    for (const change of differences(
      stable(check.details),
      stable(keepgate[index]?.details)
    )) {
      row.detailChanges.push(`${check.id} ${change}`);
    }
  });
  row.details = row.detailChanges.length ? 'differ' : 'same';
}
for (const want of expected.differences) {
  if (!seenExpected.has(want)) {
    problems.push(
      `expected.json lists a difference that did not happen: ${want.revision}/${want.leg}/${want.scenario}`
    );
  }
}

// ─────────────────────────── report ───────────────────────────

const cell = ({ passed, failed }) =>
  `${failed === 0 ? 'pass' : 'FAIL'} ${passed}/${passed + failed}`;
let report = '';
for (const revision of REVISIONS) {
  for (const leg of ['server', 'client']) {
    const inScope = rows.filter(
      (r) => r.revision === revision && r.leg === leg && r.scope === 'in'
    );
    const out = rows.filter(
      (r) => r.revision === revision && r.leg === leg && r.scope === 'out'
    );
    const same = inScope.filter((r) => !r.changed && !r.note).length;
    report += `\n### ${revision}, ${leg} scenarios\n\n`;
    report += `${same} of ${inScope.length} scenarios have identical checks direct and through keepgate.`;
    if (out.length) {
      report += ` ${out.length} authorization scenarios are out of scope (see above).`;
    }
    report += '\n\n| Scenario | Direct | Tunnel only | Through keepgate | Check details | |\n|---|---|---|---|---|---|\n';
    for (const r of inScope) {
      report += `| \`${r.scenario}\` | ${cell(r.direct)} | ${cell(r.tunnel)} | ${cell(r.keepgate)} | ${r.details ?? ''} | ${r.note} |\n`;
    }
  }
}
const changedRows = rows.filter((r) => r.changed);
if (changedRows.length) {
  report += '\n### Checks keepgate changes\n\n';
  for (const r of changedRows) {
    report += `- \`${r.revision}\` ${r.leg} \`${r.scenario}\`: ${r.changed.map((c) => `\`${c}\``).join('; ')}\n`;
  }
}

const detailRows = rows.filter((r) => r.detailChanges?.length);
if (detailRows.length) {
  report += '\n### Data keepgate changes inside checks\n\n';
  report += 'Differences in what the checks recorded, tunnel only against through keepgate, after removing values that change on every run (ports, times, random ids).\n\n';
  for (const r of detailRows) {
    report += `- \`${r.revision}\` ${r.leg} \`${r.scenario}\`\n`;
    for (const change of [...new Set(r.detailChanges)]) {
      report += `  - \`${change.replaceAll('`', "'")}\`\n`;
    }
  }
}

writeFileSync(path.join(OUT, 'results.json'), JSON.stringify(rows, null, 2));
writeFileSync(path.join(OUT, 'results.md'), report);
if (args.writeResults) {
  const file = path.join(HERE, 'README.md');
  const text = readFileSync(file, 'utf8');
  const begin = '<!-- results:begin -->';
  const end = '<!-- results:end -->';
  const updated =
    text.slice(0, text.indexOf(begin) + begin.length) +
    '\n' +
    report +
    '\n' +
    text.slice(text.indexOf(end));
  writeFileSync(file, updated);
}
console.log(report);

if (problems.length) {
  console.error(`\nconformance through keepgate: ${problems.length} problem(s)\n`);
  for (const problem of problems) console.error(`  - ${problem}`);
  process.exit(1);
}
console.error('\nconformance through keepgate: no unexpected differences');
