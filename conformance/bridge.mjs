#!/usr/bin/env node
// An HTTP <-> stdio tunnel for running the MCP conformance suite through a
// stdio proxy.
//
// The official conformance suite speaks Streamable HTTP only: it tests a
// server at a URL, and it gives a client under test a URL to connect to.
// `keepgate run` wraps a stdio server. This tunnel joins the two:
//
//   HTTP peer ──HTTP──▶ front ══stdio══▶ [proxy under test] ══stdio══▶ back ──HTTP──▶ HTTP peer
//                         └────────────── side channel ───────────────────┘
//
// * Every JSON-RPC message, in both directions, travels over stdio, through
//   the proxy under test, one message per line, exactly as an MCP stdio
//   client and server would exchange it. `back` sends upstream the bytes it
//   read from the proxy; `front` answers with the bytes the proxy wrote.
// * Everything HTTP adds around a message (method, path, request and response
//   headers, status, whether the answer is JSON or an event stream, event
//   ids, stream ends, aborts) travels over a side channel between `front`
//   and `back`, because a stdio proxy never sees any of it.
// * An HTTP exchange that carries no JSON-RPC message at all (a GET, a DELETE,
//   an OAuth error document) goes over the side channel whole. Anything that
//   attempts to be a JSON-RPC message, malformed or not, goes through the
//   proxy.
//
// With no proxy in the middle (`front` runs `back` directly) the tunnel is
// meant to be invisible; the runner checks that by comparing a tunnelled run
// with a direct one. With the proxy in the middle, any change in the suite's
// verdicts is the proxy's doing.
//
// Modes:
//   bridge.mjs front --listen PORT --upstream ORIGIN [-- PROXY COMMAND...]
//   bridge.mjs wrap CLIENT COMMAND... URL     (proxy command from $BRIDGE_VIA)
//   bridge.mjs back --upstream ORIGIN --side PORT --token TOKEN   (internal)
//
// No dependencies beyond Node 20.

import { spawn } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { appendFileSync } from 'node:fs';
import http from 'node:http';
import net from 'node:net';
import { fileURLToPath } from 'node:url';

const SELF = fileURLToPath(import.meta.url);
const LOG_FILE = process.env.BRIDGE_LOG;

function log(role, ...parts) {
  if (!LOG_FILE) return;
  const text = parts
    .map((part) => (typeof part === 'string' ? part : JSON.stringify(part)))
    .join(' ');
  appendFileSync(LOG_FILE, `${new Date().toISOString()} ${role} ${text}\n`);
}

/** Problems that mean the proxy under test dropped, added or re-addressed a
 * message. They go to stderr whatever the log setting. */
function anomaly(role, text) {
  process.stderr.write(`bridge ${role}: ${text}\n`);
  log(role, 'ANOMALY', text);
}

// Headers that describe one hop, not the message.
const HOP_HEADERS = new Set([
  'connection',
  'keep-alive',
  'transfer-encoding',
  'content-length',
  'accept-encoding',
  'content-encoding',
  'upgrade',
  'proxy-connection',
  'te',
  'trailer'
]);

function headerPairs(rawHeaders) {
  const pairs = [];
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (!HOP_HEADERS.has(rawHeaders[i].toLowerCase())) {
      pairs.push([rawHeaders[i], rawHeaders[i + 1]]);
    }
  }
  return pairs;
}

function isObject(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/** Parse `text` as an attempt at a JSON-RPC message: a JSON object with any
 * of the members that make one, well-formed or not. Other JSON documents
 * that HTTP servers send (an OAuth error, a metadata document) are not MCP
 * traffic and would never be written to a stdio connection. */
function parseObject(text) {
  let value;
  try {
    value = JSON.parse(text);
  } catch {
    return undefined;
  }
  if (!isObject(value)) return undefined;
  const attempt =
    'jsonrpc' in value ||
    'method' in value ||
    'id' in value ||
    'result' in value ||
    isObject(value.error);
  return attempt ? value : undefined;
}

/** What identifies a message on both sides of the proxy: its id, its method
 * and whether it is a result or an error. A typed proxy may re-spell a
 * message, but it must not change these. */
function signature(message) {
  const kind = 'result' in message ? 'r' : 'error' in message ? 'e' : '';
  return `${JSON.stringify(message.id ?? null)}|${message.method ?? ''}|${kind}`;
}

/** One line of text for stdio. JSON never needs a raw newline. */
function asLine(text, message) {
  return /[\r\n]/.test(text) ? JSON.stringify(message) : text;
}

/** Split a stream into lines. */
function onLines(stream, handle) {
  let buffered = '';
  stream.setEncoding('utf8');
  stream.on('data', (chunk) => {
    buffered += chunk;
    let newline;
    while ((newline = buffered.indexOf('\n')) >= 0) {
      const line = buffered.slice(0, newline).replace(/\r$/, '');
      buffered = buffered.slice(newline + 1);
      if (line) handle(line);
    }
  });
}

/**
 * Pairs what one end announced over the side channel with what actually came
 * out of the proxy. Both arrive in order, so the k-th announcement belongs to
 * the k-th line unless the proxy dropped or added a message; signatures tell
 * those cases apart.
 */
class Pairer {
  constructor(role, onExtra, { expectMs = 15000, lineMs = 3000 } = {}) {
    this.role = role;
    this.onExtra = onExtra;
    this.expectMs = expectMs;
    this.lineMs = lineMs;
    this.expects = [];
    this.lines = [];
  }

  /** Resolves with the line, or with null if the proxy never delivered it. */
  expect(sig) {
    return new Promise((resolve) => {
      const entry = { sig, resolve };
      entry.timer = setTimeout(() => {
        const index = this.expects.indexOf(entry);
        if (index < 0) return;
        this.expects.splice(index, 1);
        anomaly(this.role, `a message was not delivered by the proxy: ${sig}`);
        resolve(null);
        this.match();
      }, this.expectMs);
      entry.timer.unref();
      this.expects.push(entry);
      this.match();
    });
  }

  line(text, message) {
    const entry = { sig: signature(message), text, message };
    entry.timer = setTimeout(() => {
      const index = this.lines.indexOf(entry);
      if (index < 0) return;
      this.lines.splice(index, 1);
      this.onExtra(entry);
      this.match();
    }, this.lineMs);
    entry.timer.unref();
    this.lines.push(entry);
    this.match();
  }

  match() {
    while (this.expects.length && this.lines.length) {
      if (this.expects[0].sig === this.lines[0].sig) {
        const expected = this.expects.shift();
        const line = this.lines.shift();
        clearTimeout(expected.timer);
        clearTimeout(line.timer);
        expected.resolve(line);
        continue;
      }
      const skipExpects = this.expects.findIndex(
        (e) => e.sig === this.lines[0].sig
      );
      const skipLines = this.lines.findIndex(
        (l) => l.sig === this.expects[0].sig
      );
      if (skipExpects > 0 && (skipLines < 0 || skipExpects <= skipLines)) {
        for (const dropped of this.expects.splice(0, skipExpects)) {
          clearTimeout(dropped.timer);
          anomaly(
            this.role,
            `a message was not delivered by the proxy: ${dropped.sig}`
          );
          dropped.resolve(null);
        }
      } else if (skipLines > 0) {
        for (const extra of this.lines.splice(0, skipLines)) {
          clearTimeout(extra.timer);
          this.onExtra(extra);
        }
      } else {
        // Cannot tell yet which side is out of step; more input or a timer
        // will settle it.
        break;
      }
    }
  }
}

// ───────────────────────────── front ─────────────────────────────

/**
 * Start the HTTP side of the tunnel. `via` is the proxy command to put
 * between the two halves (empty for none). Returns the listening server.
 */
async function startFront({ listen, upstream, via }) {
  const upstreamUrl = new URL(upstream);
  const sessions = new Map(); // Mcp-Session-Id -> child
  const children = new Set();
  const byToken = new Map();
  let shared;
  let exchangeCount = 0;

  // The side channel: each `back` connects here and says which child it is.
  const sideServer = net.createServer((socket) => {
    let child;
    onLines(socket, (line) => {
      const message = JSON.parse(line);
      if (message.t === 'hello') {
        child = byToken.get(message.token);
        if (!child) return socket.destroy();
        child.side = socket;
        for (const queued of child.sideQueue.splice(0)) socket.write(queued);
        return;
      }
      if (child) child.onSide(message);
    });
    socket.on('error', () => {});
  });
  await new Promise((resolve) => sideServer.listen(0, '127.0.0.1', resolve));
  const sidePort = sideServer.address().port;

  function spawnChild(label) {
    const token = randomUUID();
    const command = [
      ...via,
      process.execPath,
      SELF,
      'back',
      '--upstream',
      upstreamUrl.origin,
      '--side',
      String(sidePort),
      '--token',
      token
    ];
    log('front', 'spawn', label, command.join(' '));
    const proc = spawn(command[0], command.slice(1), {
      stdio: ['pipe', 'pipe', 'inherit']
    });
    const child = {
      label,
      proc,
      alive: true,
      side: undefined,
      sideQueue: [],
      exchanges: new Map(),
      inflight: new Set(),
      sendSide(message) {
        const line = JSON.stringify(message) + '\n';
        if (this.side) this.side.write(line);
        else this.sideQueue.push(line);
      }
    };
    child.pair = new Pairer(`front[${label}]`, (extra) =>
      deliverExtra(child, extra)
    );
    child.onSide = (message) => onSide(child, message);
    byToken.set(token, child);
    children.add(child);
    onLines(proc.stdout, (line) => {
      const message = parseObject(line);
      log('front', `[${label}] <stdout`, line);
      if (!message) {
        return anomaly('front', `the proxy wrote a line that is not a JSON object: ${line.slice(0, 200)}`);
      }
      child.pair.line(line, message);
    });
    proc.stdin.on('error', () => {});
    proc.on('exit', (code, signal) => {
      log('front', `[${label}] exited`, String(code ?? signal));
      child.alive = false;
      children.delete(child);
      byToken.delete(token);
      if (shared === child) shared = undefined;
      for (const [id, owner] of sessions) {
        if (owner === child) sessions.delete(id);
      }
      for (const exchange of child.exchanges.values()) {
        fail(exchange, 'the proxy under test exited before answering');
      }
    });
    return child;
  }

  function fail(exchange, reason) {
    if (exchange.ended) return;
    exchange.ended = true;
    exchange.child.exchanges.delete(exchange.x);
    if (exchange.rpcId !== undefined) exchange.child.inflight.delete(exchange.rpcKey);
    const { res } = exchange;
    if (res.headersSent) return res.end();
    res.writeHead(502, { 'content-type': 'application/json' });
    res.end(JSON.stringify({ bridge: reason }));
  }

  function finish(exchange) {
    if (exchange.ended) return;
    exchange.ended = true;
    exchange.child.exchanges.delete(exchange.x);
    if (exchange.rpcId !== undefined) exchange.child.inflight.delete(exchange.rpcKey);
    if (!exchange.res.headersSent) writeHead(exchange);
    exchange.res.end();
    if (exchange.closeChildAfter) {
      setTimeout(() => exchange.child.proc.stdin.end(), 200).unref();
    }
  }

  function writeHead(exchange, extra = {}) {
    const headers = {};
    for (const [name, value] of exchange.headers ?? []) {
      const key = name.toLowerCase();
      headers[key] = key in headers ? [].concat(headers[key], value) : value;
    }
    exchange.res.writeHead(exchange.status ?? 200, { ...headers, ...extra });
  }

  function writeEvent(exchange, fields, data) {
    let text = '';
    if (fields.event !== undefined) text += `event: ${fields.event}\n`;
    if (fields.id !== undefined) text += `id: ${fields.id}\n`;
    if (fields.retry !== undefined) text += `retry: ${fields.retry}\n`;
    if (data !== undefined) {
      for (const line of data.split('\n')) text += `data: ${line}\n`;
    }
    exchange.res.write(text + '\n');
  }

  /** A message from `back` about one exchange. Steps for the same exchange
   * run in the order they were sent. */
  function onSide(child, message) {
    log('front', `[${child.label}] <side`, message);
    const exchange = child.exchanges.get(message.x);
    // The announcement must be consumed even if the HTTP peer has gone.
    const line = message.via ? child.pair.expect(message.sig) : undefined;
    if (!exchange || exchange.ended) return;
    exchange.chain = exchange.chain.then(async () => {
      if (exchange.ended) return;
      switch (message.t) {
        case 'head': {
          exchange.status = message.status;
          exchange.headers = message.headers;
          for (const [name, value] of message.headers) {
            const key = name.toLowerCase();
            if (key === 'mcp-session-id' && !sessions.has(value)) {
              sessions.set(value, child);
              child.dedicated = true;
            }
            if (key === 'content-type' && value.includes('text/event-stream')) {
              exchange.sse = true;
            }
          }
          if (exchange.sse) {
            writeHead(exchange);
            exchange.res.flushHeaders();
          }
          break;
        }
        case 'event': {
          if (!message.via) return writeEvent(exchange, message.fields, message.data);
          const got = await line;
          if (got) writeEvent(exchange, message.fields, got.text);
          break;
        }
        case 'chunk': {
          const got = await line;
          if (!got) break;
          if (!exchange.res.headersSent) writeHead(exchange);
          exchange.res.write(got.text + '\n');
          break;
        }
        case 'body': {
          let raw;
          if (message.via) {
            const got = await line;
            if (!got) return fail(exchange, 'the proxy under test did not deliver the response');
            raw = Buffer.from(got.text, 'utf8');
          } else {
            raw = Buffer.from(message.body, 'base64');
          }
          if (!exchange.res.headersSent) {
            writeHead(exchange, { 'content-length': raw.length });
          }
          exchange.res.write(raw);
          break;
        }
        case 'end':
          return finish(exchange);
        case 'gone':
          return fail(exchange, 'the proxy under test did not forward the message');
        case 'error':
          return fail(exchange, `upstream request failed: ${message.message}`);
      }
    });
  }

  /** A line the proxy wrote that `back` never sent: the proxy's own answer. */
  function deliverExtra(child, extra) {
    const { message, text } = extra;
    const key = JSON.stringify(message.id ?? null);
    const exchange = [...child.exchanges.values()].find(
      (e) => !e.ended && e.rpcKey === key && ('result' in message || 'error' in message)
    );
    if (!exchange) {
      return anomaly('front', `the proxy wrote a message nobody sent it, and no request is waiting for it: ${text.slice(0, 300)}`);
    }
    anomaly('front', `the proxy answered request ${key} itself: ${text.slice(0, 300)}`);
    exchange.chain = exchange.chain.then(() => {
      if (exchange.ended) return;
      if (exchange.sse && exchange.res.headersSent) {
        writeEvent(exchange, {}, text);
      } else {
        const raw = Buffer.from(text, 'utf8');
        exchange.res.writeHead(200, {
          'content-type': 'application/json',
          'content-length': raw.length
        });
        exchange.res.write(raw);
      }
      finish(exchange);
    });
  }

  const server = http.createServer((req, res) => {
    const chunks = [];
    req.on('data', (chunk) => chunks.push(chunk));
    req.on('end', () => {
      const body = Buffer.concat(chunks);
      const text = body.toString('utf8');
      const message =
        req.method === 'POST' && body.length ? parseObject(text) : undefined;
      const rpcKey =
        message && 'method' in message && 'id' in message
          ? JSON.stringify(message.id)
          : undefined;

      // One stdio connection per legacy session, as a real stdio client
      // would have; one shared connection for everything sessionless.
      const sessionId = req.headers['mcp-session-id'];
      let child;
      let ephemeral = false;
      if (sessionId && sessions.has(sessionId)) {
        child = sessions.get(sessionId);
      } else if (message?.method === 'initialize' && !sessionId) {
        child = spawnChild(`session-${++exchangeCount}`);
      } else {
        if (!shared || !shared.alive) shared = spawnChild('shared');
        child = shared;
        // Two requests with one id cannot share a stdio connection.
        if (rpcKey !== undefined && child.inflight.has(rpcKey)) {
          child = spawnChild(`dup-${++exchangeCount}`);
          ephemeral = true;
        }
      }

      const x = ++exchangeCount;
      const exchange = {
        x,
        res,
        child,
        rpcId: rpcKey === undefined ? undefined : message.id,
        rpcKey,
        chain: Promise.resolve(),
        ended: false,
        sse: false,
        closeChildAfter:
          ephemeral || (req.method === 'DELETE' && child !== shared)
      };
      child.exchanges.set(x, exchange);
      if (rpcKey !== undefined) child.inflight.add(rpcKey);

      // Requests addressed to the tunnel are re-addressed to the upstream;
      // any other Host (a rebinding test, say) is passed on as it came.
      const own = new Set([
        `localhost:${server.address().port}`,
        `127.0.0.1:${server.address().port}`
      ]);
      const headers = headerPairs(req.rawHeaders).map(([name, value]) =>
        name.toLowerCase() === 'host' && own.has(value)
          ? [name, upstreamUrl.host]
          : [name, value]
      );

      const head = { t: 'req', x, method: req.method, path: req.url, headers };
      if (message) {
        child.sendSide({ ...head, via: true, sig: signature(message) });
        const line = asLine(text, message);
        log('front', `[${child.label}] >stdin`, line);
        child.proc.stdin.write(line + '\n');
      } else {
        child.sendSide({ ...head, via: false, body: body.toString('base64') });
      }

      res.on('close', () => {
        if (exchange.ended) return;
        exchange.ended = true;
        child.exchanges.delete(x);
        if (rpcKey !== undefined) child.inflight.delete(rpcKey);
        child.sendSide({ t: 'abort', x });
        if (exchange.closeChildAfter) child.proc.stdin.end();
      });
    });
  });
  server.keepAliveTimeout = 1000;
  await new Promise((resolve) => server.listen(listen, '127.0.0.1', resolve));

  server.shutdown = () => {
    for (const child of children) child.proc.kill();
    sideServer.close();
    server.close();
    server.closeAllConnections();
  };
  return server;
}

// ───────────────────────────── back ─────────────────────────────

function runBack({ upstream, side, token }) {
  const upstreamUrl = new URL(upstream);
  const socket = net.connect(Number(side), '127.0.0.1');
  const sendSide = (message) => {
    log('back', '>side', message);
    socket.write(JSON.stringify(message) + '\n');
  };
  sendSide({ t: 'hello', token });
  socket.on('error', () => process.exit(1));
  socket.on('close', () => process.exit(0));

  const pair = new Pairer('back', (extra) =>
    anomaly('back', `the proxy sent a message nobody sent it: ${extra.text.slice(0, 300)}`)
  );
  const requests = new Map(); // exchange -> upstream request

  onLines(process.stdin, (line) => {
    log('back', '<stdin', line);
    const message = parseObject(line);
    if (!message) {
      return anomaly('back', `the proxy wrote a line that is not a JSON object: ${line.slice(0, 200)}`);
    }
    pair.line(line, message);
  });
  process.stdin.on('end', () => setTimeout(() => process.exit(0), 100));

  /** Emit one upstream message: announce it, then hand it to the proxy. */
  function emit(announcement, text, message) {
    sendSide({ ...announcement, via: true, sig: signature(message) });
    const line = asLine(text, message);
    log('back', '>stdout', line);
    process.stdout.write(line + '\n');
  }

  function perform(order, body) {
    const { x } = order;
    const headers = {};
    for (const [name, value] of order.headers) {
      headers[name] = name in headers ? [].concat(headers[name], value) : value;
    }
    if (body.length || order.method === 'POST') {
      headers['content-length'] = body.length;
    }
    const request = http.request(
      {
        host: upstreamUrl.hostname,
        port: upstreamUrl.port,
        path: order.path,
        method: order.method,
        headers,
        setHost: false,
        agent: false
      },
      (response) => {
        const type = response.headers['content-type'] ?? '';
        sendSide({
          t: 'head',
          x,
          status: response.statusCode,
          headers: headerPairs(response.rawHeaders)
        });
        if (type.includes('text/event-stream')) {
          readEvents(x, response);
        } else if (!type.includes('json')) {
          const chunks = [];
          response.on('data', (chunk) => chunks.push(chunk));
          response.on('end', () => {
            const raw = Buffer.concat(chunks);
            if (raw.length) {
              sendSide({ t: 'body', x, via: false, body: raw.toString('base64') });
            }
            sendSide({ t: 'end', x });
            requests.delete(x);
          });
        } else {
          // Usually one JSON document. A long-lived answer (a
          // `subscriptions/listen` stream) is instead a series of JSON
          // objects, one per line, and each must be passed on as it arrives.
          let buffered = '';
          let streaming = true;
          response.setEncoding('utf8');
          response.on('data', (chunk) => {
            buffered += chunk;
            let newline;
            while (streaming && (newline = buffered.indexOf('\n')) >= 0) {
              const line = buffered.slice(0, newline);
              const message = parseObject(line);
              if (!message) {
                // Not line-delimited after all: one document over many lines.
                streaming = false;
                break;
              }
              buffered = buffered.slice(newline + 1);
              emit({ t: 'chunk', x }, line, message);
            }
          });
          response.on('end', () => {
            const message = parseObject(buffered);
            if (message) emit({ t: 'body', x }, buffered, message);
            else if (buffered.length) {
              sendSide({
                t: 'body',
                x,
                via: false,
                body: Buffer.from(buffered, 'utf8').toString('base64')
              });
            }
            sendSide({ t: 'end', x });
            requests.delete(x);
          });
          response.on('close', () => {
            if (!requests.has(x)) return;
            requests.delete(x);
            sendSide({ t: 'end', x });
          });
        }
        response.on('error', () => {});
      }
    );
    request.on('error', (error) => {
      if (!requests.has(x)) return;
      requests.delete(x);
      sendSide({ t: 'error', x, message: error.message });
    });
    requests.set(x, request);
    request.end(body);
  }

  /** Read a server-sent event stream, one event at a time. */
  function readEvents(x, response) {
    let buffered = '';
    let fields = {};
    let data;
    const dispatch = () => {
      if (data === undefined && Object.keys(fields).length === 0) return;
      const message = data === undefined ? undefined : parseObject(data);
      if (message) emit({ t: 'event', x, fields }, data, message);
      else sendSide({ t: 'event', x, via: false, fields, data });
      fields = {};
      data = undefined;
    };
    response.setEncoding('utf8');
    response.on('data', (chunk) => {
      buffered += chunk;
      let newline;
      while ((newline = buffered.search(/\r\n|\n|\r/)) >= 0) {
        const line = buffered.slice(0, newline);
        buffered = buffered.slice(
          newline + (buffered.startsWith('\r\n', newline) ? 2 : 1)
        );
        if (line === '') {
          dispatch();
          continue;
        }
        if (line.startsWith(':')) continue;
        const colon = line.indexOf(':');
        const name = colon < 0 ? line : line.slice(0, colon);
        const value =
          colon < 0 ? '' : line.slice(colon + 1).replace(/^ /, '');
        if (name === 'data') data = data === undefined ? value : `${data}\n${value}`;
        else if (name === 'id' || name === 'event' || name === 'retry') {
          fields[name] = value;
        }
      }
    });
    response.on('end', () => {
      sendSide({ t: 'end', x });
      requests.delete(x);
    });
    response.on('close', () => {
      if (!requests.has(x)) return;
      requests.delete(x);
      sendSide({ t: 'end', x });
    });
  }

  onLines(socket, (line) => {
    const order = JSON.parse(line);
    log('back', '<side', order);
    if (order.t === 'abort') {
      const request = requests.get(order.x);
      requests.delete(order.x);
      request?.destroy();
      return;
    }
    if (order.t !== 'req') return;
    if (!order.via) return perform(order, Buffer.from(order.body, 'base64'));
    pair.expect(order.sig).then((got) => {
      if (!got) return sendSide({ t: 'gone', x: order.x });
      // What goes upstream is what the proxy wrote, byte for byte.
      perform(order, Buffer.from(got.text, 'utf8'));
    });
  });
}

// ───────────────────────────── wrap ─────────────────────────────

/** Run a conformance client with the tunnel between it and the URL the
 * harness appended to its command line. */
async function runWrap(args) {
  const target = new URL(args.at(-1));
  const via = (process.env.BRIDGE_VIA ?? '').split(' ').filter(Boolean);
  const front = await startFront({ listen: 0, upstream: target.origin, via });
  target.port = String(front.address().port);
  target.hostname = '127.0.0.1';
  const command = [...args.slice(0, -1), target.href];
  const client = spawn(command[0], command.slice(1), { stdio: 'inherit' });
  const stop = (code) => {
    front.shutdown();
    process.exit(code);
  };
  client.on('error', (error) => {
    process.stderr.write(`bridge wrap: cannot run the client: ${error.message}\n`);
    stop(1);
  });
  client.on('exit', (code) => stop(code ?? 1));
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => {
      client.kill();
      stop(1);
    });
  }
}

// ───────────────────────────── main ─────────────────────────────

function options(args) {
  const out = {};
  for (let i = 0; i < args.length; i += 2) {
    out[args[i].replace(/^--/, '')] = args[i + 1];
  }
  return out;
}

const [mode, ...rest] = process.argv.slice(2);
if (mode === 'front') {
  const split = rest.indexOf('--');
  const opts = options(split < 0 ? rest : rest.slice(0, split));
  const via = split < 0 ? [] : rest.slice(split + 1);
  const front = await startFront({
    listen: Number(opts.listen),
    upstream: opts.upstream,
    via
  });
  process.stderr.write(
    `bridge front: http://127.0.0.1:${front.address().port} -> ${via.join(' ') || '(no proxy)'} -> ${opts.upstream}\n`
  );
  for (const signal of ['SIGTERM', 'SIGINT']) {
    process.on(signal, () => {
      front.shutdown();
      process.exit(0);
    });
  }
} else if (mode === 'back') {
  runBack(options(rest));
} else if (mode === 'wrap') {
  await runWrap(rest);
} else {
  process.stderr.write(
    'usage: bridge.mjs front --listen PORT --upstream ORIGIN [-- PROXY COMMAND...]\n' +
      '       bridge.mjs wrap CLIENT COMMAND... URL\n'
  );
  process.exit(2);
}
