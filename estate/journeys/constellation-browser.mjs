// Private helper of constellation-journey.py. Stdin carries the credential;
// stdout carries only fixed result codes and durations.
import { mkdtemp, rm } from 'node:fs/promises';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { connect } from 'node:net';
import { once } from 'node:events';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

const require = createRequire(import.meta.url);

class Observation extends Error {}

// Browser request hooks alone do not cover every redirect. Let Chromium
// validate TLS end to end through a CONNECT endpoint for the one authority.
async function originProxy(origin) {
  const port = Number(origin.port || 443);
  const authority = origin.hostname + ':' + port;
  const host = origin.hostname.replace(/^\[|\]$/g, '');
  const sockets = new Set();
  function track(socket) {
    sockets.add(socket);
    socket.on('error', () => socket.destroy());
    socket.on('close', () => sockets.delete(socket));
  }
  const server = createServer((_, response) => response.writeHead(403).end());
  server.maxConnections = 24;
  server.on('connection', track);
  server.on('connect', (request, client, unread) => {
    if (request.url.toLowerCase() !== authority) {
      client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
      return;
    }
    const upstream = connect({ host, port });
    track(upstream);
    client.on('close', () => upstream.destroy());
    upstream.on('close', () => client.destroy());
    upstream.once('connect', () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (unread.length) upstream.write(unread);
      upstream.pipe(client).pipe(upstream);
    });
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  return {
    url: 'http://127.0.0.1:' + server.address().port,
    close() {
      for (const socket of sockets) socket.destroy();
      server.close();
    },
  };
}

async function measure(task) {
  const started = performance.now();
  let outcome = 'browser_verified';
  try {
    await task();
  } catch (error) {
    if (error instanceof Observation) outcome = error.message;
    else if (error.name === 'TimeoutError') outcome = 'browser_deadline_elapsed';
    else outcome = 'browser_navigation_failed';
  }
  return [outcome, (performance.now() - started) / 1000];
}

async function run(input) {
  const origin = new URL(input.origin);
  if (origin.protocol !== 'https:') return [['browser_unavailable', 0]];
  const stop = performance.now() + input.budget_ms;
  function remaining() {
    const budget = Math.floor(stop - performance.now());
    if (budget <= 0) throw new Observation('browser_deadline_elapsed');
    return budget;
  }

  const config = input.browser;
  const scratch = await mkdtemp(join(tmpdir(), 'constellation-browser-'));
  let proxy, browser;
  try {
    const { chromium } = require('playwright');
    // Playwright uses TMPDIR for Chromium's generated profile. Chromium also
    // receives an empty home for any auxiliary configuration and caches.
    process.env.TMPDIR = scratch;
    proxy = await originProxy(origin);
    browser = await chromium.launch({
      executablePath: process.env.CONSTELLATION_JOURNEY_CHROMIUM,
      chromiumSandbox: true,
      timeout: remaining(),
      env: { ...process.env, HOME: scratch, XDG_CONFIG_HOME: scratch, XDG_CACHE_HOME: scratch,
             XDG_DATA_HOME: scratch, XDG_STATE_HOME: scratch, XDG_RUNTIME_DIR: scratch },
      proxy: { server: proxy.url, bypass: '<-loopback>' },
      args: ['--disable-quic', '--disable-http2', '--disable-crash-reporter',
             '--force-webrtc-ip-handling-policy=disable_non_proxied_udp'],
    });
    const context = await browser.newContext({ acceptDownloads: false, serviceWorkers: 'block' });
    const page = await context.newPage();
    context.on('page', other => { if (other !== page) void other.close().catch(() => {}); });
    const element = id => page.locator('#' + id);
    function requireOrigin() {
      if (new URL(page.url()).origin !== origin.origin)
        throw new Observation('browser_navigation_failed');
    }
    async function navigate(path) {
      const response = await page.goto(new URL(path, origin).href, {
        waitUntil: 'domcontentloaded', timeout: remaining(),
      });
      requireOrigin();
      return response.status();
    }
    async function requireVisible(id, login) {
      requireOrigin();
      const refused = login ? [config.rejected_id, config.expired_id]
                            : [config.expired_id, config.password_id, config.rejected_id];
      const visible = [id, ...refused].map(key => '#' + key + ':visible').join(', ');
      await page.locator(visible).first().waitFor({ timeout: remaining() });
      requireOrigin();
      for (const refusedId of refused) {
        if (await element(refusedId).isVisible())
          throw new Observation(login ? 'browser_login_rejected' : 'browser_session_expired');
      }
      if (!await element(id).isVisible()) throw new Observation('browser_form_contract');
    }

    const records = [];
    records.push(await measure(async () => {
      const status = await navigate(config.login_path);
      if (status >= 400) throw new Observation('browser_navigation_failed');
      const password = element(config.password_id);
      const admissible = await password.evaluate((field, ids) => {
        const username = document.getElementById(ids.username_id);
        const submit = document.getElementById(ids.submit_id);
        const form = field.form;
        if (field.type !== 'password' || !form || !['text', 'email'].includes(username?.type)
            || username.form !== form || submit?.form !== form || submit.type !== 'submit') return false;
        const action = submit.hasAttribute('formaction') ? submit.formAction : form.action;
        const method = submit.hasAttribute('formmethod') ? submit.formMethod : form.method;
        return method.toLowerCase() === 'post' && new URL(action, location.href).origin === location.origin;
      }, config, { timeout: remaining() });
      if (!admissible) throw new Observation('browser_form_contract');
      await element(config.username_id).fill(input.credential.username, { timeout: remaining() });
      await password.fill(input.credential.password, { timeout: remaining() });
      await element(config.submit_id).click({ timeout: remaining() });
      await requireVisible(config.ready_id, true);
    }));
    for (const step of input.steps) {
      if (records.at(-1)[0] !== 'browser_verified') break;
      records.push(await measure(async () => {
        if ('path' in step) {
          const status = await navigate(step.path);
          if (status === 401 || status === 403) throw new Observation('browser_session_expired');
          if (status >= 400) throw new Observation('browser_navigation_failed');
        } else {
          requireOrigin();
          if (await element(step.visible_id).isVisible()) throw new Observation('browser_form_contract');
          await element(step.click_id).click({ timeout: remaining() });
        }
        await requireVisible(step.visible_id, false);
      }));
    }
    return records;
  } catch (error) {
    const code = error instanceof Observation || error.name === 'TimeoutError'
      ? 'browser_deadline_elapsed' : 'browser_unavailable';
    return [[code, 0]];
  } finally {
    await browser?.close().catch(() => {});
    proxy?.close();
    await rm(scratch, { recursive: true, force: true });
  }
}

async function readInput() {
  let bytes = 0;
  const chunks = [];
  for await (const chunk of process.stdin) {
    bytes += chunk.length;
    if (bytes > 64 * 1024) throw new Error('browser input too large');
    chunks.push(chunk);
  }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

try {
  const records = await run(await readInput());
  process.stdout.write(JSON.stringify(records) + '\n');
} catch {
  process.stdout.write('[["browser_unavailable",0]]\n');
}
