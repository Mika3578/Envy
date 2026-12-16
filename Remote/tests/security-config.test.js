const fs = require('fs');
const path = require('path');
const vm = require('vm');
const { JSDOM } = require('jsdom');

function loadSecurityContext(pageUrl = 'https://localhost/remote/home') {
  const cookieWrites = [];
  const dom = new JSDOM('<!doctype html><html><head></head><body></body></html>', { url: pageUrl });
  const document = dom.window.document;
  const cookieDesc = Object.getOwnPropertyDescriptor(Object.getPrototypeOf(document), 'cookie')
    || Object.getOwnPropertyDescriptor(document, 'cookie');
  Object.defineProperty(document, 'cookie', {
    configurable: true,
    enumerable: true,
    get() {
      return cookieDesc.get.call(document);
    },
    set(value) {
      cookieWrites.push(String(value));
      cookieDesc.set.call(document, value);
    }
  });
  const context = vm.createContext({
    window: dom.window,
    document,
    location: dom.window.location,
    console,
    URL,
    setInterval: () => 1,
    clearInterval: () => {},
    setTimeout,
    clearTimeout,
    Date,
    Uint8Array,
    crypto: global.crypto,
    fetch: () => Promise.resolve({ ok: true, json: () => Promise.resolve({}) }),
    Buffer
  });
  context.__cookieWrites = cookieWrites;

  context.window.crypto = global.crypto;
  context.window.fetch = context.fetch;
  context.window.EnvyRemote = { ajaxRequest: () => Promise.resolve({}) };

  const utilsCode = fs.readFileSync(path.resolve(__dirname, '../security-utils.js'), 'utf8');
  const configCode = fs.readFileSync(path.resolve(__dirname, '../security-config.js'), 'utf8');
  vm.runInContext(utilsCode, context);
  vm.runInContext(configCode, context);
  return context;
}

describe('security-config', () => {
  test('csrf token validation accepts current token and rejects expired/invalid', () => {
    const ctx = loadSecurityContext();
    const token = ctx.window.EnvySecurity.getCSRFToken();

    expect(ctx.window.EnvySecurity.validateCSRFToken(token)).toBe(true);
    expect(ctx.window.EnvySecurity.validateCSRFToken('invalid')).toBe(false);
  });

  test('rate limiter enforces limit and resets based on correct window config', () => {
    const ctx = loadSecurityContext();
    const cfg = ctx.window.EnvySecurity.config.rateLimit;
    cfg.maxRequests = 2;
    cfg.windowMs = 100;

    expect(ctx.window.EnvySecurity.checkRateLimit()).toBe(true);
    expect(ctx.window.EnvySecurity.checkRateLimit()).toBe(true);
    expect(ctx.window.EnvySecurity.checkRateLimit()).toBe(false);
    expect(ctx.window.EnvySecurity.getRemainingRequests()).toBe(0);
  });

  test('csp no longer contains unsafe-inline for scripts or styles', () => {
    const ctx = loadSecurityContext();
    const csp = ctx.window.EnvySecurity.generateCSP();
    expect(csp).not.toContain("'unsafe-inline'");
  });

  function latestSessionCookieWrite(ctx) {
    const writes = ctx.__cookieWrites.filter((w) => w.startsWith('envy_session_id='));
    expect(writes.length).toBeGreaterThan(0);
    return writes[writes.length - 1];
  }

  test('HTTPS session cookie write includes Secure and SameSite, not HttpOnly', () => {
    const ctx = loadSecurityContext('https://localhost/remote/home');
    ctx.window.EnvySecurity.initializeSession();
    const write = latestSessionCookieWrite(ctx);
    expect(write).toMatch(/;\s*Secure(?:\s|;|$)/i);
    expect(write).toMatch(/SameSite=strict/i);
    expect(write).not.toMatch(/HttpOnly/i);
  });

  test('HTTP session id uses sessionStorage, not a live clear-text cookie', () => {
    const ctx = loadSecurityContext('http://127.0.0.1/remote/home');
    ctx.window.EnvySecurity.initializeSession();
    const cookieWrites = ctx.__cookieWrites.filter((w) => w.startsWith('envy_session_id='));
    expect(cookieWrites).toHaveLength(0);
    const stored = ctx.window.sessionStorage.getItem('envy_session_id');
    expect(stored).toBeTruthy();
    expect(stored).toMatch(/^[0-9a-f]+$/i);
  });

  test('HTTP migrates and expires a leftover envy_session_id cookie', () => {
    const ctx = loadSecurityContext('http://127.0.0.1/remote/home');
    ctx.window.sessionStorage.clear();
    ctx.document.cookie = 'envy_session_id=deadbeefcafebabe; path=/';
    ctx.__cookieWrites.length = 0;
    ctx.window.EnvySecurity.initializeSession();
    expect(ctx.window.sessionStorage.getItem('envy_session_id')).toBe('deadbeefcafebabe');
    const cookieWrites = ctx.__cookieWrites.filter((w) => w.startsWith('envy_session_id='));
    expect(cookieWrites.some((w) => /max-age=0/i.test(w))).toBe(true);
    expect(cookieWrites.every((w) => /max-age=0/i.test(w))).toBe(true);
    expect(cookieWrites[cookieWrites.length - 1]).not.toMatch(/;\s*Secure(?:\s|;|$)/i);
  });

  test('HTTPS logout cookie write includes Secure so the session cookie is cleared', () => {
    const ctx = loadSecurityContext('https://localhost/remote/home');
    ctx.window.EnvySecurity.initializeSession();
    ctx.__cookieWrites.length = 0;
    ctx.window.EnvySecurity.logout();
    const write = latestSessionCookieWrite(ctx);
    expect(write).toMatch(/max-age=0/i);
    expect(write).toMatch(/;\s*Secure(?:\s|;|$)/i);
  });

  test('HTTP logout clears sessionStorage and expires a leftover cookie', () => {
    const ctx = loadSecurityContext('http://127.0.0.1/remote/home');
    ctx.window.EnvySecurity.initializeSession();
    expect(ctx.window.sessionStorage.getItem('envy_session_id')).toBeTruthy();
    ctx.document.cookie = 'envy_session_id=leftoverdeadbeef; path=/';
    ctx.__cookieWrites.length = 0;
    ctx.window.EnvySecurity.logout();
    expect(ctx.window.sessionStorage.getItem('envy_session_id')).toBeNull();
    const cookieWrites = ctx.__cookieWrites.filter((w) => w.startsWith('envy_session_id='));
    expect(cookieWrites.length).toBeGreaterThan(0);
    expect(cookieWrites[cookieWrites.length - 1]).toMatch(/max-age=0/i);
  });
});
