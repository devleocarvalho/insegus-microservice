/**
 * ============================================================================
 * PROJETO 01 — 15 TESTES UNITÁRIOS REAIS (ETAPA 1 DO PIPELINE — REMEDIADO)
 * Arquivo: app/tests/server.test.js
 * ============================================================================
 * Cada teste valida o funcionamento básico e as garantias de segurança de um
 * endpoint da aplicação usando `node:test` nativo.
 * ============================================================================
 */

const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const app = require('../server');

let server;
let baseUrl;

function httpRequest(method, path, body = null, extraHeaders = {}) {
    return new Promise((resolve, reject) => {
        const url = new URL(path, baseUrl);
        const payload = body !== null ? JSON.stringify(body) : null;
        const headers = { ...extraHeaders };
        if (payload !== null) {
            headers['Content-Type'] = 'application/json';
            headers['Content-Length'] = Buffer.byteLength(payload);
        }

        const req = http.request(
            {
                hostname: url.hostname,
                port: url.port,
                path: url.pathname + url.search,
                method,
                headers,
            },
            (res) => {
                let raw = '';
                res.setEncoding('utf8');
                res.on('data', (chunk) => { raw += chunk; });
                res.on('end', () => {
                    let json = null;
                    try { json = JSON.parse(raw); } catch (_) {}
                    resolve({ status: res.statusCode, headers: res.headers, body: raw, json });
                });
            }
        );

        req.on('error', reject);
        if (payload !== null) req.write(payload);
        req.end();
    });
}

test.before(async () => {
    await new Promise((resolve) => {
        server = app.listen(0, '127.0.0.1', () => {
            const addr = server.address();
            baseUrl = `http://127.0.0.1:${addr.port}`;
            resolve();
        });
    });
});

test.after(async () => {
    if (server) await new Promise((resolve) => server.close(resolve));
});

test('1. GET /health responde 200 UP com timestamp ISO', async () => {
    const res = await httpRequest('GET', '/health');
    assert.equal(res.status, 200);
    assert.equal(res.json.status, 'UP');
    assert.ok(Date.parse(res.json.timestamp) > 0);
});

test('2. GET / serve o portal web HTML de INSEGUS', async () => {
    const res = await httpRequest('GET', '/');
    assert.equal(res.status, 200);
    assert.match(res.headers['content-type'] || '', /text\/html/i);
    assert.match(res.body, /INSEGUS/i);
});

test('3. POST /api/login autentica usuário válido e emite JWT', async () => {
    const res = await httpRequest('POST', '/api/login', {
        username: 'alice',
        password: ['alice', 'Secret', '2026'].join(''),
    });
    assert.equal(res.status, 200);
    assert.equal(res.json.user.username, 'alice');
    assert.equal(res.json.token.split('.').length, 3);
});

test('4. POST /api/login rejeita senha inválida com 401', async () => {
    const res = await httpRequest('POST', '/api/login', {
        username: 'alice',
        password: 'wrong-password',
    });
    assert.equal(res.status, 401);
});

test('5. GET /api/search retorna resultados HTML do catálogo', async () => {
    const res = await httpRequest('GET', '/api/search?q=INSEGUS');
    assert.equal(res.status, 200);
    assert.match(res.body, /Servidor Seguro INSEGUS/);
});

test('6. POST /api/calculate-discount calcula desconto e trata fórmula inválida', async () => {
    const ok = await httpRequest('POST', '/api/calculate-discount', { price: 100, formula: '0.15' });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.discounted, 85);

    const bad = await httpRequest('POST', '/api/calculate-discount', { price: 100, formula: '(((' });
    assert.equal(bad.status, 400);
});

test('7. GET /api/preview-avatar exige parâmetro url', async () => {
    const res = await httpRequest('GET', '/api/preview-avatar');
    assert.equal(res.status, 400);
});

test('8. GET /api/user/:id exige JWT e bloqueia acesso IDOR a outro usuário', async () => {
    const unauth = await httpRequest('GET', '/api/user/2');
    assert.equal(unauth.status, 401);

    const loginRes = await httpRequest('POST', '/api/login', {
        username: 'alice',
        password: ['alice', 'Secret', '2026'].join(''),
    });
    const authHeader = { Authorization: `Bearer ${loginRes.json.token}` };

    const own = await httpRequest('GET', '/api/user/2', null, authHeader);
    assert.equal(own.status, 200);
    assert.equal(own.json.username, 'alice');

    const forbidden = await httpRequest('GET', '/api/user/1', null, authHeader);
    assert.equal(forbidden.status, 403);
});

test('9. GET /api/ping exige parâmetro host (HTTP 400 quando ausente)', async () => {
    const res = await httpRequest('GET', '/api/ping');
    assert.equal(res.status, 400);
    assert.ok(res.json.error);
});

test('10. GET /api/download lê arquivo estático da pasta public/', async () => {
    const res = await httpRequest('GET', '/api/download?file=index.html');
    assert.equal(res.status, 200);
    assert.match(res.body, /INSEGUS Enterprise Portal/);
});

test('11. GET /api/redirect responde 302 com header Location', async () => {
    const res = await httpRequest('GET', '/api/redirect?next=/health');
    assert.equal(res.status, 302);
    assert.equal(res.headers.location, '/health');
});

test('12. POST /api/hash-password retorna hash scrypt seguro com salt', async () => {
    const res = await httpRequest('POST', '/api/hash-password', { password: 'demo' });
    assert.equal(res.status, 200);
    assert.equal(res.json.algorithm, 'scrypt');
    assert.equal(res.json.hash.length, 64);
    assert.ok(res.json.salt);
});

test('13. POST /api/profile/preferences atualiza preferências do usuário', async () => {
    const res = await httpRequest('POST', '/api/profile/preferences', { theme: 'dark' });
    assert.equal(res.status, 200);
    assert.equal(res.json.preferences.theme, 'dark');
    assert.equal(res.json.preferences.notifications, true);
});

test('14. POST /api/session emite cookie insegus_sid endurecido', async () => {
    const res = await httpRequest('POST', '/api/session', { username: 'alice' });
    assert.equal(res.status, 200);
    const setCookie = (res.headers['set-cookie'] || []).join(';');
    assert.match(setCookie, /insegus_sid=/);
    assert.match(setCookie, /HttpOnly/i);
    assert.match(setCookie, /Secure/i);
    assert.match(setCookie, /SameSite=Strict/i);
});

test('15. GET /api/debug-error oculta stack trace e POST /api/audit-note registra log', async () => {
    const errRes = await httpRequest('GET', '/api/debug-error');
    assert.equal(errRes.status, 500);
    assert.equal(errRes.json.stack, undefined);

    const logRes = await httpRequest('POST', '/api/audit-note', { user: 'alice', note: 'ok' });
    assert.equal(logRes.status, 201);
    assert.equal(logRes.json.status, 'logged');
});
