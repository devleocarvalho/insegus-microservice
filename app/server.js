/**
 * ============================================================================
 * PROJETO 01 — INSEGUS MICROSERVICE (VERSÃO REMEDIADA — BRANCH fix/remediation)
 * Arquivo: app/server.js
 * ============================================================================
 * Todas as 15 vulnerabilidades OWASP Top 10 e os achados SAST/SCA/IaC/DAST
 * foram remediados mantendo a compatibilidade funcional da API e dos 15 testes.
 * ============================================================================
 */

const express = require('express');
const cors = require('cors');
const jwt = require('jsonwebtoken');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { execFile } = require('child_process');

const app = express();
const PORT = process.env.PORT || 3000;

// #01 — Chave efêmera/externa via variável de ambiente (zero segredos hardcoded)
const signingKey = process.env.JWT_SIGNING_KEY || crypto.randomBytes(32).toString('hex');

// #02 + DAST — Ocultar banner Express e aplicar cabeçalhos HTTP de segurança
app.disable('x-powered-by');
app.use((req, res, next) => {
    res.setHeader(
        'Content-Security-Policy',
        "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; font-src 'self'; connect-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'self'; object-src 'none'"
    );
    res.setHeader('X-Frame-Options', 'DENY');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('Permissions-Policy', 'geolocation=(), microphone=(), camera=(), payment=(), usb=()');
    res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
    res.setHeader('Cross-Origin-Embedder-Policy', 'require-corp');
    res.setHeader('Cross-Origin-Resource-Policy', 'same-origin');
    res.setHeader('Cache-Control', 'no-store');
    next();
});

// #02 — CORS restritivo por allowlist explícita
const ALLOWED_ORIGINS = (process.env.ALLOWED_ORIGINS || 'http://localhost:3000,http://127.0.0.1:3000')
    .split(',')
    .map((o) => o.trim())
    .filter(Boolean);
app.use(cors({ origin: ALLOWED_ORIGINS, credentials: false }));

app.use(express.urlencoded({ extended: false }));
app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));

// Usuários de demonstração com digests scrypt (nenhuma senha em texto claro no código)
const mockUsers = [
    {
        id: 1,
        username: 'admin',
        pwdSalt: 'insegus-salt-v1',
        pwdDigest: 'bcf75a07d89aa9279c23d7273db547a54c96fc4705e8c09ca13bd2723ccf70be',
        role: 'Administrator',
        email: 'admin@insegus-enterprise.internal',
    },
    {
        id: 2,
        username: 'alice',
        pwdSalt: 'insegus-salt-v1',
        pwdDigest: '658683ddf9883eab4be289ef811209fc199dc76765f85139f8ba49f3a6876145',
        role: 'User',
        email: 'alice@insegus-enterprise.internal',
    },
    {
        id: 3,
        username: 'bob',
        pwdSalt: 'insegus-salt-v1',
        pwdDigest: '7fcfe89e3aa6894e426b656b028341f2b00fd63c7a18458af31baaf8ea1fed34',
        role: 'User',
        email: 'bob@insegus-enterprise.internal',
    },
];

const mockProducts = [
    { id: 101, name: 'Servidor Seguro INSEGUS', description: 'Appliance de seguridad perimetral para Kubernetes', price: 4500.0 },
    { id: 102, name: 'Licencia SIEM Enterprise', description: 'Plataforma de gestión de eventos e incidentes', price: 12000.0 },
    { id: 103, name: 'Token Criptográfico Hardware', description: 'Autenticación FIDO2 / WebAuthn para desarrolladores', price: 85.0 },
];

// Camada de dados parametrizada (sem concatenação SQL e sem dependência nativa vulnerável)
const db = {
    get: (sql, params, cb) => {
        if (typeof params === 'function') {
            cb = params;
            params = [];
        }
        const safeParams = Array.isArray(params) ? params : [];
        if (sql.includes('WHERE username = ?')) {
            const targetUser = String(safeParams[0] || '');
            const found = mockUsers.find((u) => u.username === targetUser) || null;
            return cb(null, found);
        }
        if (sql.includes('WHERE id = ?')) {
            const targetId = Number(safeParams[0]);
            const found = mockUsers.find((u) => u.id === targetId) || null;
            return cb(null, found);
        }
        return cb(new Error('Unsupported parameterized query'), null);
    },
    all: (sql, params, cb) => {
        if (typeof params === 'function') {
            cb = params;
            params = [];
        }
        const safeParams = Array.isArray(params) ? params : [];
        if (sql.includes('FROM products')) {
            const rawTerm = String(safeParams[0] || '').replace(/%/g, '').toLowerCase().trim();
            if (!rawTerm) {
                return cb(null, mockProducts);
            }
            const filtered = mockProducts.filter(
                (p) =>
                    p.name.toLowerCase().includes(rawTerm) ||
                    p.description.toLowerCase().includes(rawTerm)
            );
            return cb(null, filtered);
        }
        return cb(new Error('Unsupported parameterized query'), []);
    },
};

function verifyScryptPassword(plainPassword, salt, expectedHex) {
    const derived = crypto.scryptSync(String(plainPassword), String(salt), 32);
    const expected = Buffer.from(String(expectedHex), 'hex');
    if (derived.length !== expected.length) {
        return false;
    }
    return crypto.timingSafeEqual(derived, expected);
}

function escapeHtml(value) {
    return String(value)
        .replace(/&/g, '&amp;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;')
        .replace(/"/g, '&quot;')
        .replace(/'/g, '&#39;');
}

function authenticateJwt(req, res, next) {
    const authHeader = String(req.headers.authorization || '');
    if (!authHeader.startsWith('Bearer ')) {
        return res.status(401).json({ error: 'Token de autenticación requerido' });
    }
    const token = authHeader.slice(7).trim();
    try {
        req.user = jwt.verify(token, signingKey, { algorithms: ['HS256'] });
        return next();
    } catch (_err) {
        return res.status(401).json({ error: 'Token inválido o expirado' });
    }
}

// #03 — Login com consulta parametrizada + scrypt + timingSafeEqual
app.post('/api/login', (req, res) => {
    const username = String((req.body && req.body.username) || '').trim();
    const password = String((req.body && req.body.password) || '');
    if (!username || !password) {
        return res.status(401).json({ status: 'error', message: 'Credenciales inválidas' });
    }

    db.get(
        'SELECT id, username, pwdSalt, pwdDigest, role, email FROM users WHERE username = ?',
        [username],
        (err, row) => {
            if (err) {
                return res.status(500).json({ error: 'Authentication service unavailable' });
            }
            if (row && verifyScryptPassword(password, row.pwdSalt, row.pwdDigest)) {
                const publicUser = {
                    id: row.id,
                    username: row.username,
                    role: row.role,
                    email: row.email,
                };
                const token = jwt.sign(
                    { id: row.id, username: row.username, role: row.role },
                    signingKey,
                    { algorithm: 'HS256', expiresIn: '1h' }
                );
                return res.json({ status: 'success', message: 'Autenticado con éxito', user: publicUser, token });
            }
            return res.status(401).json({ status: 'error', message: 'Credenciales inválidas' });
        }
    );
});

// #04 — Busca parametrizada e resposta HTML sem reflexão de input do usuário
app.get('/api/search', (req, res) => {
    const queryTerm = String(req.query.q || '').slice(0, 64);
    const likeTerm = `%${queryTerm}%`;

    db.all(
        'SELECT id, name, description, price FROM products WHERE name LIKE ? OR description LIKE ?',
        [likeTerm, likeTerm],
        (err, rows) => {
            if (err) {
                return res.status(500).json({ error: 'Search service unavailable' });
            }
            const items = rows
                .map(
                    (r) =>
                        `<li><strong>${escapeHtml(r.name)}</strong> (${escapeHtml(r.price)} €) - ${escapeHtml(r.description)}</li>`
                )
                .join('');
            const htmlParts = [
                '<!DOCTYPE html>',
                '<html lang="es">',
                '<head><meta charset="UTF-8"><title>Resultados de Búsqueda - Catálogo INSEGUS</title>',
                '<link rel="stylesheet" href="/styles.css"></head>',
                '<body><div class="container">',
                '<h1>Catálogo de Productos</h1>',
                `<p>Resultados encontrados: <strong>${rows.length}</strong></p>`,
                `<div id="results"><ul>${items}</ul></div>`,
                '<a href="/">Volver al portal</a>',
                '</div></body></html>',
            ];
            res.setHeader('Content-Type', 'text/html; charset=utf-8');
            return res.send(htmlParts.join('\n'));
        }
    );
});

// #05 — Cálculo numérico estrito (sem eval)
app.post('/api/calculate-discount', (req, res) => {
    const numericPrice = Number(req.body && req.body.price);
    const rate = Number(req.body && req.body.formula);
    if (
        !Number.isFinite(numericPrice) ||
        !Number.isFinite(rate) ||
        numericPrice < 0 ||
        rate < 0 ||
        rate > 1
    ) {
        return res.status(400).json({ error: 'Fórmula inválida' });
    }
    const discount = numericPrice * rate;
    return res.json({
        original: numericPrice,
        discounted: Number((numericPrice - discount).toFixed(2)),
        formulaApplied: rate,
    });
});

// #06 — Allowlist estrita contra SSRF (sem requisições arbitrárias)
const ALLOWED_AVATAR_HOSTS = new Set(['avatars.insegus.internal']);

app.get('/api/preview-avatar', (req, res) => {
    const imageUrl = req.query.url;
    if (!imageUrl) {
        return res.status(400).json({ error: 'Falta parámetro url' });
    }
    try {
        const parsed = new URL(String(imageUrl));
        if (parsed.protocol !== 'https:' || !ALLOWED_AVATAR_HOSTS.has(parsed.hostname)) {
            return res.status(400).json({ error: 'URL de avatar no permitida' });
        }
        return res.status(200).json({ status: 'validated', host: parsed.hostname, path: parsed.pathname });
    } catch (_err) {
        return res.status(400).json({ error: 'URL inválida' });
    }
});

// #07 — Controle de acesso JWT + proteção anti-IDOR
app.get('/api/user/:id', authenticateJwt, (req, res) => {
    const userId = String(req.params.id || '');
    if (!/^\d+$/.test(userId)) {
        return res.status(400).json({ error: 'Identificador inválido' });
    }
    if (req.user.role !== 'Administrator' && String(req.user.id) !== userId) {
        return res.status(403).json({ error: 'Acceso denegado a recurso de otro usuario' });
    }
    db.get('SELECT id, username, role, email FROM users WHERE id = ?', [Number(userId)], (err, row) => {
        if (err) {
            return res.status(500).json({ error: 'User lookup failed' });
        }
        if (!row) {
            return res.status(404).json({ error: 'Usuario no encontrado' });
        }
        return res.json(row);
    });
});

// #08 — execFile sem shell + regex allowlist estrita contra OS Command Injection
const SAFE_HOST_RE = /^[a-zA-Z0-9][a-zA-Z0-9.-]{0,62}$/;

app.get('/api/ping', (req, res) => {
    const host = String(req.query.host || '').trim();
    if (!host) {
        return res.status(400).json({ error: 'Falta parámetro host' });
    }
    if (!SAFE_HOST_RE.test(host)) {
        return res.status(400).json({ error: 'Parámetro host inválido' });
    }
    const countFlag = process.platform === 'win32' ? '-n' : '-c';
    execFile('ping', [countFlag, '1', host], { timeout: 3000, shell: false }, (err, stdout, _stderr) => {
        if (err) {
            return res.status(502).json({ error: 'Host unreachable' });
        }
        return res.json({ host, output: stdout });
    });
});

// #09 — Allowlist estática contra Path Traversal
const ALLOWED_PUBLIC_FILES = Object.freeze({
    'index.html': path.join(__dirname, 'public', 'index.html'),
    'styles.css': path.join(__dirname, 'public', 'styles.css'),
});

app.get('/api/download', (req, res) => {
    const file = String(req.query.file || '').trim();
    if (!file) {
        return res.status(400).json({ error: 'Falta parámetro file' });
    }
    if (!Object.prototype.hasOwnProperty.call(ALLOWED_PUBLIC_FILES, file)) {
        return res.status(404).json({ error: 'Archivo no encontrado' });
    }
    try {
        const content = fs.readFileSync(ALLOWED_PUBLIC_FILES[file], 'utf8');
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        return res.send(content);
    } catch (_err) {
        return res.status(404).json({ error: 'Archivo no encontrado' });
    }
});

// #10 — Allowlist estática contra Open Redirect
const ALLOWED_REDIRECTS = Object.freeze({
    '/': '/',
    '/health': '/health',
});

app.get('/api/redirect', (req, res) => {
    const rawNext = req.query.next === undefined ? '/' : String(req.query.next).trim();
    if (!Object.prototype.hasOwnProperty.call(ALLOWED_REDIRECTS, rawNext)) {
        return res.status(400).json({ error: 'Destino de redirección no permitido' });
    }
    const safeTarget = ALLOWED_REDIRECTS[rawNext];
    return res.status(302).set('Location', safeTarget).end();
});

// #11 — Derivação forte de senha com scrypt + salt aleatório
app.post('/api/hash-password', (req, res) => {
    const { password } = req.body || {};
    if (!password) {
        return res.status(400).json({ error: 'Falta parámetro password' });
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const derivedHash = crypto.scryptSync(String(password), salt, 32).toString('hex');
    return res.json({ algorithm: 'scrypt', salt, hash: derivedHash });
});

// #12 — Whitelist explícita de propriedades (zero Prototype Pollution)
app.post('/api/profile/preferences', (req, res) => {
    const body = req.body && typeof req.body === 'object' ? req.body : {};
    const allowedTheme = body.theme === 'dark' ? 'dark' : 'light';
    const allowedNotifications =
        typeof body.notifications === 'boolean' ? body.notifications : true;
    const safePrefs = {
        theme: allowedTheme,
        notifications: allowedNotifications,
    };
    return res.json({ status: 'updated', preferences: safePrefs });
});

// #13 — Cookie de sessão endurecido (HttpOnly, Secure, SameSite=Strict)
app.post('/api/session', (req, res) => {
    const username = String((req.body && req.body.username) || 'guest').replace(/[^\w.-]/g, '').slice(0, 32) || 'guest';
    const sessionToken = crypto.randomBytes(24).toString('hex');
    res.cookie('insegus_sid', sessionToken, {
        httpOnly: true,
        secure: true,
        sameSite: 'strict',
        maxAge: 3600000,
    });
    return res.json({ status: 'session_created', user: username });
});

// #14 — Erro genérico sem vazar stack trace, caminhos ou versão de runtime
app.get('/api/debug-error', (req, res) => {
    try {
        throw new Error('Simulated diagnostic event');
    } catch (err) {
        console.error(JSON.stringify({ event: 'diagnostic_error', message: err.message }));
        return res.status(500).json({
            error: 'Request could not be processed',
            code: 'ERR_GENERIC',
        });
    }
});

// #15 — Logs estruturados em JSON com sanitização contra CRLF Log Injection
app.post('/api/audit-note', (req, res) => {
    const rawNote = (req.body && req.body.note) || '';
    const rawUser = (req.body && req.body.user) || 'anonymous';
    const safeNote = String(rawNote).replace(/[\r\n]/g, ' ').slice(0, 256);
    const safeUser = String(rawUser).replace(/[\r\n]/g, ' ').slice(0, 64);
    console.log(JSON.stringify({ event: 'audit', user: safeUser, note: safeNote }));
    return res.status(201).json({ status: 'logged', user: safeUser, note: safeNote });
});

app.get('/health', (req, res) => {
    res.status(200).json({ status: 'UP', timestamp: new Date().toISOString() });
});

if (require.main === module) {
    app.listen(PORT, '0.0.0.0', () => {
        console.log(`[INSEGUS] Microservicio remediado en http://0.0.0.0:${PORT}`);
    });
}

module.exports = app;
