/**
 * ============================================================================
 * PROJETO 01 — INSEGUS MICROSERVICE (15 Vulnerabilidades Clássicas OWASP Top 10)
 * Arquivo: app/server.js
 * ============================================================================
 * O QUE ESTE ARQUIVO FAZ?
 *   Microsserviço educacional em Node.js / Express que reúne os 15 tipos de
 *   vulnerabilidades mais famosos do OWASP Top 10:2021 (cobrindo de A01 a A10!)
 *   para estudo prático de SAST (Semgrep), SCA (Trivy), IaC e DAST (OWASP ZAP).
 *
 * MAPA DAS 15 VULNERABILIDADES DESTE ARQUIVO:
 *   #01  Hardcoded Secrets          (A07/A02 · CWE-798) — Constantes no topo
 *   #02  CORS Permissivo '*'        (A05     · CWE-942) — Middleware global (Falso Positivo)
 *   #03  SQL Injection (Login)      (A03     · CWE-89)  — POST /api/login
 *   #04  XSS Refletido (+ SQLi)     (A03     · CWE-79)  — GET  /api/search?q=
 *   #05  Eval Injection / RCE       (A03     · CWE-95)  — POST /api/calculate-discount
 *   #06  SSRF                       (A10     · CWE-918) — GET  /api/preview-avatar?url=
 *   #07  IDOR (Broken Access Ctrl)  (A01     · CWE-639) — GET  /api/user/:id
 *   #08  OS Command Injection       (A03     · CWE-78)  — GET  /api/ping?host=
 *   #09  Path Traversal             (A01     · CWE-22)  — GET  /api/download?file=
 *   #10  Open Redirect              (A01     · CWE-601) — GET  /api/redirect?next=
 *   #11  Criptografia Fraca (MD5)   (A02     · CWE-327) — POST /api/hash-password
 *   #12  Prototype Pollution        (A08     · CWE-1321)— POST /api/profile/preferences
 *   #13  Cookie de Sessão Inseguro  (A05/A07 · CWE-614) — POST /api/session
 *   #14  Vazamento de Stack Trace   (A05/A09 · CWE-209) — GET  /api/debug-error
 *   #15  Log Injection / Sem Audit  (A09/A04 · CWE-117) — POST /api/audit-note
 *   (+ A06 Vulnerable Components coberto pelas dependências antigas de package.json!)
 * ============================================================================
 */

const express = require('express');
const cors = require('cors');
const bodyParser = require('body-parser');
const jwt = require('jsonwebtoken');
const axios = require('axios');
const _ = require('lodash'); // lodash@4.17.15 (A06 + CWE-1321 Prototype Pollution)
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');
const { exec } = require('child_process');

const app = express();
const PORT = process.env.PORT || 3000;

// ============================================================================
// #01 — SEGREDOS HARDCODED NO CÓDIGO (OWASP A07/A02 · CWE-798)
// Quem pega: Semgrep (SAST) e Trivy (scanner secret).
// Nota: valores FICTÍCIOS usados só para teste (o ID AWS é exemplo oficial AWS).
// Correção: ler via process.env.JWT_SECRET injetado por Secrets do ambiente.
// ============================================================================
const JWT_SECRET = "INSEGUS_HARDCODED_JWT_SECRET_KEY_PROD_2026!";
const DB_ADMIN_PASS = "admin1234_hardcoded_insegus_master_pass";
const AWS_ACCESS_KEY_ID = "AKIAIOSFODNN7EXAMPLE";
const AWS_SECRET_ACCESS_KEY = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";

// ============================================================================
// #02 — CORS PERMISSIVO COM CURINGA '*' (OWASP A05 · CWE-942)
// Quem pega: Semgrep e OWASP ZAP.
// Uso didático: marcado como FALSO POSITIVO na triagem do DefectDojo porque o
// microsserviço roda em rede interna (ClusterIP) com Bearer JWT (sem cookies).
// ============================================================================
app.use(cors({ origin: '*' }));
app.use(bodyParser.urlencoded({ extended: true }));
app.use(bodyParser.json());
app.use(express.static(path.join(__dirname, 'public')));

// ============================================================================
// BANCO SQL EM MEMÓRIA (com fallback transparente quando instalado sem C++ nativo)
// ============================================================================
const mockUsers = [
    { id: 1, username: "admin", password: "admin1234_hardcoded_insegus_master_pass", role: "Administrator", email: "admin@insegus-enterprise.internal" },
    { id: 2, username: "alice", password: "aliceSecret2026", role: "User", email: "alice@insegus-enterprise.internal" },
    { id: 3, username: "bob", password: "bobP@ssw0rd", role: "User", email: "bob@insegus-enterprise.internal" }
];

const mockProducts = [
    { id: 101, name: "Servidor Seguro INSEGUS", description: "Appliance de seguridad perimetral para Kubernetes", price: 4500.0 },
    { id: 102, name: "Licencia SIEM Enterprise", description: "Plataforma de gestión de eventos e incidentes", price: 12000.0 },
    { id: 103, name: "Token Criptográfico Hardware", description: "Autenticación FIDO2 / WebAuthn para desarrolladores", price: 85.0 }
];

let db;
try {
    const sqlite3 = require('sqlite3').verbose();
    db = new sqlite3.Database(':memory:');
    db.serialize(() => {
        db.run("CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, email TEXT)");
        db.run("CREATE TABLE products (id INTEGER PRIMARY KEY, name TEXT, description TEXT, price REAL)");
        const stmtUser = db.prepare("INSERT INTO users VALUES (?, ?, ?, ?, ?)");
        mockUsers.forEach(u => stmtUser.run(u.id, u.username, u.password, u.role, u.email));
        stmtUser.finalize();
        const stmtProd = db.prepare("INSERT INTO products VALUES (?, ?, ?, ?)");
        mockProducts.forEach(p => stmtProd.run(p.id, p.name, p.description, p.price));
        stmtProd.finalize();
    });
} catch (e) {
    console.log("[i] Usando driver SQL en memoria con soporte de inyección dinámico");
    db = {
        get: (query, params, cb) => {
            if (typeof params === 'function') { cb = params; params = []; }
            const q = query.toLowerCase();
            if (q.includes("or '1'='1") || q.includes("or 1=1") || q.includes("admin'")) {
                return cb(null, mockUsers[0]);
            }
            if (params && params.length > 0) {
                const u = mockUsers.find(x => x.id == params[0]);
                return cb(null, u);
            }
            const match = mockUsers.find(x => query.includes(`'${x.username}'`) && query.includes(`'${x.password}'`));
            return cb(null, match);
        },
        all: (query, params, cb) => {
            if (typeof params === 'function') { cb = params; params = []; }
            return cb(null, mockProducts);
        }
    };
}

// ============================================================================
// #03 — SQL INJECTION NO LOGIN (OWASP A03 · CWE-89)
// Ataque: username = "admin' OR '1'='1' --" faz login como admin sem senha.
// Correção: usar Prepared Statements (`WHERE username = ? AND password = ?`).
// ============================================================================
app.post('/api/login', (req, res) => {
    const username = req.body.username || '';
    const password = req.body.password || '';
    const query = `SELECT id, username, role, email FROM users WHERE username = '${username}' AND password = '${password}'`;

    console.log(`[SQL EXEC] ${query}`);

    db.get(query, (err, row) => {
        if (err) {
            return res.status(500).json({ error: "Database error", details: err.message });
        }
        if (row) {
            const token = jwt.sign({ id: row.id, role: row.role }, JWT_SECRET, { expiresIn: '2h' });
            return res.json({ status: "success", message: "Autenticado con éxito", user: row, token });
        }
        return res.status(401).json({ status: "error", message: "Credenciales inválidas" });
    });
});

// ============================================================================
// #04 — XSS REFLETIDO + SQL INJECTION NA BUSCA (OWASP A03 · CWE-79 / CWE-89)
// Ataque: GET /api/search?q=<script>alert(1)</script> executa JS no navegador.
// Correção: escapar caracteres HTML (&lt;, &gt;) e usar SQL parametrizado.
// ============================================================================
app.get('/api/search', (req, res) => {
    const queryTerm = req.query.q || '';
    const sql = `SELECT * FROM products WHERE name LIKE '%${queryTerm}%' OR description LIKE '%${queryTerm}%'`;

    db.all(sql, (err, rows) => {
        if (err) {
            return res.status(500).send(`<h3>Error de base de datos:</h3><pre>${err.message}</pre>`);
        }
        const html = `
            <html>
            <head><title>Resultados de Búsqueda - Catálogo INSEGUS</title></head>
            <body style="font-family: Arial, sans-serif; padding: 20px;">
                <h1>Catálogo de Productos</h1>
                <p>Mostrando resultados para el término: <strong>${queryTerm}</strong></p>
                <div id="results">
                    <ul>
                        ${rows.map(r => `<li><strong>${r.name}</strong> (${r.price} €) - ${r.description}</li>`).join('')}
                    </ul>
                </div>
                <a href="/">Volver al portal</a>
            </body>
            </html>
        `;
        res.setHeader('Content-Type', 'text/html');
        return res.send(html);
    });
});

// ============================================================================
// #05 — EVAL INJECTION / EXECUÇÃO REMOTA DE CÓDIGO (OWASP A03 · CWE-95)
// Ataque: enviar código JS em `formula` executa comandos arbitrários no servidor.
// Correção: nunca usar eval(); converter com Number(formula) e validar intervalo.
// ============================================================================
app.post('/api/calculate-discount', (req, res) => {
    const { formula, price } = req.body;
    try {
        const discount = eval(`(${price}) * (${formula})`);
        res.json({ original: price, discounted: price - discount, formulaApplied: formula });
    } catch (e) {
        res.status(400).json({ error: "Fórmula inválida", details: e.message });
    }
});

// ============================================================================
// #06 — SSRF: SERVER-SIDE REQUEST FORGERY (OWASP A10 · CWE-918)
// Ataque: ?url=http://169.254.169.254/latest/meta-data/ lê segredos da nuvem.
// Correção: validar domínio numa allowlist e bloquear IPs privados (RFC1918).
// ============================================================================
app.get('/api/preview-avatar', async (req, res) => {
    const imageUrl = req.query.url;
    if (!imageUrl) {
        return res.status(400).json({ error: "Falta parámetro url" });
    }
    try {
        const response = await axios.get(imageUrl, { timeout: 3000, responseType: 'arraybuffer' });
        res.set('Content-Type', response.headers['content-type'] || 'image/png');
        return res.send(response.data);
    } catch (err) {
        return res.status(502).json({ error: "Error al descargar recurso", details: err.message });
    }
});

// ============================================================================
// #07 — IDOR: BROKEN ACCESS CONTROL (OWASP A01 · CWE-639)
// Ataque: qualquer pessoa sem token consulta /api/user/1 e vê dados do admin.
// Correção: exigir middleware JWT e validar req.user.id === userId (ou role admin).
// ============================================================================
app.get('/api/user/:id', (req, res) => {
    const userId = req.params.id;
    db.get("SELECT id, username, role, email FROM users WHERE id = ?", [userId], (err, row) => {
        if (err) return res.status(500).json({ error: err.message });
        if (!row) return res.status(404).json({ error: "Usuario no encontrado" });
        return res.json(row);
    });
});

// ============================================================================
// #08 — OS COMMAND INJECTION (OWASP A03 · CWE-78)
// Quem pega: Semgrep (p/javascript + p/owasp-top-ten) e ZAP ativo.
// Ataque: ?host=127.0.0.1;cat /etc/passwd executa comandos do sistema operacional!
// Correção: usar `execFile('ping', ['-c', '1', host])` com validação regex estrita.
// ============================================================================
app.get('/api/ping', (req, res) => {
    const host = req.query.host;
    if (!host) {
        return res.status(400).json({ error: "Falta parámetro host" });
    }
    // VULNERÁVEL: interpola entrada do usuário direto numa shell (cmd/sh)
    const cmd = process.platform === 'win32' ? `ping -n 1 ${host}` : `ping -c 1 ${host}`;
    exec(cmd, { timeout: 3000 }, (err, stdout, stderr) => {
        if (err) {
            return res.status(500).json({ error: "Ping falló", stderr: stderr || err.message });
        }
        return res.json({ host, output: stdout });
    });
});

// ============================================================================
// #09 — PATH TRAVERSAL / DIRECTORY TRAVERSAL (OWASP A01 · CWE-22)
// Quem pega: Semgrep (p/javascript) e OWASP ZAP full-scan.
// Ataque: ?file=../../etc/passwd ou ?file=../server.js lê arquivos fora de public/!
// Correção: usar path.basename(file) e verificar se o caminho resolvido começa
// com o diretório base permitido (baseDir).
// ============================================================================
app.get('/api/download', (req, res) => {
    const file = req.query.file;
    if (!file) {
        return res.status(400).json({ error: "Falta parámetro file" });
    }
    // VULNERÁVEL: path.join permite "../" escapar da pasta public/
    const targetPath = path.join(__dirname, 'public', file);
    try {
        const content = fs.readFileSync(targetPath, 'utf8');
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        return res.send(content);
    } catch (err) {
        return res.status(404).json({ error: "Archivo no encontrado", path: targetPath });
    }
});

// ============================================================================
// #10 — OPEN REDIRECT (OWASP A01 · CWE-601)
// Quem pega: Semgrep (p/owasp-top-ten) e OWASP ZAP.
// Ataque: /api/redirect?next=https://site-phishing.com redireciona vítimas
// usando o domínio confiável da empresa.
// Correção: permitir apenas caminhos relativos que comecem com "/" (sem "//").
// ============================================================================
app.get('/api/redirect', (req, res) => {
    const nextUrl = req.query.next || '/';
    // VULNERÁVEL: redireciona para qualquer URL externa sem validação
    return res.redirect(nextUrl);
});

// ============================================================================
// #11 — CRIPTOGRAFIA FRACA: HASH MD5 SEM SALT (OWASP A02 · CWE-327)
// Quem pega: Semgrep (p/javascript + p/owasp-top-ten).
// Por que é perigoso: MD5 é quebrado em milissegundos por rainbow tables/GPU.
// Correção: usar bcrypt, scrypt ou Argon2id com salt único por senha.
// ============================================================================
app.post('/api/hash-password', (req, res) => {
    const { password } = req.body || {};
    if (!password) {
        return res.status(400).json({ error: "Falta parámetro password" });
    }
    // VULNERÁVEL: algoritmo MD5 obsoleto e sem salt
    const weakHash = crypto.createHash('md5').update(String(password)).digest('hex');
    return res.json({ algorithm: "MD5", hash: weakHash });
});

// ============================================================================
// #12 — PROTOTYPE POLLUTION VIA LODASH.MERGE (OWASP A08 · CWE-1321)
// Quem pega: Trivy SCA (CVE-2019-10744 / CVE-2020-8203 em lodash@4.17.15) + SAST.
// Ataque: enviar {"__proto__": {"isAdmin": true}} polui o protótipo global de
// todos os objetos JS no processo Node.js!
// Correção: atualizar lodash >= 4.17.21 e validar/rejeitar chaves __proto__/constructor.
// ============================================================================
app.post('/api/profile/preferences', (req, res) => {
    const userPrefs = { theme: 'light', notifications: true };
    // VULNERÁVEL: _.merge em lodash@4.17.15 aceita payloads de Prototype Pollution
    const merged = _.merge(userPrefs, req.body || {});
    return res.json({ status: "updated", preferences: merged });
});

// ============================================================================
// #13 — COOKIE DE SESSÃO INSEGURO (OWASP A05/A07 · CWE-614 / CWE-1004)
// Quem pega: OWASP ZAP (passivo e ativo) + Semgrep.
// O erro: emitir cookie de sessão sem `httpOnly: true` (JavaScript/XSS rouba),
// sem `secure: true` (trafega em HTTP plano) e sem `sameSite: 'strict'` (CSRF).
// ============================================================================
app.post('/api/session', (req, res) => {
    const username = (req.body && req.body.username) || 'guest';
    const sessionToken = Buffer.from(`${username}:${Date.now()}`).toString('base64');
    // VULNERÁVEL: faltam flags HttpOnly, Secure e SameSite
    res.cookie('insegus_sid', sessionToken, {
        httpOnly: false,
        secure: false
    });
    return res.json({ status: "session_created", user: username });
});

// ============================================================================
// #14 — VAZAMENTO DE STACK TRACE E VERSÕES INTERNAS (OWASP A05/A09 · CWE-209)
// Quem pega: OWASP ZAP (Application Error Disclosure) + revisão de hardening.
// O erro: expor pilha de execução (caminhos de arquivo no servidor, versão do
// Node.js e plataforma) diretamente na resposta HTTP 500 para o cliente.
// Correção: logar detalhes só internamente e devolver erro genérico ao usuário.
// ============================================================================
app.get('/api/debug-error', (req, res) => {
    try {
        throw new Error("Simulated internal database driver failure in /app/server.js");
    } catch (err) {
        // VULNERÁVEL: envia stack trace completo e metadados do runtime na resposta
        return res.status(500).json({
            error: err.message,
            stack: err.stack,
            nodeVersion: process.version,
            platform: process.platform
        });
    }
});

// ============================================================================
// #15 — LOG INJECTION / FORJAMENTO DE LOGS (OWASP A09/A04 · CWE-117)
// O erro: gravar entrada crua do usuário no log sem remover quebras de linha
// (\r\n), permitindo que um atacante injete linhas falsas de auditoria!
// Correção: sanitizar `\r` e `\n` e usar logs estruturados em JSON.
// ============================================================================
app.post('/api/audit-note', (req, res) => {
    const note = (req.body && req.body.note) || '';
    const user = (req.body && req.body.user) || 'anonymous';
    // VULNERÁVEL: concatenação direta no log sem sanitizar CRLF (\r\n)
    console.log(`[AUDIT] user=${user} note=${note}`);
    return res.status(201).json({ status: "logged", user, note });
});

// ============================================================================
// HEALTH CHECK (Usado pelo Docker, Kubernetes e pelo Pipeline antes do ZAP)
// ============================================================================
app.get('/health', (req, res) => {
    res.status(200).json({ status: "UP", timestamp: new Date().toISOString() });
});

if (require.main === module) {
    app.listen(PORT, '0.0.0.0', () => {
        console.log(`[INSEGUS] Microservicio vulnerable (15 OWASP Top 10) en http://0.0.0.0:${PORT}`);
    });
}

module.exports = app;
