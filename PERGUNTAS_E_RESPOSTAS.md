# Perguntas e Respostas — 01 INSEGUS Microservice (Node.js / Express)

Guia específico de estudo e defesa oral para o projeto **`01-insegus-microservice`**.

---

### 1. Qual é a aplicação analisada neste projeto e por que ela foi construída assim?
É o microsserviço **`insegus-vulnerable-microservice`** (`app/server.js`), escrito em **Node.js + Express (`4.16.1`)** com banco SQLite (e fallback em memória), empacotado em Docker e com manifestos Kubernetes. Ele simula exatamente o cenário do enunciado da INSEGUS (migração para microsserviços em contêineres) e concentra falhas nas 4 camadas: código próprio (SQLi, `eval()`, XSS, SSRF, segredos), dependências antigas (`axios@0.21.1`, `lodash@4.17.15`, `jsonwebtoken@8.5.1`), IaC (`root`, `privileged: true`, `SYS_ADMIN`) e cabeçalhos HTTP ausentes.

### 2. Por que o Semgrep usa `--config p/javascript --config p/owasp-top-ten --config config/.semgrep.yml`?
Para combinar **regras oficiais da indústria** (`p/javascript` e `p/owasp-top-ten`, cobrindo padrões reais de segurança JavaScript/Express e OWASP Top 10) com **regras personalizadas** da equipe (`config/.semgrep.yml`, adaptadas às políticas internas da INSEGUS, como detecção de `cors({ origin: '*' })` e consultas SQL concatenadas no objeto `db`). Isso evita a crítica de um scanner "combinado apenas com regras próprias".

### 3. Como o OWASP ZAP funciona aqui sem nenhum script simulado?
O job `4. Staging & DAST (OWASP ZAP)` sobe o microsserviço real com `docker compose up -d --build`, verifica `/health == UP` e dispara o contêiner oficial `ghcr.io/zaproxy/zaproxy:stable` executando `zap-full-scan.py` (ataque passivo + ativo real) contra `http://127.0.0.1:3000`, gerando nativamente `zap_report.xml`, `zap_report.json` e `zap_report.html`. O XML oficial é enviado direto para o parser `ZAP Scan` do DefectDojo.

### 4. Por que o Gate A é "Modo Aviso" e o Gate B é "Bloqueante"?
Se o Gate A travasse o pipeline logo após SAST/SCA/IaC, o microsserviço vulnerável nunca subiria em *staging* e o **OWASP ZAP (DAST)** jamais rodaria. Por isso o Gate A usa `continue-on-error: true` (informa no PR/Summary e segue), enquanto o Gate B roda **após o DefectDojo** com tolerância zero para `Críticas > 0`, `Altas > 0` e limite de `Médias ≤ 10`, abortando com `exit 1` e impedindo o `7. Deploy Producción`.

### 5. Como o Falso Positivo marcado no DefectDojo afeta o Quality Gate B?
O script `scripts/defectdojo_import.py` importa os 4 relatórios via `POST /api/v2/reimport-scan/`, marca o achado de CORS (`CWE-942`) como `false_p: true, active: false` com justificativa técnica (serviço interno `ClusterIP` autenticado por Bearer JWT, sem cookies de sessão) e exporta `defectdojo_consolidated.json`. No job 6, `scripts/quality_gate.py --defectdojo` lê `by_severity_active` (somente vulnerabilidades ativas pós-triagem), excluindo automaticamente falsos positivos e achados mitigados.

### 6. Por que os segredos hardcoded em `app/server.js` não violam a regra "sin credenciales en el repositorio"?
Porque os valores em `app/server.js` (`INSEGUS_HARDCODED_JWT_SECRET_KEY_PROD_2026!`, `AKIAIOSFODNN7EXAMPLE`) são **strings fictícias de exemplo** (o próprio ID da AWS é o exemplo oficial da documentação da AWS) colocadas de propósito para testar a detecção SAST (`CWE-798`). Já as credenciais reais do pipeline (`DEFECTDOJO_URL` e `DEFECTDOJO_API_KEY`) nunca entram no código — são injetadas apenas via **GitHub Actions Secrets** (`${{ secrets.* }}`).

### 7. Como demonstrar uma execução que PASSA no Gate B além da que falha?
Basta criar uma branch `fix/remediation`, parametrizar o SQL em `app/server.js`, substituir `eval()` por cálculo numérico seguro, mover segredos para variáveis de ambiente, atualizar `package.json` (`npm audit fix`), definir `USER node` + `HEALTHCHECK` no `Dockerfile` e `privileged: false` / `runAsNonRoot: true` no `deployment.yaml`. Ao dar `push`, o `reimport-scan` com `close_old_findings=true` marca os achados antigos como `Mitigated` no DefectDojo e o Gate B termina com `exit 0`.
