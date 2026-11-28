# 01 — INSEGUS Microservice (Node.js / Express)

Laboratório DevSecOps completo **sem mocks**, construído sobre um microsserviço Node.js/Express intencionalmente vulnerável com contêiner Docker e manifestos Kubernetes.

## Stack e Ferramentas Escolhidas

| Camada | Ferramenta | O que analisa neste projeto | Relatório (artefato) |
| :--- | :--- | :--- | :--- |
| **Testes** | `node --test` | 15 testes unitários reais em `app/tests/server.test.js` | Log CI |
| **SAST** | **Semgrep CE** (`p/javascript`, `p/owasp-top-ten` + `config/.semgrep.yml`) | SQLi (`CWE-89`), `eval()` (`CWE-95`), segredos (`CWE-798`), CORS (`CWE-942`) | `semgrep_report.json` / `.sarif` |
| **SCA** | **Trivy `fs`** (`vuln,secret`) | CVEs diretos e transitivos em `app/package-lock.json` (`axios`, `lodash`, `jsonwebtoken`) | `trivy_sca_report.json` |
| **IaC** | **Trivy `config`** | `app/Dockerfile` (`root`, `chmod 777`) e `app/kubernetes/` (`privileged: true`, `SYS_ADMIN`) | `trivy_iac_report.json` |
| **DAST** | **OWASP ZAP** (`zap-full-scan.py` real em Docker) | Ataque ativo + passivo em `http://127.0.0.1:3000` (SQLi, XSS, cabeçalhos HTTP) | `zap_report.xml` / `.json` / `.html` |
| **ASPM** | **OWASP DefectDojo API v2** | Ingestão automática via `/api/v2/reimport-scan/`, deduplicação, triagem e exportação | `defectdojo_consolidated.json` |

## Quality Gates
- **Gate A (Modo Aviso):** após SAST/SCA/IaC (`continue-on-error: true`). Permite subir *staging* e rodar OWASP ZAP.
- **Gate B (Bloqueante):** após DefectDojo. Avalia `by_severity_active` pós-triagem (ou os 4 relatórios reais se secrets não estiverem configurados). Regra: **`Críticas ≤ 0`, `Altas ≤ 0`, `Médias ≤ 10`** ➜ `exit 1` em caso de violação.

## Diagramas (Objetivo 1)
- **1.a Arquitetura do Pipeline:** [`diagramas/1a_pipeline_devsecops.svg`](./diagramas/1a_pipeline_devsecops.svg)
- **1.b Fluxo ante uma Vulnerabilidade:** [`diagramas/1b_flujo_vulnerabilidad.svg`](./diagramas/1b_flujo_vulnerabilidad.svg)

## Como executar
1. **Testes unitários locais (Windows/Linux):**
   ```bash
   cd app
   npm install --legacy-peer-deps --ignore-scripts
   npm test
   ```
2. **Pipeline completo no GitHub Actions:** crie um repositório no GitHub com esta pasta, configure os Secrets `DEFECTDOJO_URL` e `DEFECTDOJO_API_KEY` (opcional, mas obrigatório para entrega nota A) e faça `git push` para `main`.
3. **Como provar execução VERDE (além da vermelha):** crie uma branch `fix/remediation`, corrija `app/server.js`, atualize `app/package.json` e endureça `Dockerfile`/`deployment.yaml` → o Gate B aprovará com `exit 0` e o DefectDojo fechará os achados como `Mitigated`.

## Estudo e Defesa
Consulte [`PERGUNTAS_E_RESPOSTAS.md`](./PERGUNTAS_E_RESPOSTAS.md) para perguntas e respostas específicas deste projeto.
