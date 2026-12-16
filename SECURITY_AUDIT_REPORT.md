# Relatório de Auditoria de Segurança — GlobalSOC

Auditoria em cinco passagens sobre o código existente (16/12/2026).
Evidência = arquivo/teste; severidade = impacto se exposto à internet.

## 1. Arquitetura e acesso
- **Alta** — Sem autenticação por padrão: `POST /api/collect` aberto.
  Correção: RBAC por token + MFA TOTP de admin (opt-in por ambiente);
  sem tokens = laboratório, documentado. Residual: padrão continua aberto.
- **Média** — Sem rate limiting. Correção: janela por IP/rota em memória.
  Residual: por processo.

## 2. Aplicação, APIs, conectores, dependências
- **Alta** — Redirect de fonte podia sair da allowlist (SSRF). Correção:
  redirect revalidado; credencial/porta não padrão recusadas.
- **Média** — XML de feed sem trava anti-XXE. Correção: DOCTYPE/ENTITY
  recusados; resposta acima do teto vira erro (não truncamento silencioso).
- **Média** — Sem headers de segurança/CSP. Correção: middleware + testes.
- **Baixa** — Busca sem limite de tamanho. Correção: `q` até 200 chars.
- Dependências: FastAPI/Uvicorn (+psycopg/httpx opcionais); CI com testes,
  compileall e pip-audit. Residual: sem lockfile com hashes.

## 3. LGPD/GDPR/jurídico
- IP do globo pode ser dado pessoal: mitigado por não persistir e agregar.
- Direitos do titular, DPO, RIPD, transferência internacional e licenças
  por fonte: pendentes de avaliação jurídica (ver matriz). Nada declarado
  como conforme.

## 4. Governança e ciclo de vida dos dados
- Proveniência/hash/dedup já existiam; faltavam inventário, classificação,
  retenção/expurgo e auditoria. Correção: `governance.py`, `audit_events`
  encadeado, expurgo dry-run, painel com qualidade real.
- Licença por fonte não registrada (SEC-11, pendente).

## 5. IA, previsões e agentes
- Sem LLM/agentes; score explicável com incerteza. Prompt injection de
  conteúdo externo sinalizado, nunca executado. Backtesting pendente —
  nenhuma precisão é declarada.

Testes: `tests/test_governance.py` (15) + suíte completa verde
(4 de integração PostgreSQL pulados sem banco de teste).
