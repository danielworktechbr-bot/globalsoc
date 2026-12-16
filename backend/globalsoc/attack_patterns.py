"""Padrões de ataque — classificação defensiva e explicável do corpus coletado.

Classifica publicações já coletadas (título/resumo) por regras transparentes
de palavras-chave PT/EN, devolvendo o termo casado como evidência.

Limites honestos: isto é classificação por palavras-chave sobre o corpus
coletado das fontes operacionais — NÃO é telemetria global, NÃO mede a
frequência real de ataques no mundo e NÃO é previsão. Uma publicação pode
casar com mais de um padrão (multi-rótulo) ou com nenhum. Termo presente
não prova que o ataque descrito ocorreu contra um alvo específico; pode ser
guia de defesa, pesquisa ou notícia. O objetivo é orientar DETECÇÃO e
MITIGAÇÃO (melhorar a defesa), nunca a eficácia de ataques.
"""
import re
import unicodedata

METHOD = "keyword-rules-v0.1"
NOTE = (
    "Classificação por palavras-chave (PT/EN) sobre título/resumo das "
    "publicações coletadas das fontes operacionais. Não é telemetria "
    "global, não mede frequência real de ataques e não é previsão. "
    "Contagens refletem o corpus coletado, não a internet."
)

# Taxonomia defensiva. "terms" são frases literais casadas sem acento/caixa,
# com fronteira de palavra. Termos genéricos demais (ex.: "vulnerabilidade"
# sozinha = divulgação, não exploração; "golpe" sozinho) ficam de fora de
# propósito para não inflar contagens.
PATTERNS = (
    {
        "id": "ddos",
        "name": "DDoS / negação de serviço",
        "description": "Inundação distribuída para derrubar ou degradar um serviço (site, API, rede).",
        # "denial of service" solto NÃO entra: em advisory ele descreve
        # impacto hipotético ("could cause denial of service"), não ataque.
        "terms": ("ddos", "distributed denial of service",
                  "denial of service attack", "denial-of-service attack",
                  "ataque de negacao de servico",
                  "ataques de negacao de servico", "dos attack",
                  "ataque dos", "syn flood", "udp flood", "http flood"),
        "detection_signals": [
            "Pico súbito de requisições/pacotes muito acima da linha de base do serviço",
            "Muitos IPs de origem distintos com padrões idênticos de requisição",
            "Latência e erros 5xx subindo juntos, sem deploy ou campanha que explique",
            "Saturação de banda/conexões no balanceador ou no provedor",
        ],
        "mitigations": [
            "CDN/WAF com absorção e rate-limit por IP, rota e comportamento",
            "Cache de conteúdo estático e páginas de contingência leves",
            "Plano com o provedor/ISP: contato de mitigação e blackholing seletivo",
            "Alertas por desvio da linha de base e runbook de resposta ensaiado",
        ],
        "mitre": [{"id": "T1498", "name": "Network Denial of Service", "tactic": "Impact"},
                  {"id": "T1499", "name": "Endpoint Denial of Service", "tactic": "Impact"}],
        "limitations": "Feeds de pesquisa/CERT falam pouco de DDoS e 'denial of service' solto (impacto hipotético em advisory) não conta; contagem baixa aqui não significa ataque raro no mundo.",
    },
    {
        "id": "privilege-escalation",
        "name": "Escalação de privilégio",
        "description": "Atacante já dentro (ou com acesso limitado) obtém permissões maiores, ex.: usuário comum virando administrador/root.",
        "terms": ("privilege escalation", "escalacao de privilegio",
                  "escalada de privilegios", "elevation of privilege",
                  "elevacao de privilegio", "privesc", "gain root",
                  "root access", "acesso root", "virar administrador",
                  "escalate privileges", "escalar privilegios"),
        "detection_signals": [
            "Processo comum gerando shell/processo como SYSTEM/root sem motivo",
            "Uso anômalo de sudo, runas ou binários SUID fora do padrão do usuário",
            "Mudança inesperada de grupo/permissão de conta (ex.: entrou em Domain Admins)",
            "EDR alertando exploração de driver/serviço privilegiado (BYOVD)",
        ],
        "mitigations": [
            "Menor privilégio: contas diárias sem admin; elevação só via PAM/JIT com aprovação",
            "Patch prioritário de falhas de elevação (KEV) em endpoints e servidores",
            "Remover SUID/serviços privilegiados desnecessários; revisar permissões de arquivos",
            "Monitorar criação de contas e mudança de grupos privilegiados",
        ],
        "mitre": [{"id": "TA0004", "name": "Privilege Escalation", "tactic": "tática"},
                  {"id": "T1068", "name": "Exploitation for Privilege Escalation", "tactic": "Privilege Escalation"}],
        "limitations": "Advisories descrevem impacto potencial ('pode permitir elevação') sem usar os termos acima; esses casos não são contados.",
    },
    {
        "id": "phishing",
        "name": "Phishing / engenharia social",
        "description": "Mensagem ou página falsa (e-mail, SMS, ligação, site clonado) para roubar credenciais, dinheiro ou instalar malware.",
        "terms": ("phishing", "spear phishing", "spear-phishing", "vishing",
                  "smishing", "phishing link", "link de phishing",
                  "pagina falsa de login", "site falso de login",
                  "e-mail falso", "email falso", "mensagem falsa do banco"),
        "detection_signals": [
            "Remetente/domínio parecido com o legítimo (typosquatting, subdomínio enganoso)",
            "Urgência + pedido de senha, código ou pagamento fora do canal oficial",
            "Link encurtado ou destino diferente do texto exibido",
            "Relatos repetidos de usuários sobre a mesma mensagem (botão de reportar)",
        ],
        "mitigations": [
            "MFA resistente a phishing (passkeys/FIDO2) nas contas críticas",
            "SPF/DKIM/DMARC e filtro anti-phishing no e-mail; bloqueio de domínios novos",
            "Treinamento curto e recorrente + botão de reportar sem punição",
            "Regra de ouro: confirmar pedido de Pix/senha por outro canal antes de agir",
        ],
        "mitre": [{"id": "T1566", "name": "Phishing", "tactic": "Initial Access"},
                  {"id": "T1598", "name": "Phishing for Information", "tactic": "Reconnaissance"}],
        "limitations": "'Golpe/scam' genérico não conta: sem termo de phishing, a publicação fica fora, mesmo sendo fraude.",
    },
    {
        "id": "bomber-abuse",
        "name": "Bomber / abuso de SMS, ligações e e-mail",
        "description": "Rajada automatizada de SMS, ligações ou e-mails contra uma vítima (assédio, distração para fraude, esgotar caixa/celular).",
        "terms": ("sms bomber", "call bomber", "sms bombing", "call bombing",
                  "email bombing", "e-mail bombing", "bombardeio de sms",
                  "bombardeio de mensagens", "chuva de sms", "flood de sms",
                  "spam de sms", "spam de ligacoes", "wangiri", "one-ring",
                  "inbox flooded", "caixa de entrada inundada"),
        "detection_signals": [
            "Dezenas/centenas de SMS, ligações ou e-mails de cadastro em minutos",
            "Mensagens de confirmação de serviços que a vítima nunca pediu",
            "Rajada coincidindo com tentativa de fraude (distração enquanto o golpe ocorre)",
        ],
        "mitigations": [
            "Rate-limit e CAPTCHA em formulários de cadastro/recuperação que disparam SMS/e-mail",
            "Filtro anti-spam e regras de quarentena para rajadas de remetentes novos",
            "Para a vítima: não retornar ligações desconhecidas, silenciar/filtrar, registrar evidências e reportar à operadora/ANATEL",
            "Alertar a equipe: rajada pode mascarar fraude simultânea — verificar contas e Pix",
        ],
        "mitre": [],
        "mitre_note": "Sem técnica MITRE ATT&CK direta e defensável para abuso de SMS/ligações contra pessoa; não forçamos mapeamento.",
        "limitations": "Feeds de segurança raramente cobrem bombers; ausência no corpus não significa ausência do abuso.",
    },
    {
        "id": "ransomware",
        "name": "Ransomware / extorsão digital",
        "description": "Criptografia (e muitas vezes roubo) de dados com pedido de resgate para restaurar ou não vazar.",
        "terms": ("ransomware", "double extortion", "dupla extorsao",
                  "resgate digital", "criptografa os arquivos",
                  "arquivos criptografados", "ransom note",
                  "nota de resgate"),
        "detection_signals": [
            "Renomeação/criptografia em massa de arquivos em pouco tempo",
            "Apagamento de cópias de sombra (vssadmin) e desativação de antivírus/backup",
            "Nota de resgate em várias pastas; tráfego de exfiltração antes da criptografia",
        ],
        "mitigations": [
            "Backup 3-2-1 com cópia offline/imutável e restauração testada",
            "Segmentação de rede e menor privilégio para conter a propagação",
            "EDR + patch de acesso remoto (VPN/RDP) e MFA em tudo que é externo",
            "Plano de resposta: isolar, preservar evidências, não pagar sem orientação especializada/jurídica",
        ],
        "mitre": [{"id": "T1486", "name": "Data Encrypted for Impact", "tactic": "Impact"}],
        "limitations": "Grupos de 'extorsão' sem menção a ransomware/criptografia não são contados, mesmo podendo ser o mesmo fenômeno.",
    },
    {
        "id": "credential-theft-reuse",
        "name": "Roubo / reuso de credenciais",
        "description": "Senhas roubadas, vazadas ou adivinhadas em massa (credential stuffing, spraying, força bruta) para invadir contas.",
        "terms": ("credential stuffing", "credential theft", "credential dumping",
                  "credential reuse", "roubo de credenciais",
                  "reuso de credenciais", "senhas vazadas",
                  "vazamento de senhas", "password spraying",
                  "brute force", "forca bruta", "account takeover",
                  "sequestro de conta", "infostealer", "stealer de senhas"),
        "detection_signals": [
            "Muitas tentativas de login de IPs/ASN incomuns, com poucos acertos",
            "Login bem-sucedido logo após sequência de falhas, de país/dispositivo novo",
            "Credenciais da empresa aparecendo em vazamentos públicos",
        ],
        "mitigations": [
            "MFA em tudo (passkeys quando possível) e senhas únicas via gerenciador",
            "Rate-limit, CAPTCHA e bloqueio progressivo em login; alertas de login anômalo",
            "Monitorar vazamentos e forçar troca de senha exposta",
            "SSO com políticas de risco (dispositivo, localização, horário)",
        ],
        "mitre": [{"id": "TA0006", "name": "Credential Access", "tactic": "tática"},
                  {"id": "T1110.004", "name": "Brute Force: Credential Stuffing", "tactic": "Credential Access"},
                  {"id": "T1078", "name": "Valid Accounts", "tactic": "Initial Access/Persistence"}],
        "limitations": "'Infostealer' também casa com malware (multi-rótulo): a mesma publicação pode contar nos dois padrões.",
    },
    {
        "id": "vulnerability-exploitation",
        "name": "Exploração de vulnerabilidade",
        "description": "Falha conhecida ou zero-day sendo explorada de fato (não só divulgada) para invadir sistemas.",
        "terms": ("actively exploited", "known exploited", "exploited in the wild",
                  "active exploitation", "exploracao ativa",
                  "sendo explorada", "explorada ativamente",
                  "falha explorada", "vulnerabilidade explorada",
                  "zero-day", "zero day", "0-day", "dia zero",
                  "exploiting", "exploited", "explorando a falha"),
        "detection_signals": [
            "CVE do seu inventário entrando no CISA KEV ou com EPSS alto",
            "Requisições anômalas ao serviço vulnerável (payloads, erros 500 em sequência)",
            "Processo do serviço gerando shell/conexão externa inesperada",
        ],
        "mitigations": [
            "Inventário de ativos + patch priorizado por KEV/EPSS/CVSS (ver priorização do GlobalSOC)",
            "WAF/virtual patching e reduzir exposição: nada interno direto na internet",
            "Segmentação e menor privilégio para limitar o dano pós-exploração",
            "Monitorar logs do serviço exposto e alertar por comportamento anômalo",
        ],
        "mitre": [{"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
                  {"id": "T1203", "name": "Exploitation for Client Execution", "tactic": "Execution"}],
        "limitations": "Divulgação de vulnerabilidade sem sinal de exploração não conta; advisory hipotético ('pode permitir') também não.",
    },
    {
        "id": "malware",
        "name": "Malware (trojan, backdoor, stealer…)",
        "description": "Software malicioso em geral: trojan, backdoor, infostealer, spyware, downloader e afins.",
        "terms": ("malware", "infostealer", "backdoor", "trojan", "rootkit",
                  "spyware", "keylogger", "software malicioso",
                  "codigo malicioso", "malicious software",
                  "remote access trojan", "downloader malicioso"),
        "detection_signals": [
            "EDR/antivírus alertando hash/comportamento conhecido ou suspeito",
            "Processo novo com conexão externa periódica (beaconing C2)",
            "Persistência nova: tarefa agendada, serviço ou chave Run desconhecidos",
        ],
        "mitigations": [
            "EDR atualizado, allowlist de aplicativos em estações críticas",
            "Bloquear macros e anexos executáveis no e-mail; baixar só de fonte oficial",
            "Patch de navegador/SO e menor privilégio para o malware não virar admin",
            "Isolar host suspeito e preservar evidências antes de formatar",
        ],
        "mitre": [],
        "mitre_note": "Malware é categoria ampla, sem uma técnica única defensável; o mapeamento depende do comportamento (ex.: T1204 User Execution). Não forçamos um ID genérico.",
        "limitations": "Famílias citadas só pelo nome (sem dizer 'malware/backdoor/etc.') não são detectadas por regra de palavra-chave.",
    },
)

_PATTERNS_BY_ID = {p["id"]: p for p in PATTERNS}
_COMPILED = {
    p["id"]: [(term, re.compile(r"(?<![a-z0-9])" + re.escape(term) + r"(?![a-z0-9])"))
              for term in p["terms"]]
    for p in PATTERNS
}


def _normalize(text):
    """Minúsculas sem acentos, para casar PT/EN de forma transparente."""
    decomposed = unicodedata.normalize("NFKD", str(text or "").lower())
    return "".join(c for c in decomposed if not unicodedata.combining(c))


_NEGATIONS = ("none", "not", "never", "no evidence", "nao", "nunca",
              "nenhuma", "nenhum", "sem evidencia")


def _has_non_negated_match(regex, text):
    """True se há casamento sem negação antes, na mesma frase.

    Evita contar 'None of the vulnerabilities are labeled as already
    exploited' como exploração. Heurística simples e declarada: olha até
    o início da frase (máx. 120 chars); negação em frase anterior não
    suprime o casamento.
    """
    for m in regex.finditer(text):
        start = max(0, m.start() - 120)
        for delim in (".", ";", ":", "\n"):
            start = max(start, text.rfind(delim, 0, m.start()) + 1)
        window = text[start:m.start()]
        if not any(re.search(r"(?<![a-z0-9])" + re.escape(n) + r"(?![a-z0-9])",
                             window) for n in _NEGATIONS):
            return True
    return False


def classify_text(title, summary=""):
    """Classifica um texto. Retorna [{pattern_id, matched_terms, confidence}].

    matched_terms: [{"term": termo, "field": "title"|"summary"}] — a evidência.
    confidence: "alta" se algum termo casou no título, senão "média"
    (só no resumo). É confiança da regra de palavra-chave, não do fato.
    """
    fields = (("title", _normalize(title)), ("summary", _normalize(summary)))
    out = []
    for pattern in PATTERNS:
        matched = []
        for term, regex in _COMPILED[pattern["id"]]:
            for field, text in fields:
                if _has_non_negated_match(regex, text):
                    matched.append({"term": term, "field": field})
                    break
        if matched:
            confidence = ("alta" if any(m["field"] == "title" for m in matched)
                          else "média")
            out.append({"pattern_id": pattern["id"],
                        "matched_terms": matched,
                        "confidence": confidence})
    return out


def analyze_publications(publications, examples_limit=3):
    """Relatório por padrão a partir de publicações (dicts com title/summary/
    source_id/source/url/published_at). Contagens são do corpus dado."""
    total = len(publications)
    buckets = {p["id"]: [] for p in PATTERNS}
    classified = 0
    for pub in publications:
        hits = classify_text(pub.get("title"), pub.get("summary"))
        if hits:
            classified += 1
        for hit in hits:
            buckets[hit["pattern_id"]].append((pub, hit))

    patterns = []
    for pattern in PATTERNS:
        rows = sorted(buckets[pattern["id"]],
                      key=lambda r: r[1]["confidence"] != "alta")
        examples = [{
            "title": pub.get("title"),
            "source": pub.get("source") or pub.get("source_id"),
            "source_id": pub.get("source_id"),
            "url": pub.get("url"),
            "published_at": pub.get("published_at"),
            "matched_terms": hit["matched_terms"],
            "confidence": hit["confidence"],
        } for pub, hit in rows[:examples_limit]]
        patterns.append({
            "id": pattern["id"],
            "name": pattern["name"],
            "description": pattern["description"],
            "count": len(rows),
            "share_of_corpus_pct": round(100 * len(rows) / total, 1) if total else 0.0,
            "examples": examples,
            "detection_signals": pattern["detection_signals"],
            "mitigations": pattern["mitigations"],
            "mitre": pattern["mitre"],
            "mitre_note": pattern.get("mitre_note"),
            "limitations": pattern["limitations"],
            "confidence_note": ("Confiança da regra: alta = termo no título; "
                                "média = só no resumo. Não é certeza de que "
                                "o ataque ocorreu."),
        })
    patterns.sort(key=lambda p: (-p["count"], p["name"]))
    return {
        "method": METHOD,
        "note": NOTE,
        "corpus": {"publications": total,
                   "classified": classified,
                   "unclassified": total - classified},
        "patterns": patterns,
    }


def analyze_db(conn, examples_limit=3):
    """Mesmo relatório, lendo as publicações já coletadas no SQLite."""
    rows = [dict(r) for r in conn.execute(
        "SELECT p.title, p.summary, p.url, p.published_at, p.source_id, "
        "s.name AS source FROM publications p "
        "LEFT JOIN sources s ON s.id = p.source_id "
        "ORDER BY p.collected_at DESC, p.id DESC")]
    return analyze_publications(rows, examples_limit=examples_limit)
