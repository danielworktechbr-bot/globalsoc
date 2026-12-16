# Governança de IA — GlobalSOC

Nesta versão **não há LLM nem agentes**: a priorização é regra explicável
(`prioritization-v0.1`: KEV + EPSS + CVSS + diversidade de fontes +
ransomware), com evidências itemizadas, incerteza, campos faltantes, banda
P0–P3 e horizonte. Score não é certeza nem previsão científica.

- Supervisão humana: o score prioriza; a decisão é humana.
- Viés conhecido: cobertura das fontes operacionais; contagem do corpus
  coletado não é frequência global de ataque.
- Backtesting/calibração: **pendente** — nenhuma métrica é declarada ainda.
- Conteúdo externo é dado não confiável: padrões de prompt injection são
  sinalizados no painel e nunca executados como instrução.
- Antes de qualquer agente com ferramentas: reavaliar permissão mínima,
  aprovação humana, isolamento e esta política.
