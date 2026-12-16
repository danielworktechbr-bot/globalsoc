# Resposta a Incidentes — GlobalSOC

1. **Conter**: revogar tokens (`GLOBALSOC_*_TOKEN`), tirar a instância do ar
   ou restringir rede; pausar coleta se uma fonte estiver comprometida.
2. **Preservar**: copiar banco e `audit_events` antes de qualquer expurgo;
   verificar a cadeia de hash (`hash_chain_valid` no painel).
3. **Avaliar**: o que vazou (por desenho não há dado pessoal persistido;
   segredos vivem no ambiente), janela e vetor.
4. **Erradicar/recuperar**: rotacionar segredos, atualizar dependências,
   restaurar de backup íntegro, revalidar fontes.
5. **Comunicar**: mantenedor decide; se houver dado pessoal envolvido,
   avaliar notificação (LGPD/GDPR) com apoio jurídico — prazos legais não
   são presumidos neste documento.
6. **Aprender**: registrar causa raiz em `SECURITY_AUDIT_REPORT.md` e risco
   residual em `RESIDUAL_RISK_REGISTER.md`.
