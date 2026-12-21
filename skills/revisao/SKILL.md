---
name: revisao-cortexlab
description: Revisar resumos sanitizados cortexlab.triagem.1 e evidências web cortexlab.web.1.
---

Use revisar_contagens com o resumo produzido por resumir.py sem saúde local.
Para avaliação web, envie em resumo schema cortexlab.web.1, triagem (resumo estático),
testes (passaram, falharam, pulados) e controles booleanos. Use null para desconhecidos.
Controles aceitos são redireciona_https, hsts, csp, bloqueia_frames, nosniff,
referrer_policy e versao_conferida. Só confirme a versão com evidência da implantação.
Separe controles reprovados de pendências. Nunca extrapole a cobertura dos testes.
Nunca envie o relatório bruto, caminhos ou trechos. Se faltar o resumo, solicite
o resumo sanitizado. Informe cobertura antes dos alertas, cite os IDs e diferencie
candidatos de falhas confirmadas. Zero alertas não comprova segurança.
