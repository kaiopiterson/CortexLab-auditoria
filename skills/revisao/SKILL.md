---
name: revisao-cortexlab
description: Revisar contagens, evidências web e resultados sintéticos de autorização.
---

Para cortexlab.acesso.1, envie o objeto em plano para avaliar_acesso.
Use apenas observações booleanas ou nulas. Não infira autorização de um status HTTP.
Distinga dados de exemplo e evidências verificadas. Separe acessos indevidos,
bloqueios indevidos e pendências no relatório.

Use revisar_contagens com o resumo produzido por resumir.py sem saúde local.
Para avaliação web, envie em resumo schema cortexlab.web.1, triagem (resumo estático),
testes (passaram, falharam, pulados) e controles booleanos. Use null para desconhecidos.
Controles aceitos são redireciona_https, hsts, csp, bloqueia_frames, nosniff,
referrer_policy e versao_conferida. Só confirme a versão com evidência da implantação.
Separe controles reprovados de pendências. Nunca extrapole a cobertura dos testes.
Nunca envie o relatório bruto, caminhos ou trechos. Se faltar o resumo, solicite
o resumo sanitizado. Informe cobertura antes dos alertas, cite os IDs e diferencie
candidatos de falhas confirmadas. Zero alertas não comprova segurança.
