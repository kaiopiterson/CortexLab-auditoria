# Revisão local no Codex

Na raiz do clone, escolha uma pasta nova e permanente para o catálogo.

    python preparar_plugin.py ../cortexlab-catalogo
    codex plugin marketplace add ../cortexlab-catalogo
    codex plugin add cortexlab-revisao@cortexlab-local
    python -B -m unittest -v test_revisao_mcp

O catálogo guarda cópias dos scripts e o caminho absoluto do Python. Mantenha
a pasta disponível. O cliente inicia o processo por stdio sob demanda.

Em uma nova sessão, invoque a skill revisao-cortexlab com o JSON de resumir.py
sem a opção de saúde. A ferramenta revisar_contagens recebe um objeto resumo. Ela rejeita
campos extras e contadores inválidos. Não encaminhe dados brutos ao agente.
As contagens são declaradas pelo remetente e não comprovam a origem da análise.
O plugin não executa comandos de auditoria nem acessa alvos de rede.

O plugin 0.3.0 também inclui [avaliar_acesso](modo-ativo.md), que recebe
um plano de observações sintéticas no argumento plano.

## Evidências web na versão 0.2.0

Em revisar_contagens, use o argumento resumo com estes quatro campos.

- schema deve ser `cortexlab.web.1`.
- triagem recebe o objeto produzido por resumir.py sem saúde local.
- testes contém os inteiros passaram, falharam e pulados. Use zeros sem execução.
- controles aceita redireciona_https, hsts, csp, bloqueia_frames, nosniff,
  referrer_policy e versao_conferida. Use true para verificado, false para
  reprovado e null ou omissão para desconhecido. Confira a versão pelo artefato
  publicado. A correspondência de um único arquivo é insuficiente.

As evidências são fornecidas pelo operador. A cobertura considera apenas os
itens deste contrato. Presença de cabeçalhos não valida todas as diretivas.
Testes funcionais não certificam autorização, privacidade ou segurança global.
