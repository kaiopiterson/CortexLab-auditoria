# Revisão local no Codex

Na raiz do clone, escolha uma pasta nova e permanente para o catálogo.

    python preparar_plugin.py ../cortexlab-catalogo
    codex plugin marketplace add ../cortexlab-catalogo
    codex plugin add cortexlab-revisao@cortexlab-local
    python -B -m unittest -v test_revisao_mcp

O catálogo guarda cópias dos scripts e o caminho absoluto do Python. Mantenha
a pasta disponível. O cliente inicia o processo por stdio sob demanda.

Em uma nova sessão, invoque a skill revisao-cortexlab com o JSON de resumir.py
sem a opção de saúde. A única ferramenta recebe um objeto resumo. Ela rejeita
campos extras e contadores inválidos. Não encaminhe dados brutos ao agente.
As contagens são declaradas pelo remetente e não comprovam a origem da análise.
O plugin não executa comandos de auditoria nem acessa alvos de rede.
