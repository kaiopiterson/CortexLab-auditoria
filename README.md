# CortexLab Auditoria Defensiva v0.2

Python 3.9 ou superior, apenas biblioteca padrão.

- auditar.py: triagem estática offline da v0.1; retorna candidatos, não CVEs confirmadas. Rode sobre cópia local autorizada e estável; a saída pode conter caminhos privados. Veja README-v01.md para limites.
- monitor_local.py: uma requisição HTTP GET por execução, apenas em 127.0.0.1 e nas rotas fixas /health, /healthz ou /readyz. Checa HTTP 200 e ausência de Set-Cookie. Não segue redirecionamentos e não coleta corpo, valores de cabeçalhos, endereço ou exceções. Não testa TLS, autenticação, exploração, nem conectividade externa.
- inventario-cripto.csv: inventário manual para preparação pós-quântica da v0.1.
- skills/triagem-defensiva/SKILL.md: instruções para triagem humana assistida por um LLM de sua escolha. Nenhuma integração ou redirecionamento para um provedor é automático.

Veja também o [guia de integração com LLMs e agentes](docs/guia-llms-e-agentes.md), com resumo filtrado e exemplo de Ollama local.

## Rodar localmente

    python3 teste.py
    python3 teste_monitor.py
    python3 auditar.py /caminho/copia-local > /caminho/privado/auditoria.json
    python3 monitor_local.py --porta 3101 --rota /health

Use uma instância de homologação cujo endpoint seja esperado como público apenas no contexto local, sem depender de autenticação nem criar sessão. A porta 3101 é apenas exemplo. Não mude a exposição do serviço para usar este kit. O monitor retorna 0 em sucesso e 2 quando a execução precisa de revisão.

## Rodar continuamente na máquina autorizada

Depois de validar manualmente a rota e a porta, no cron do usuário não privilegiado:

    */15 * * * * umask 077; /usr/bin/python3 /opt/cortexlab-auditoria/monitor_local.py --porta 3101 --rota /health >> "$HOME/.cortexlab-saude.jsonl"

Ajuste os caminhos absolutos e configure rotação/retenção do arquivo. Cada linha é uma execução. Não trate uma falha isolada como incidente: cheque duas consecutivas antes de abrir triagem. Para a análise estática, rode em CI da sua cópia autorizada ou após alterações; não publique o JSON. No Windows, use o Agendador de Tarefas com o executável Python e os mesmos argumentos, enviando stdout para arquivo privado por um script local. Agendamento, alertas, modelo e uso em aplicações reais não vêm ativados.
