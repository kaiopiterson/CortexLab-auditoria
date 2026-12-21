# CortexLab Auditoria Defensiva v0.3 RC1

Python 3.9 ou superior, apenas biblioteca padrão.

- auditar.py: triagem estática offline; retorna candidatos, não CVEs confirmadas. Rode sobre cópia local autorizada e estável; a saída pode conter caminhos privados. Veja README-v01.md para limites.
- monitor_local.py: uma requisição HTTP GET por execução, apenas em 127.0.0.1 e nas rotas fixas /health, /healthz ou /readyz. Checa HTTP 200 e ausência de Set-Cookie. Não segue redirecionamentos e não coleta corpo, valores de cabeçalhos, endereço ou exceções. Não testa TLS, autenticação, exploração, nem conectividade externa.
- inventario-cripto.csv: inventário manual para preparação pós-quântica da v0.1.
- skills/triagem-defensiva/SKILL.md: instruções para triagem humana assistida por um LLM de sua escolha. Nenhuma integração ou redirecionamento para um provedor é automático.

Veja também o [guia de integração com LLMs e agentes](docs/guia-llms-e-agentes.md), com resumo filtrado e exemplo de Ollama local.

## Inventário SBOM offline

O módulo [`sbom/`](sbom/README.md) gera CycloneDX privado de lockfiles npm/Pipenv
com política local de licenças e resumo sem metadados de componentes.

## Rodar localmente

    python3 -m unittest -v teste teste_monitor teste_pipeline
    (umask 077; mkdir -p "$HOME/cortexlab-relatorios")
    bash pipeline_seguro.sh /caminho/copia-local "$HOME/cortexlab-relatorios"
    python3 monitor_local.py --porta 3101 --rota /health

Use uma instância de homologação cujo endpoint seja esperado como público apenas no contexto local, sem depender de autenticação nem criar sessão. A porta 3101 é apenas exemplo. Não mude a exposição do serviço para usar este kit. O monitor retorna 0 em sucesso e 2 quando a execução precisa de revisão.

## Rodar continuamente na máquina autorizada

Depois de validar manualmente a rota e a porta, no cron do usuário não privilegiado:

    */15 * * * * umask 077; /usr/bin/python3 /opt/cortexlab-auditoria/monitor_local.py --porta 3101 --rota /health >> "$HOME/.cortexlab-saude.jsonl"

Ajuste os caminhos absolutos e configure rotação/retenção do arquivo. Cada linha é uma execução. Não trate uma falha isolada como incidente: cheque duas consecutivas antes de abrir triagem. Para a análise estática, rode em CI da sua cópia autorizada ou após alterações; não publique o JSON. No Windows, use o Agendador de Tarefas com o executável Python e os mesmos argumentos, enviando stdout para arquivo privado por um script local. Agendamento, alertas, modelo e uso em aplicações reais não vêm ativados.

## Modelo de Ameaça (Threat Model)

A triagem lê uma cópia local estável, sem importar nem executar o código auditado.
O pipeline não grava o JSON bruto: ele envia os dados por pipe e só publica o
resumo quando as duas etapas terminam com sucesso. O resumo aceita somente
campos conhecidos: contagens, IDs de regra e, quando fornecido à CLI, sinais
de saúde. Isso reduz a exposição de caminhos e trechos a um LLM, mas contagens
ainda podem ser sensíveis; revise antes de compartilhar. O monitor é separado:
usa HTTP em 127.0.0.1, sem proxy, DNS ou redirecionamento, com rotas fixas,
reduzindo a superfície para requisições fora do escopo. Não é um sandbox, um
scanner de CVEs, um DAST ou uma prova de segurança. Não rode sobre arquivos
em mutação por terceiros. Use conta sem privilégios e saída privada, fora da
origem, sem sincronização automática nem acesso de escrita por terceiros.

CFG006 e CFG007 sinalizam padrões textuais de CORS aberto e de isenção CSRF
em Django. São candidatos à revisão, não falhas confirmadas: contexto,
configuração efetiva em produção e construções multilinha exigem análise.

## Hook opcional

O hook de exemplo usa somente a biblioteca padrão para testar casos sintéticos.
Se já usar pre-commit, copie .pre-commit-config.yaml.example para
.pre-commit-config.yaml e habilite o hook. O exemplo também roda a triagem local na árvore de trabalho, sem guardar relatórios.
Não audita só o que está em stage e não bloqueia por quantidade de achados.
O hook falha se a regressão falhar ou se o pipeline não conseguir gerar o resumo.

Ruff é opcional; o pyproject.toml não configura instalação do aplicativo.

## Auditoria IaC offline

O módulo [`iac/`](iac/README.md) revisa planos Terraform, templates CloudFormation
e manifests Kubernetes já exportados para JSON. Exige RoE confirmado e entrega
apenas contagens e IDs de regra. Não acessa provedores, não executa código e
não altera o pipeline padrão. O guia explica os formatos e limites.

## Avaliação offline de respostas sintéticas

O módulo [avaliar/](avaliar/README.md) avalia capturas de teste com contratos
fixos, sem rede nem execução de ferramentas, e retorna contagens e IDs.

## Integridade de artefatos e triagem de segredos

- [`supply/`](supply/README.md): checksums e consistência de campos de proveniência, sem autenticar assinaturas ou atribuir nível SLSA.
- [`segredos/`](segredos/README.md): detecção passiva de indicadores, com seleção de padrões por RoE e integração opcional ao pipeline, sem valores, caminhos ou hashes de credenciais.

Veja a [matriz de cobertura e limites](docs/cobertura-e-limites.md) antes de usar em homologação.
