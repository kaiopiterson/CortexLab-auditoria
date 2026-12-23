# CortexLab Auditoria Defensiva — v1.0.0

Suíte **local, offline e defensiva** de auditoria e verificação. Python 3.9+,
**apenas biblioteca padrão**. A gravação privada e a leitura segura de arquivos
exigem POSIX (Linux ou WSL). Licença [Apache-2.0](LICENSE).

> Não é um scanner de CVEs, não é um DAST, não faz exploração e não é um
> sandbox. Entrega **candidatos à revisão humana** e saídas sanitizadas, sob
> consentimento explícito. Veja ["O que NÃO é"](#o-que-não-é) e o
> [modelo de ameaça](docs/modelo-de-ameaca.md).

## Visão geral

A [trilha de revisão local](docs/revisao-causal.md) registra em JSONL o resultado
da revisão de um resumo estático sem incluir os dados de entrada.

O [plugin MCP 0.3.0](docs/revisao-mcp.md) oferece `revisar_contagens` e
`avaliar_acesso`. O [guia de avaliação de acesso](docs/modo-ativo.md)
explica o [agente](agente/orquestrador_deterministico.py), o
[gateway](gateway/policy_engine.py), o [contrato MCP](mcp_servers/acesso.py)
e o [plano sintético](planos/acesso-sintetico.json). A avaliação usa
observações fornecidas pelo operador e não faz requisições. O [guia do agente
cego](docs/guia-llms-e-agentes.md#agente-cego-e-provedores-externos) distingue o
resumo destinado ao modelo das evidências que devem permanecer locais.

Ferramentas pequenas e independentes sobre um núcleo comum (consentimento por
hash de RoE, escopo e escrita privada). Cada uma lê só o que o RoE autoriza e
emite **apenas contagens e IDs** — nunca valores, caminhos ou trechos. Detalhes
em [docs/arquitetura.md](docs/arquitetura.md).

## Módulos

| Módulo | Faz | Status |
|--------|-----|--------|
| [`auditar.py`](README-v01.md) + [`resumir.py`] | Triagem estática offline (regex CFG/INV), incluindo CSS por padrão, e resumo sanitizado | Estável |
| [`monitor_local.py`](#monitor-de-saúde-local) | 1 GET de saúde em `127.0.0.1`, rota fixa, sem sessão | Estável |
| [`ativo/`](ativo/README.md) | Checagens defensivas (CORS/TLS/autorização sintética) isoladas em loopback, com RoE | Estável |
| [`ativo_autorizado/`](ativo_autorizado/README.md) | Scanners externos não-destrutivos contra allowlist do lab, com aprovação humana por ação | Estável |
| [`iac/`](iac/README.md) | Triagem de Terraform plan / CloudFormation / Kubernetes em JSON | Estável |
| [`sbom/`](sbom/README.md) | Inventário CycloneDX 1.6 (npm/Pipenv) + política local de licenças | Estável |
| [`segredos/`](segredos/README.md) | Detecção passiva de **indicadores** de credenciais; etapa opcional no pipeline | Estável |
| [`avaliar/`](avaliar/README.md) | Contratos fixos sobre respostas sintéticas capturadas de modelos locais | Estável |
| [`supply/`](supply/README.md) | SHA-256 de artefatos e consistência de campos de proveniência | Estável |

Cada módulo tem `README.md`, `roe-exemplo.json` e `saida-exemplo.json`.
Matriz detalhada em [docs/cobertura-e-limites.md](docs/cobertura-e-limites.md).

## Fluxo recomendado

1. **Triagem estática** da cópia local, pelo pipeline seguro (opcionalmente com
   a etapa de `segredos/`):

       (umask 077; mkdir -p "$HOME/cortexlab-relatorios")
       bash pipeline_seguro.sh /caminho/copia-local "$HOME/cortexlab-relatorios"

2. **Dependências e licenças** com `sbom/`; **IaC** com `iac/`; **integridade de
   artefatos** com `supply/` — cada um com seu RoE confirmado. Um exemplo de
   orquestração isolada está em
   [docs/exemplos/pipeline-completo.sh](docs/exemplos/pipeline-completo.sh).

3. **Verificação ativa** (`ativo/`) apenas em homologação isolada em loopback,
   sob RoE; e **monitor de saúde** contínuo em máquina autorizada.

4. **Avaliação** de capturas sintéticas de modelos locais com `avaliar/`.

Todos os módulos usam os mesmos códigos de saída: `0` sucesso/sem achados,
`2` revisão, `3` bloqueio de escopo, `4` falha operacional.

## Monitor de saúde local

    python3 monitor_local.py --porta 3101 --rota /health

Uma requisição a `127.0.0.1`, sem seguir redirects, sem corpo, sem DNS/proxy.
Retorna `0` em sucesso e `2` quando precisa de revisão. Para uso contínuo, veja
o exemplo de cron em [README-v01.md](README-v01.md).

## Rodar os testes

    bash run_tests.sh

Executa a regressão da raiz e descobre os `test_*.py` de cada módulo, só com a
biblioteca padrão. Versão das CLIs: `python3 auditar.py --version`.

## Hook opcional (pre-commit)

Copie/instale o [`.pre-commit-config.yaml`](.pre-commit-config.yaml): roda a
regressão offline e a triagem local da árvore de trabalho, sem guardar
relatórios. Ruff é opcional (configurado em `pyproject.toml`), não instalado.

## O que NÃO é

- **Não é scanner de CVEs** — `sbom/` inventaria lockfiles; não consulta bases
  de vulnerabilidade. (Para CVEs, combine com ferramentas externas; ver
  `docs/` adiante.)
- **Não é DAST** e **não faz exploração** — `ativo/` roda checagens fixas em
  loopback, não sonda aplicações reais.
- **Não autentica assinaturas** nem atribui nível SLSA (`supply/`).
- **Não valida credenciais** (`segredos/` vê formato, não confirma segredo).
- **Não é sandbox** nem prova de segurança, licença ou conformidade.

## Modelo de ameaça

Resumo consolidado em [docs/modelo-de-ameaca.md](docs/modelo-de-ameaca.md).
O fluxo de revisão local não faz requisições externas. Os módulos de rede são
separados; veja o escopo de cada um. Revise contagens e IDs antes de compartilhar.

As regras `CFG006` e `CFG007` sinalizam padrões textuais de CORS aberto e de
isenção de CSRF em Django: são candidatos à revisão, não falhas confirmadas.

## Documentação

- [Arquitetura](docs/arquitetura.md) · [Modelo de ameaça](docs/modelo-de-ameaca.md)
  · [Decisões de design (ADRs)](docs/decisoes-de-design.md)
- [Cobertura e limites](docs/cobertura-e-limites.md) ·
  [Guia de LLMs e agentes](docs/guia-llms-e-agentes.md)
- [Contribuindo](CONTRIBUTING.md) · [Segurança](SECURITY.md) ·
  [Changelog](CHANGELOG.md)

Use apenas em cópias e ambientes autorizados, com dados sintéticos sempre que
possível.
