# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/)
e versionamento [SemVer](https://semver.org/lang/pt-BR/). Datas em UTC.

## [1.0.0] - 2026-12-21

### Adicionado
- Consolidação da suíte para adoção: `LICENSE` (Apache-2.0), `CHANGELOG.md`,
  `CONTRIBUTING.md`, `SECURITY.md`.
- `run_tests.sh` na raiz executando os testes da raiz e descobrindo os
  `test_*.py` de cada módulo com a biblioteca padrão.
- Flag `--version` em todas as CLIs (`auditar.py`, `resumir.py`,
  `monitor_local.py` e cada `*/cli.py`); `__version__` em cada módulo.
- Exemplos de RoE e saída sanitizada reais para `iac/`, `sbom/`, `avaliar/`
  e `supply/`; `sbom/policy-exemplo.json`.
- Documentação técnica: `docs/arquitetura.md`, `docs/modelo-de-ameaca.md`,
  `docs/decisoes-de-design.md` e `docs/exemplos/` (pipeline-completo.sh,
  github-actions.yml).
- `.pre-commit-config.yaml` completo (antes apenas `.example`).
- README consolidado com tabela de módulos, fluxo recomendado e seção
  "O que NÃO é".

### Alterado
- `pyproject.toml`: versão `1.0.0` e descrição refletindo toda a suíte.

### Removido
- `test_segredos.py` duplicado na raiz (shim). Os testes de segredos rodam
  uma única vez via descoberta em `segredos/`.

### Segurança
- O core `pipeline_seguro.sh` permanece inalterado: só `segredos/` tem merge
  sanitizado validado. A orquestração dos demais módulos é feita por passos
  isolados (ver `docs/exemplos/pipeline-completo.sh`), sem gravar JSON bruto.

## [0.4.0] - 2026-12 (pré-1.0)
### Adicionado
- Módulos `segredos/` (triagem passiva de indicadores), `iac/` (Terraform/
  CloudFormation/Kubernetes em JSON), `sbom/` (CycloneDX offline + política de
  licenças), `avaliar/` (contratos sobre capturas sintéticas) e `supply/`
  (integridade SHA-256 e consistência de proveniência).

## [0.3.0]
### Adicionado
- `pipeline_seguro.sh`, regras `CFG006` (CORS) e `CFG007` (CSRF em Django),
  módulo `ativo/` (verificação defensiva isolada em loopback, com RoE).

## [0.2.0]
### Adicionado
- `monitor_local.py`, `resumir.py` e `skills/triagem-defensiva/SKILL.md`.

## [0.1.0]
### Adicionado
- Kit inicial offline: `auditar.py` e inventário cripto para preparação
  pós-quântica.
