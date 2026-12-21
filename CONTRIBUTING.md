# Contribuindo com o CortexLab-auditoria

Obrigado pelo interesse. Este projeto tem uma filosofia inegociável; leia
`docs/decisoes-de-design.md` antes de propor mudanças.

## Princípios inegociáveis

1. **Zero dependências externas** — apenas a biblioteca padrão do Python 3.9+.
2. **Offline-first** — nunca enviar dados a serviços externos (exceto `ativo/`,
   restrito a loopback).
3. **Sanitização rigorosa** — na dúvida, não imprima. Saídas carregam apenas
   contagens e IDs fixos; nunca valores, caminhos, trechos ou segredos.
4. **Consentimento explícito** — todo acesso a dados passa por um RoE confirmado
   pelo hash canônico (`--confirm-scope`), com prazo de até 7 dias e kill-switch.
5. **Isolamento de escopo** — apenas alvos autorizados; em `ativo/`, apenas
   loopback.
6. **Documentação honesta** — explique o que a ferramenta faz **e o que não faz**.

## Padrões de código

- `dataclass(frozen=True)` para estruturas imutáveis.
- Type hints em funções públicas.
- Docstrings em pt-BR explicando o que a função faz, o que **não** faz e, quando
  útil, exemplos de entrada/saída.
- Tratamento explícito de erros e códigos de saída padronizados (ver abaixo).
- A CLI de cada módulo usa um `Parser` que levanta `ScopeError` em vez de ecoar
  argumentos (evita vazar valores no log).

## Códigos de saída padronizados

| Código | Significado |
|--------|-------------|
| 0 | Sucesso / escopo validado / sem achados |
| 2 | Revisão necessária (achados, inconclusivos ou cobertura vazia) |
| 3 | Bloqueio de escopo (RoE inválido/expirado, kill-switch, leitura fora do escopo) |
| 4 | Falha operacional (I/O, parsing) |

## Como adicionar uma regra (CFG/IAC/SBOM/SEC/ACT)

1. Adicione a regra no módulo correto, mantendo o formato existente (ex.:
   tuplas em `auditar.py:RULES`, handlers em `iac/rules.py`).
2. **Nunca** inclua o trecho casado na saída — só o ID e, quando aplicável,
   `arquivo`/`linha` no relatório local (que não é publicado).
3. Documente o ID na tabela do README do módulo.
4. Adicione testes positivos, negativos e de borda (ver abaixo).

## Como adicionar um novo módulo

- Exponha uma CLI em `modulo/cli.py` executável por `python3 -m modulo.cli`,
  com subcomandos `validate`/`run`, `--roe`, `--confirm-scope` e `--saida-resumo`.
- Reutilize `ativo.roe` (hash canônico, `ScopeError`) e `ativo.report`
  (`line`, `private_file`).
- Inclua `modulo/README.md`, `modulo/roe-exemplo.json`, `modulo/saida-exemplo.json`
  e `modulo/test_*.py`.
- Adicione `__version__ = "1.0.0"` em `modulo/__init__.py` e a flag `--version`
  na CLI.

### Contrato de merge no pipeline (requisito para integração ao core)

O `pipeline_seguro.sh` só integra módulos que exponham um ponto de entrada de
**merge sanitizado** equivalente ao de `segredos/` (`segredos.report.pipeline`
com os modos `validate` e `merge`), que:
- valida o RoE **antes** de qualquer leitura;
- recebe o relatório estático por *stdin* e devolve **apenas** o resumo final;
- **não** grava nenhum arquivo bruto intermediário.

Enquanto um módulo não oferecer esse contrato com testes, ele é orquestrado de
forma isolada (ver `docs/exemplos/pipeline-completo.sh`), não dentro do core.

## Política de testes

- Mínimo de 10 casos por módulo: positivos, negativos (falsos positivos
  evitados) e de falha (RoE inválido, escopo violado, binários, limites).
- Use `unittest` (biblioteca padrão) e **fixtures sintéticos** — nunca dados
  reais.
- Rode tudo com `bash run_tests.sh` antes de abrir o PR. Deve passar em Linux,
  macOS e WSL (a gravação privada exige POSIX).

## Branches e PRs

- Trabalhe em branch (`feat/...`, `fix/...`, `docs/...`, `chore/...`), nunca
  direto na `main`.
- PRs pequenos e descritos: o que muda, por quê, e o impacto na sanitização.
- Confirme no PR que `bash run_tests.sh` passou e que nenhuma saída vaza dado
  sensível.
