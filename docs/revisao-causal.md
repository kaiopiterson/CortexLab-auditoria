# Trilha de revisão local

Use `revisao_causal.py` para acompanhar a revisão de um resumo
`cortexlab.triagem.1` de até 1 MiB em UTF-8. Cada execução lê um único
documento da entrada padrão. O programa usa o mesmo validador estático de
`revisao_mcp.py` e não inicia o servidor MCP.

## Exemplo no PowerShell

Na raiz do projeto, execute este exemplo sintético.

```powershell
$resumo = '{"schema":"cortexlab.triagem.1","contagem":{"vistos":1,"lidos":1,"ignorados":0,"erros_leitura":0,"achados_omitidos":0},"por_regra":{},"cobertura_incompleta":false}'
$resumo | python -B revisao_causal.py
$LASTEXITCODE
```

O exemplo gera três eventos em ordem, `inicio`, `revisao` e `fim`, e retorna 0.
Troque `false` por `true` para simular uma cobertura incompleta. Surge um
evento `pendencia` antes de `fim` e o retorno passa a ser 1.

| Retorno | Interpretação |
| --- | --- |
| 0 | Resumo válido sem indicação de revisão adicional |
| 1 | Alertas ou cobertura incompleta exigem revisão humana |
| 2 | Entrada recusada por formato, limite, contrato ou chave repetida |
| 3 | Erro de leitura |

Cada linha contém apenas `id`, `cat`, `pai` e `ts` (UTC). O primeiro evento
tem pai nulo. Os IDs recomeçam em cada execução. Mantenha as trilhas
separadas ao armazenar os resultados. O registro é um histórico de etapas
e não oferece garantia contra alteração posterior. Um retorno 0 descreve
o resumo recebido e não certifica a segurança do projeto.

## Consultar uma trilha em Python

Na raiz do projeto, o exemplo abaixo cria um arquivo novo, recarrega os
eventos e consulta os vínculos entre eles. Escolha um nome de arquivo ainda
inexistente para cada execução.

```python
from gateway.causal_trace import CausalTrace

with CausalTrace(arquivo="exemplo-local.jsonl", max_eventos=10000) as trilha:
    raiz = trilha.evento("inicio")
    revisao = trilha.evento("revisao", dados={"lidos": 3}, pai=raiz)
    fim = trilha.evento("fim", pai=revisao)

historico = CausalTrace.carregar_jsonl("exemplo-local.jsonl")
assert historico.obter(revisao)["pai"] == raiz
assert len(historico.filhos(raiz)) == 1
assert len(historico.descendentes(raiz)) == 2
assert [e["cat"] for e in historico.cadeia(fim)] == ["inicio", "revisao", "fim"]
print(historico.resumo())
```

Sem o argumento `arquivo`, a trilha permanece em memória. Use
`para_jsonl()` para obter a representação em texto ou
`exportar_jsonl(caminho)` para gravar uma cópia nova. O carregador exige
eventos na ordem de criação e rejeita IDs fora da sequência, pais ausentes,
linhas com mais de 4.096 caracteres, campos extras e eventos repetidos.

A API aceita as categorias `inicio`, `revisao`, `pendencia`, `bloqueio`,
`erro` e `fim`. O campo opcional `dados` conserva apenas os contadores
`lidos`, `vistos`, `erros_leitura` e `alertas_visiveis` de 0 a 10 milhões
e os booleanos `cobertura_incompleta` e `revisao_necessaria`. A API descarta
textos livres, inclusive URLs, senhas e tokens. Eventos com mesma categoria,
mesmo pai e mesmos dados filtrados recebem o mesmo ID. Isso inclui eventos
que diferem apenas pelos campos descartados. O limite padrão é de 10 mil
eventos únicos por instância.

No Linux, a biblioteca cria os arquivos com modo 0600, sujeito a restrições
adicionais da umask. No Windows, use uma pasta com acesso restrito à sua
conta. Redirecionar a saída do terminal usa as permissões definidas pelo shell.

## Testes

```sh
python -B -m unittest -v tests.test_causal_trace test_acesso test_revisao_mcp
```
