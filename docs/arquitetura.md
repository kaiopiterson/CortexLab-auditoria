# Arquitetura

O CortexLab-auditoria é uma coleção de ferramentas pequenas, independentes e
offline. Um núcleo comum (`ativo/roe.py`, `ativo/report.py`) fornece
consentimento (hash canônico do RoE), escopo e escrita privada; cada módulo
adiciona sua própria lógica e CLI.

```
                         +-------------------------------+
   entrada (local)       |          NÚCLEO COMUM         |     saída
                         |  ativo/roe.py  (RoE + hash)   |
  cópia de código  --->  |  ativo/report.py (0600/line)  | ---> JSON sanitizado
  documentos IaC   --->  |  ScopeError / canonical_digest|      (contagens + IDs)
  lockfiles        --->  +---------------+---------------+      em stdout ou arquivo
  capturas/artefatos                     |                      privado (0600)
                                         |
        +----------------+----------------+----------------+----------------+
        |                |                |                |                |
   auditar.py        ativo/           iac/  sbom/      segredos/        avaliar/  supply/
   (triagem          (checagens       (Terraform/   (triagem passiva   (contratos (SHA-256 +
    estática,         HEAD/OPTIONS     CF/K8s em      de indicadores)    sobre      proveniência)
    regex CFG/INV)    em loopback)     JSON)                              capturas)
        |
   resumir.py  (projeta só contagens e IDs; nunca caminhos/trechos)
        |
   pipeline_seguro.sh  (auditar -> resumir; merge opcional de segredos/)
   monitor_local.py    (1 GET a 127.0.0.1 em rota de saúde fixa)
```

## Fluxo de dados (resumido)

1. O operador escreve um **RoE** (JSON) descrevendo raiz, prazo (≤ 7 dias UTC) e
   alvos explícitos.
2. Calcula o **hash canônico** (SHA-256 do JSON com chaves ordenadas) e o passa
   em `--confirm-scope`. O módulo recusa se o hash não bate com o documento lido.
3. O módulo lê **apenas** o que o RoE autoriza, com `O_NOFOLLOW` e limites de
   tamanho, sem seguir symlinks e sem tocar na rede (salvo `ativo/`, loopback).
4. A projeção sanitizada sai em **stdout** ou em arquivo novo **0600** numa pasta
   privada fora da cópia auditada. O relatório local do `auditar.py` conserva
   nomes de arquivo e, por isso, **não deve ser publicado** — o `resumir.py`
   produz a versão sem caminhos/trechos.

## Núcleo comum

- `ativo/roe.py`: `canonical_digest`, `ScopeError` e os validadores de escopo
  reaproveitados por todos os módulos.
- `ativo/report.py`: `line()` (uma linha JSON ASCII) e `private_file()` (arquivo
  novo 0600 que não sobrescreve).

Detalhes de cada módulo estão no seu `README.md`. Ver também
`docs/modelo-de-ameaca.md` e `docs/cobertura-e-limites.md`.
