# CortexLab Ativo Autorizado

Avaliação ativa **autorizada** contra uma allowlist de alvos do laboratório,
orquestrando scanners externos **não-destrutivos**, com **aprovação humana
obrigatória por ação**. A LLM (local ou externa) apenas **propõe** um plano de
`(perfil, alvo)`; o plano é tratado como **dado não-confiável**. Nada roda sem
passar pela allowlist E pela confirmação interativa do operador.

> Diferente de `ativo/` (loopback, só biblioteca padrão), este módulo é a
> **exceção documentada** à regra de zero dependências: precisa das ferramentas
> instaladas no PATH. Ver [ADR-007](#adr-007-exceção-controlada-ao-zero-dep).

## Modelo de segurança (o que impede o mau uso)

1. **Catálogo fixo.** O plano só escolhe um `perfil` de uma lista fechada e um
   `alvo`. Não há comandos nem flags livres: o `argv` de cada perfil é fixo e o
   único valor variável é o alvo, já validado. Tokens perigosos (`--script`,
   `exploit`, `brute`, `-sS`, etc.) são recusados por asserção.
2. **Allowlist, deny por padrão.** Todo alvo é resolvido e cada IP precisa estar
   na `allow_targets` e fora da `deny_targets`. Allow amplo demais (`0.0.0.0/0`)
   é recusado.
3. **Aprovação humana por ação.** Antes de cada execução, o operador vê perfil,
   alvo e o comando exato e confirma no `/dev/tty`. **Deny por padrão**: sem TTY
   ou sem um "sim" explícito, a ação não roda.
4. **Consentimento + kill-switch.** RoE confirmado por hash canônico, prazo de
   até 7 dias e `CORTEXLAB_ATIVO_AUTORIZADO_STOP` para interromper.
5. **Saída sanitizada.** O resumo publicado traz só contagens e IDs de perfil —
   nunca alvos, comandos ou trechos. A saída bruta do scanner (que contém o
   alvo) vai só para um arquivo privado 0600 do operador.

## Perfis (não-destrutivos)

| Perfil | Ferramenta | O que faz |
|--------|-----------|-----------|
| `nmap_servicos` | `nmap` | Descoberta de serviços/versões (`-sV -Pn`, sem scripts) |
| `testssl` | `testssl.sh` | Avaliação de configuração TLS (somente leitura) |
| `nuclei` | `nuclei` | Detecção por templates (sem exploração/fuzzing intrusivo) |

Nenhum perfil roda exploração, força-bruta ou scripts intrusivos.

## Uso

1. Escreva o RoE (veja [`roe-exemplo.json`](roe-exemplo.json)) com a allowlist e
   os perfis permitidos. Calcule o hash e confirme:

~~~bash
ROE=/caminho/privado/roe.json
SCOPE=$(python3 -c 'import json,sys; from ativo.roe import canonical_digest; print(canonical_digest(json.load(open(sys.argv[1]))))' "$ROE")
python3 -m ativo_autorizado.cli validate --roe "$ROE" --confirm-scope "$SCOPE"
~~~

2. A LLM propõe o plano (lista de `{perfil, alvo}`, veja
   [`plano-exemplo.json`](plano-exemplo.json)). Execute com uma pasta privada
   0700 para a saída bruta; confirme cada ação no terminal:

~~~bash
(umask 077; mkdir -p "$HOME/cortexlab-ativo-bruto")
python3 -m ativo_autorizado.cli run --roe "$ROE" --confirm-scope "$SCOPE" \
  --plano /caminho/privado/plano.json \
  --saida-bruta "$HOME/cortexlab-ativo-bruto" \
  --saida-resumo "$HOME/cortexlab-ativo-bruto/resumo.json"
~~~

Resumo sanitizado de exemplo em [`saida-exemplo.json`](saida-exemplo.json).
Códigos: `0` sem achados/validado, `2` revisão, `3` bloqueio de escopo,
`4` falha operacional.

Onde a LLM entra: **propor** o plano e **triar** o resumo (priorizar, redigir
remediação). Ela nunca decide sozinha nem executa; a validação e a aprovação são
suas.

## ADR-007: exceção controlada ao zero-dep

O projeto é zero-dependência; este módulo abre exceção por orquestrar
ferramentas externas. Em troca: elas são chamadas por `argv` fixo sem shell,
cada ação é human-gated, e se a ferramenta faltar no PATH a ação é pulada com
`ferramenta_ausente`. O resto da suíte continua offline e sem dependências.

## O que NÃO faz

- Não executa exploração, pós-exploração, força-bruta ou fuzzing intrusivo.
- Não decide nem roda nada sozinho; sem aprovação humana, nada acontece.
- Não varre fora da allowlist; não aceita comandos/flags do plano.
- Não prova segurança: zero sinais não é atestado de ausência de risco.
- A saída bruta pode conter dados sensíveis do alvo — trate-a como privada.
