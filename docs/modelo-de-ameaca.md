# Modelo de Ameaça (consolidado)

Documento único de ameaças e limites de toda a suíte. Para o resumo por módulo,
veja o `README.md` de cada um e `docs/cobertura-e-limites.md`.

## Objetivos de segurança

1. **Não vazar dados sensíveis.** Toda saída destinada a compartilhamento
   contém apenas contagens e IDs fixos — nunca valores, caminhos, trechos,
   cabeçalhos, URLs, hashes de credenciais ou certificados.
2. **Não agir sem consentimento.** Nenhum dado é lido sem um RoE confirmado pelo
   hash canônico, com prazo de até 7 dias e kill-switch por variável de ambiente.
3. **Não escapar do escopo.** Leitura limitada a caminhos autorizados, com
   `O_NOFOLLOW` e limites de tamanho; escrita só em pasta privada fora da cópia.
4. **Separar a revisão das verificações de rede.** A revisão MCP e a avaliação
   por observações são locais. O monitor de saúde e `ativo/` usam loopback.
   `ativo_autorizado/` é um módulo separado com escopo e aprovações próprios;
   ele não é acionado pelas ferramentas de revisão MCP.

## Ativos protegidos

- Código, documentos IaC, lockfiles e capturas da cópia local autorizada.
- Segredos eventualmente presentes (nunca lidos quando ignorados; nunca
  reproduzidos quando detectados como indicador).
- O próprio relatório: a versão bruta do `auditar.py` conserva nomes de arquivo
  e é tratada como privada; só o resumo sanitizado pode ser compartilhado.

## Adversários e vetores considerados

- **Exfiltração via relatório** → projeção por lista de campos permitidos
  (`resumir.py`, `report.line`), sem trechos nem caminhos.
- **Execução acidental do alvo** → só leitura de arquivos regulares; nada é
  importado, executado ou avaliado.
- **Symlink / travessia de diretório** → `O_NOFOLLOW`/`O_DIRECTORY` em cada
  componente do caminho; raiz, âncora e `home` recusadas.
- **TOCTOU e mutação durante leitura** → use cópia estável; `supply/` aborta em
  mudança detectável; limites de tamanho em todos os leitores.
- **SSRF / varredura indevida** → `monitor_local.py` fala só com `127.0.0.1` em
  rotas fixas; `ativo/` valida todo o conjunto resolvido contra o allowlist e
  fixa o IP numérico aprovado; negação prevalece.
- **Consentimento forjado** → o hash canônico vincula o documento exato; mudar
  qualquer campo invalida a confirmação.

## Fora de escopo (limitações honestas — NÃO são vulnerabilidades)

- **Não confirma CVEs** nem resolve dependências (`sbom/` inventaria; não
  consulta bases de vulnerabilidade).
- **Não é DAST nem faz exploração** (`ativo/` roda checagens fixas em loopback,
  não sonda aplicações reais nem prova a política para outras origens/rotas).
- **Não autentica assinaturas** nem atribui nível SLSA (`supply/` compara
  bytes e campos; `signature_status`/`slsa_status` nunca afirmam autenticidade).
- **Não valida credenciais** (`segredos/` detecta formato; um indicador pode ser
  exemplo e um segredo real pode não ter indicador).
- **Não é sandbox** e não isola contra outro processo do mesmo usuário.
- Contagens ainda podem ser sensíveis em contexto — **revise antes de
  compartilhar**. O servidor MCP não controla o que um cliente transmite a um
  provedor externo; faça a filtragem antes de montar a requisição.

## Premissas

Conta sem privilégios; cópia estável e autorizada; dados sintéticos sempre que
possível; pasta de saída privada (0700), fora da origem, sem sincronização
automática nem escrita por terceiros. Nenhuma checagem é garantia de segurança,
aprovação de licença ou evidência de conformidade.
