# CortexLab Auditoria — guia de uso com LLMs e agentes

## Agente cego e provedores externos

No CortexLab, “agente cego” significa que o modelo recebe apenas campos
permitidos de um resumo produzido localmente: contagens, IDs fixos e estados
previstos no contrato. Evidências brutas, dados de clientes, segredos e texto
livre ficam fora do contexto do modelo.

O MCP por stdio é local, mas isso não torna local o contexto do cliente que
o chama. Um cliente conectado a um provedor externo pode transmitir o prompt
e os argumentos antes de o servidor MCP validar o pedido. Prepare e valide
o resumo fora do modelo, antes de anexá-lo ou montar a requisição. Não dê ao
modelo acesso ao diretório de evidências ou a ferramentas que leiam dados brutos.

O fluxo de revisão do repositório não chama a API da OpenAI nem garante o que
um cliente externo transmite. Teste a requisição final com dados sintéticos e
um transporte simulado antes de permitir qualquer uso com dados de clientes.

## O que existe hoje

A interface CLI → JSON → revisão pode ser usada com o [plugin MCP](revisao-mcp.md).
O agente determinístico compara [observações de acesso](modo-ativo.md) com uma
política fixa. A revisão funciona sem provedor de modelos.

## 1. Rodar no servidor autorizado

Use Python 3.9+, um usuário sem privilégios administrativos e uma cópia de homologação sem dados reais. O script resumir.py já está incluído ao lado dos scripts do kit. Em Linux/WSL, dentro da pasta extraída:

    set -eu
    umask 077
    mkdir -p "$HOME/cortexlab-relatorios"
    RUN=$(mktemp -d "$HOME/cortexlab-relatorios/execucao.XXXXXX")
    python3 teste.py
    python3 teste_monitor.py
    SAUDE_RC=0
    python3 monitor_local.py --porta 3101 --rota /health > "$RUN/saude.json" || SAUDE_RC=$?
    case "$SAUDE_RC" in 0|2) ;; *) exit "$SAUDE_RC";; esac
    set -o pipefail
    python3 auditar.py /caminho/copia-homolog |
      python3 resumir.py - --saude "$RUN/saude.json" > "$RUN/.resumo.tmp"
    mv "$RUN/.resumo.tmp" "$RUN/resumo.json"

Ajuste a porta e escolha somente rota já existente e com resposta conhecida: /health, /healthz ou /readyz. O monitor faz um GET apenas em 127.0.0.1 e não segue redirecionamento. Resultado 2 pode significar que o serviço não respondeu como esperado; examine o JSON e não confunda isso com confirmação de ataque. Sem serviço local, use bash pipeline_seguro.sh COPIA_LOCAL DIRETORIO_PRIVADO_EXISTENTE. Ele imprime o caminho do resumo; use esse caminho no exemplo do Ollama. No Windows, use WSL para os exemplos acima ou execute os comandos Python individualmente com py -3 e caminhos equivalentes, gravando arquivos UTF-8.

O pipeline não grava o relatório estático original. Se precisar de arquivo e linha para revisão, rode auditar.py separadamente e mantenha a saída em diretório privado. O auxiliar resumir.py projeta só IDs de regras conhecidos, contagens e sinais de saúde. Não copia caminhos, trechos, URL, cabeçalhos, valores de cookies nem textos livres do relatório. Uma execução com zero arquivos lidos ou regras desconhecidas é marcada como incompleta. Revise a saída antes de compartilhá-la, mesmo assim.

## 2. Vincular um LLM local

Use um modelo que já esteja instalado localmente, sem variantes de nuvem. Um ponto de partida é qwen3:4b **se já estiver instalado**. Confira com ollama list. A escolha do modelo não muda nenhuma verificação. Com o Ollama escutando só em 127.0.0.1:11434 e jq/curl instalados, na mesma sessão do RUN:

    jq -n --arg model 'qwen3:4b' \
      --rawfile skill skills/triagem-defensiva/SKILL.md \
      --slurpfile report "$RUN/resumo.json" \
      '{model:$model,stream:false,messages:[
        {role:"system",content:($skill + "\nCite somente regras presentes. Separe fato, hipótese e ação sugerida. Não use ferramentas nem execute ações.")},
        {role:"user",content:("DADOS DO MONITOR:\n" + ($report[0] | tojson))}
      ]}' > "$RUN/requisicao.json"

    curl --noproxy '*' --fail --silent --show-error --max-time 90 \
      -H 'Content-Type: application/json' \
      --data-binary @"$RUN/requisicao.json" \
      http://127.0.0.1:11434/api/chat > "$RUN/resposta.json"
    jq -er '.message.content | select(type=="string" and length>0)' "$RUN/resposta.json"

Troque qwen3:4b pelo nome exato de um modelo local instalado. Não faça bind externo, não use túnel público e mantenha o processo sem saída para a internet se precisar garantir que os dados não deixam o servidor. Uma requisição a loopback não garante que o serviço chamado nunca encaminhe dados. Para outro LLM, mantenha o mesmo resumo e as mesmas instruções; adapte apenas o formato da API, e aprove explicitamente antes de enviar dados a um provedor externo. A resposta do modelo é texto para revisão, nunca comando ou correção automática.

## 3. Vincular aos agentes que você já usa

| Papel | Entrada | Saída | Limite |
|---|---|---|---|
| Coletor, como job do servidor | Cópia e porta escolhidas pelo operador | Resumo filtrado e, apenas sob demanda, JSON privado | Comandos fixos, sem argumentos vindos do modelo |
| Agente avaliador | Skill + resumo filtrado | Hipóteses, prioridades e correções sugeridas | Só leitura; sem terminal, navegador ou acesso ao serviço |
| Revisor humano | Resumo + relatório privado original | Decisão de corrigir, descartar ou investigar | Confirma ambiente, evidência e responsável |

Use a [skill de revisão](../skills/revisao/SKILL.md) com os objetos sanitizados
aceitos por revisar_contagens ou avaliar_acesso. O diretório de relatórios
brutos deve permanecer fora do alcance do modelo.

Referência para apontamentos: CFG001 execução privilegiada; CFG002 montagem do socket Docker; CFG003 permissões amplas no CI; CFG004 validação TLS desativada; CFG005 depuração habilitada; CFG006 padrão de CORS aberto; CFG007 isenção de CSRF em Django; INV001 indicador de inventário criptográfico, não falha confirmada. O modelo não pode indicar arquivo e linha com base apenas no resumo. O revisor usa os arquivos privados para isso.

## 4. Cadência e aceitação

- **A cada mudança:** triagem estática em cópia autorizada. Refaça após correções e compare com baseline do mesmo escopo. Mantenha status de cobertura separado do número de alertas.
- **Monitor local opcional** — consulte o README e limite a uma execução por vez.
  Investigue falhas persistentes sem enviar o log bruto ao modelo.
- **Testes funcionais já autorizados:** em homologação com contas fictícias, confira o que cada perfil deve ver e que ações previstas pode executar. Use critérios de aceite independentes e fluxos normais da aplicação. Não use dados reais nem envie mensagens externas no piloto.
- **Revisão** — confirme que o resumo não contém caminhos, trechos ou segredos.
  Uma resposta HTTP 200 não prova que a aplicação esteja segura.

Fontes: API de chat do Ollama (https://docs.ollama.com/api/chat) e guia NIST de migração pós-quântica (https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/).
