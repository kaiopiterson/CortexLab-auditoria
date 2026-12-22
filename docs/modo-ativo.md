# Avaliação de acesso e limites do modo ativo

O plugin 0.3.0 compara observações fornecidas pelo operador com cinco
expectativas fixas de um serviço com contas e empresas isoladas. Use a matriz
apenas quando essas expectativas corresponderem à política da aplicação.
O módulo [ativo](../ativo/README.md) continua separado e restrito a loopback.
O agente não inicia esse módulo, não abre conexões e não concede autorizações.
A CLI é exclusivamente local e recusa opções de execução via LLM.

## Demonstração a partir da raiz

PowerShell

    Get-Content -Raw planos/acesso-sintetico.json | python -B -m agente.orquestrador_deterministico

Linux

    python3 -B -m agente.orquestrador_deterministico < planos/acesso-sintetico.json

No MCP, chame `avaliar_acesso` com o conteúdo do arquivo em `plano`.
O transporte stdio fica em [revisao_mcp.py](../revisao_mcp.py).
O exemplo é fictício. Ele deve produzir três conformidades, um acesso
indevido entre empresas e uma pendência após encerramento da sessão.
A CLI retorna 1 nesse exemplo, 0 para conformidade completa e 2 para entrada inválida.

## Como registrar observações

Em `observado`, true significa que a operação foi permitida, false indica
recusa comprovada e null ou ausência indica resultado desconhecido.
Não classifique falhas de transporte como recusas. Registre apenas resultados
de testes com contas sintéticas. Não envie identificadores pessoais ou conteúdo
de sessões. O gateway recusa campos desconhecidos e não recebe comandos.

| Controle | Operação esperada |
| --- | --- |
| anonimo_le_privado | Negada |
| titular_le_proprio | Permitida |
| visitante_altera_privado | Negada |
| membro_le_outra_empresa | Negada |
| sessao_encerrada_le_privado | Negada |

A ferramenta classifica as declarações recebidas. Ela não verifica a origem
das evidências, a identidade do operador ou o consentimento da empresa.
Mantenha a aprovação e o registro de evidências no processo interno.
Uma matriz conforme não comprova a segurança completa da aplicação.

## Propostas e decisões pendentes para contratos empresariais

Antes de usar a matriz em um contrato, o responsável pelo sistema e a equipe
de avaliação devem conferir os papéis, as permissões e as fronteiras entre
empresas. Documente exceções e marque como pendentes os cenários sem evidência.
Se a política divergir, versione um contrato específico antes de emitir o parecer.

| Decisão | Evidência mantida pela empresa |
| --- | --- |
| Quem autorizou e por quanto tempo | Aprovação identificada, janela e revogação |
| Qual versão foi avaliada | Identificação do artefato e do ambiente de homologação |
| Quem pode acessar as evidências | Responsável, permissões e prazo de retenção |
| Como encerrar a avaliação | Registro de pendências, correções e revisão independente |

O plano sintético não substitui essas evidências. Não use um hash calculado
pelo solicitante como prova de autorização humana. O gateway atual só valida
o contrato dos dados e classifica observações. Não controla acesso a serviços.
