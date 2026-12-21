# CortexLab Segredos: triagem passiva

Identifica **indicadores de formato** de IDs de acesso AWS, tokens GitHub,
chaves Stripe live, cabeçalhos de chaves privadas e algumas senhas literais. Não valida credenciais,
não faz login, não usa DNS ou rede, não examina o histórico Git e não
executa o código analisado. Um indicador pode ser um exemplo e um token
sem indicador pode ser real. Use Python 3.9+ em Linux/WSL.

## RoE e execução

Salve o RoE numa pasta privada fora do alvo. Edite a raiz absoluta
canônica, a expiração UTC futura de até sete dias e os nomes relativos
dos arquivos explicitamente autorizados:

Copie [roe-exemplo.json](roe-exemplo.json) e ajuste os campos. As chaves
'alvo'/'arquivos' também aceitam as grafias 'root'/'files', sem duplicar
aliases. 'padroes_permitidos' aceita os nomes de padrões na tabela abaixo;
se omitido, examina todos para manter o comportamento anterior.
'validacao_ativa' pode apenas ser falso. Qualquer tentativa de ligar
validação ativa causa bloqueio de escopo.

~~~bash
ROE=/caminho/privado/segredos-roe.json
SCOPE=$(python3 -c 'import sys; from pathlib import Path; from segredos.roe import canonical_digest,json_bytes; print(canonical_digest(json_bytes(Path(sys.argv[1]).read_bytes())))' "$ROE")
python3 -m segredos.cli validate --roe "$ROE" --confirm-scope "$SCOPE"
python3 -m segredos.cli --roe "$ROE" --confirm-scope "$SCOPE"
python3 -m unittest -v test_segredos
~~~

'validate' confere o RoE sem abrir os alvos. 'run' emite somente IDs e
contagens. Para persistir o resumo, use '--saida' (ou o alias '--saida-resumo') em pasta privada
fora do checkout e da cópia, criada com modo 0700. O arquivo novo tem
modo 0600 e nunca é sobrescrito. O código 2 indica revisão; 3 bloqueio
de escopo/leitura; 4 falha operacional. 'CORTEXLAB_SEGREDOS_STOP'
interrompe a execução entre arquivos.

### Usar junto ao pipeline estático

A etapa é opcional, para manter o pipeline existente sem alteração de
comportamento quando não houver RoE. Confirme um escopo com raiz igual à
cópia autorizada para a auditoria estática:

~~~bash
bash pipeline_seguro.sh /caminho/copia /pasta/privada/existente \
  --segredos-roe "$ROE" --confirm-scope "$SCOPE"
~~~

O auditor estático passa pelo sanitizador já existente. O módulo só
acrescenta o objeto agregado 'segredos' ao resumo final; não cria relatório
bruto. Quando a opção está ligada, um RoE inválido bloqueia o início
e falhas de leitura ou sanitização impedem a publicação do JSON final.
O código 0 do pipeline indica publicação bem-sucedida, não ausência de
indicadores. Sem as opções acima, o detector não é acionado.

## Sinais e modelo de ameaça

| ID | Nome no RoE | Indício |
|---|---|---|
| SEC001 | AWS_ACCESS_KEY | ID de acesso AWS, não chave secreta |
| SEC002 | GITHUB_TOKEN | Formato de token GitHub |
| SEC003 | STRIPE_LIVE_KEY | Formato Stripe live; não inclui chaves de teste |
| SEC004 | PRIVATE_KEY_HEADER | Cabeçalho de formato conhecido de chave privada |
| SEC006 | PASSWORD_LITERAL | Atribuição entre aspas a password, passwd ou senha; apenas formatos simples |
| SEC005 | — | Arquivo omitido (binário, não UTF-8 ou acima de 1 MiB) |

Veja um [resumo sanitizado de exemplo](saida-exemplo.json).

Cada regra conta no máximo uma vez por arquivo. Para investigar com
menor escopo, aprove um novo RoE com um único arquivo por vez. Nenhum
valor, hash de credencial, nome de arquivo, linha ou trecho sai no
relatório. Até 64 arquivos regulares, todos sem symlink, sem leitura do
histórico ou varredura recursiva. A autorização vincula a lista e a raiz,
não o conteúdo dos arquivos: use uma cópia estável. Se houver indício
real, revise localmente e use o fluxo de rotação ou revogação do provedor
com credenciais administrativas já autorizadas, sem testar o token.
