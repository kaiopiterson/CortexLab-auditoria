# CortexLab Segredos: triagem passiva

Identifica **indicadores de formato** de IDs de acesso AWS, tokens GitHub,
chaves Stripe live e cabeçalhos de chaves privadas. Não valida credenciais,
não faz login, não usa DNS ou rede, não examina o histórico Git e não
executa o código analisado. Um indicador pode ser um exemplo e um token
sem indicador pode ser real. Use Python 3.9+ em Linux/WSL.

## RoE e execução

Salve o RoE numa pasta privada fora do alvo. Edite a raiz absoluta
canônica, a expiração UTC futura de até sete dias e os nomes relativos
dos arquivos explicitamente autorizados:

~~~json
{
  "schema_version": 1,
  "root": "/home/operador/copia",
  "expires_at": "2027-01-01T12:00:00Z",
  "files": ["deploy/config.yaml", ".env.example"]
}
~~~

~~~bash
ROE=/caminho/privado/segredos-roe.json
SCOPE=$(python3 -c 'import sys; from pathlib import Path; from segredos.roe import canonical_digest,json_bytes; print(canonical_digest(json_bytes(Path(sys.argv[1]).read_bytes())))' "$ROE")
python3 -m segredos.cli validate --roe "$ROE" --confirm-scope "$SCOPE"
python3 -m segredos.cli run --roe "$ROE" --confirm-scope "$SCOPE"
python3 -m unittest -v segredos.test_segredos
~~~

'validate' confere o RoE sem abrir os alvos. 'run' emite somente IDs e
contagens. Para persistir o resumo, use '--saida-resumo' em pasta privada
fora do checkout e da cópia, criada com modo 0700. O arquivo novo tem
modo 0600 e nunca é sobrescrito. O código 2 indica revisão; 3 bloqueio
de escopo/leitura; 4 falha operacional. 'CORTEXLAB_SEGREDOS_STOP'
interrompe a execução entre arquivos.

### Usar junto ao pipeline estático

Mantenha as duas etapas explícitas: execute 'pipeline_seguro.sh' para a
triagem estática regular e depois execute o comando 'segredos.cli run'
acima com o RoE confirmado. Os resultados são separados e sanitizados.
A detecção não é acionada pelo pipeline estático automaticamente.

## Sinais e modelo de ameaça

- SEC001: candidato a ID de acesso AWS, não a chave secreta em si.
- SEC002: formato de token GitHub.
- SEC003: formato de chave Stripe live. Chaves de teste não são avaliadas.
- SEC004: cabeçalho de formato conhecido de chave privada.
- SEC005: arquivo omitido (binário, não UTF-8 ou acima de 1 MiB).

Cada regra conta no máximo uma vez por arquivo. Para investigar com
menor escopo, aprove um novo RoE com um único arquivo por vez. Nenhum
valor, hash de credencial, nome de arquivo, linha ou trecho sai no
relatório. Até 64 arquivos regulares, todos sem symlink, sem leitura do
histórico ou varredura recursiva. A autorização vincula a lista e a raiz,
não o conteúdo dos arquivos: use uma cópia estável. Se houver indício
real, revise localmente e use o fluxo de rotação ou revogação do provedor
com credenciais administrativas já autorizadas, sem testar o token.
