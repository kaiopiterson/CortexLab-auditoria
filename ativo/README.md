# CortexLab: verificação ativa isolada

Python 3.9+ e biblioteca padrão. A gravação privada requer POSIX (use Linux
ou WSL). Use apenas em cópia isolada de homologação sob seu controle.
O módulo não se conecta a serviços remotos, não descobre alvos ou rotas,
não lê o corpo de respostas, não segue redirects nem instala um agendamento.
Não diga que um site está seguro com base nesse resultado.

## 1. Preparar o escopo (RoE)

Salve um JSON como o exemplo abaixo, escolhendo porta, rotas exatas e uma
expiração futura em UTC de até sete dias. A porta do exemplo é fictícia; para
testar sem serviço próprio, use os testes com servidor sintético.

~~~json
{
  "schema_version": 1,
  "roe_id": "laboratorio-01",
  "expires_at": "2027-01-01T12:00:00Z",
  "targets": [
    {
      "scheme": "http",
      "host": "127.0.0.1",
      "port": 8080,
      "allowed_paths": ["/health"],
      "methods": ["HEAD", "OPTIONS"]
    }
  ],
  "network_guard": {
    "allowlist_cidrs": ["127.0.0.1/32"],
    "deny_cidrs": ["169.254.0.0/16", "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
    "timeout_seconds": 2,
    "verify_tls": true,
    "allow_redirects": false,
    "max_redirects": 0
  },
  "limits": {"rps": 2, "burst": 1, "max_requests": 4},
  "auth_synthetic": null
}
~~~

Não coloque dados privados em 'roe_id', nos caminhos ou no exemplo. Só
são permitidos IPs literais de loopback ou o nome exato 'localhost'.
Valida-se todo o conjunto retornado pelo resolvedor contra a lista permitida,
e o endereço numérico aprovado fica fixo na execução. Se 'localhost'
retornar IPv4 e IPv6, os dois devem estar explicitamente permitidos (ou use
o literal apropriado). Redes privadas fora de loopback, metadata/link-local,
hosts externos e destinos fora do escopo são bloqueados. Negação prevalece.
Em HTTPS a verificação de nome e cadeia é obrigatória; configure uma CA de
teste confiável na instalação Python se necessário. Em Python sem a API
pública 'get_verified_chain', o handshake ainda valida a cadeia, mas o
relatório não sinaliza a disponibilidade da cadeia completa.

Para ativar o canário, inclua a rota de teste dedicada '/_canary/check'
no alvo e configure 'auth_synthetic' como
'{"env_var":"CORTEXLAB_CANARY_LAB","path":"/_canary/check"}'. Carregue uma
credencial **fictícia** começando por 'cortexlab-test-' nessa variável.
Não use credenciais reais. O perfil só faz dois HEADs nessa rota, com
e sem o token; espera 401/403 sem o token e 200/204 com ele. Um resultado
diferente indica que o contrato de teste precisa de revisão.

## 2. Confirmar e executar

Crie pasta de saída privada, fora do checkout, sem sincronização automática.
Edite e revise o RoE antes de gerar o hash. O hash confirma o documento
exato; não é uma assinatura ou autorização externa.

~~~bash
(umask 077; mkdir -p "$HOME/cortexlab-ativo")
ROE="$HOME/cortexlab-ativo/roe.json"
SCOPE=$(python3 -c 'import json,sys; from ativo.roe import canonical_digest; print(canonical_digest(json.load(open(sys.argv[1], encoding="utf8"))))' "$ROE")
python3 -m ativo.cli run --roe "$ROE" --confirm-scope "$SCOPE" \
  --perfis cors_headers,tls_redirects \
  --saida-evidencias "$HOME/cortexlab-ativo/evidencias-01.jsonl"
~~~

'--perfis' aceita nomes separados por vírgulas; adicione 'authz_canary'
somente para o fixture acima. '--rps' e '--timeout-seg' apenas reduzem os
limites autorizados. '--saida-resumo' grava o JSON em arquivo novo em vez do
stdout quando a saída pode ser aberta. Arquivos novos têm modo 0600 e não
sobrescrevem arquivos existentes. Em falha inicial, há um resumo mínimo no
stdout. Em falha durante a execução, o resumo registra somente as etapas
completas e separa requisições tentadas dos checks concluídos.

Para interromper, defina 'limits.stop_file' com o caminho absoluto de um
arquivo que ainda não existe, antes de confirmar o RoE. Crie esse arquivo
em outro terminal para impedir novas requisições; a atual pode terminar
dentro de seu timeout de socket. Para bloquear desde a partida, também
pode iniciar com 'CORTEXLAB_ACTIVE_STOP=1'. A cadência é serial, com balde
de fichas, teto global calculado antes da conexão e sem retries.

## 3. Interpretar

- **ACT001:** preflight devolveu a origem sintética fixa.
- **ACT002:** preflight devolveu origem curinga.
- **ACT003:** resposta de preflight emitiu cookie sem o conjunto esperado
  de flags. Revisar a intenção do cookie; a regra não confirma falha.
- **ACT004:** protocolo TLS negociado fora da lista aceita pelo perfil.
- **ACT005:** redirect observado e não seguido; destino nunca é registrado.
- **ACT006:** divergência no contrato de autorização do canário sintético.

O JSON e o JSONL contêm classes de status, IDs, sinais e contagens. Não
copiam valores de Authorization, Cookie, Set-Cookie, Location, cabeçalhos de
autenticação, certificados, corpo, tokens, endereços ou caminhos. Ainda assim,
revise o resumo antes de compartilhá-lo. O modo não faz uma varredura de
dependências nem prova a política da aplicação para outras origens ou rotas.

Saída: **0** execução limpa, **2** revisão, **3** escopo/guardrail recusado,
**4** falha operacional ou de rede. Teste sem instalação:

~~~bash
python3 -m unittest -v ativo.test_ativo
~~~
