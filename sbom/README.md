# CortexLab SBOM offline

Inventário privado no formato CycloneDX 1.6 e avaliação de licenças offline.
Python 3.9+, biblioteca padrão, Linux/WSL. Lê 'package-lock.json' e
'npm-shrinkwrap.json' v2/v3, e dependências com versão fixada em 'Pipfile.lock'
especificação 6. Não executa npm, Pipenv, código auditado, shells ou DNS.
Não consulta CVEs, não resolve dependências, não monta grafo nem inspeciona
binários ou containers. Entradas não suportadas são contadas como omitidas.

## RoE e política JSON

Salve como roe.json numa pasta privada. Ajuste a raiz absoluta, caminhos
relativos exatos e expiração UTC futura de até sete dias. As listas
'allow' e 'deny' fazem parte do JSON confirmado pelo hash. São comparações
literais, sensíveis à caixa. O módulo não interpreta operadores de
expressões SPDX, não escolhe alternativas e não avalia compatibilidade legal.

~~~json
{
  "schema_version": 1,
  "expires_at": "2027-01-01T12:00:00Z",
  "root": "/home/operador/copia-projeto",
  "lockfiles": ["package-lock.json", "backend/Pipfile.lock"],
  "policy": {"allow": ["MIT", "Apache-2.0"], "deny": ["AGPL-3.0-only"]}
}
~~~

Uma licença negada prevalece quando aparece entre declarações divergentes.
Uma declaração ausente, desconhecida, não prevista ou conflitante é
inconclusiva quando nenhuma declaração está na lista de negação.
Pipfile.lock não é fonte de licença: seus componentes são inconclusivos.
Campos de licença do npm são autodeclarados, não prova do texto distribuído.

## Executar

~~~bash
(umask 077; mkdir -p "$HOME/cortexlab-sbom")
ROE="$HOME/cortexlab-sbom/roe.json"
SCOPE=$(python3 -c 'import sys; from pathlib import Path; from sbom.roe import canonical_digest,json_bytes; print(canonical_digest(json_bytes(Path(sys.argv[1]).read_bytes())))' "$ROE")

python3 -m sbom.cli run --roe "$ROE" --confirm-scope "$SCOPE" \
  --saida-sbom "$HOME/cortexlab-sbom/projeto.cdx.json"
python3 -m sbom.cli validate --roe "$ROE" --confirm-scope "$SCOPE"
python3 -m unittest -v sbom.test_sbom
~~~

'run' grava o SBOM CycloneDX em novo arquivo privado e imprime **só** o resumo
sanitizado. 'validate' reavalia a política diretamente nos lockfiles sem
gravar SBOM; não é um validador de esquema para documentos CycloneDX de
terceiros. Opcionalmente use '--saida-resumo' em ambos os comandos. Os
destinos devem estar em pasta privada preexistente, fora do checkout e
da cópia auditada. Arquivos são exclusivos, 0600, e não se sobrescrevem.
Se faltar espaço ou ocorrer outro erro de escrita, descarte qualquer saída
incompleta ou vazia da execução e use nomes novos ao repetir.

- **SBOM001:** licença negada.
- **SBOM002:** evidência de licença inconclusiva.
- **SBOM003:** entrada omitida, como link, dependência editável ou versão não suportada.
- **SBOM004:** inventário sem componentes.

Códigos: 0 sem alertas, 2 revisão necessária, 3 bloqueio de escopo ou
permissão, 4 erro de documento ou operação. A variável
'CORTEXLAB_SBOM_STOP' impede novas leituras e o processamento restante;
não interrompe uma leitura de arquivo já iniciada.

## Modelo de ameaça

Até 12 lockfiles, 8 MiB por arquivo e 24 mil entradas no total. Só abre
arquivos regulares em escopo, sem seguir links. O hash confirma o RoE e a
política, não a integridade dos lockfiles. Use cópia estável, sem dados de
clientes, e não confie em nomes/versões como prova de procedência. O SBOM
privado necessariamente contém os identificadores e versões de componentes,
que podem revelar dependências internas. Não encaminhe esse arquivo a LLMs,
registries públicos ou serviços externos. O resumo contém apenas números
e IDs fixos. URLs resolvidas, caminhos internos, integridades, credenciais,
nomes de origens e metadados livres nunca são copiados.

Referências: [CycloneDX JSON 1.6](https://cyclonedx.org/docs/1.6/json/) e
[package-lock.json do npm](https://docs.npmjs.com/cli/v11/configuring-npm/package-lock-json),
[Pipfile.lock no Pipenv](https://pipenv.pypa.io/en/latest/faq.html).

## Integração opcional ao pipeline estático

Assim como `segredos/`, o `sbom/` pode anexar seu resumo sanitizado ao relatório
final do pipeline, sem gravar nada bruto. Confirme um RoE cuja raiz seja igual à
cópia autorizada da auditoria estática:

~~~bash
bash pipeline_seguro.sh /caminho/copia /pasta/privada/existente \
  --sbom-roe "$ROE" --confirm-scope "$SCOPE"
~~~

O auditor estático passa pelo sanitizador existente e o módulo acrescenta apenas
o objeto agregado `sbom` (contagens e IDs; nunca os componentes). Um RoE inválido
bloqueia o início e qualquer falha impede a publicação do JSON final. A opção é
alternativa à de `--segredos-roe`; cada execução usa um módulo por vez.
