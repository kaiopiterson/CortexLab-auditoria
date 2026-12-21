# CortexLab Supply: integridade offline

Compara o SHA-256 de binários, arquivos de release ou imagens de contêiner
já exportadas com os hashes esperados no RoE. Analisa bytes, sem abrir
arquivos compactados, rodar contêineres ou importar código. Python 3.9+,
biblioteca padrão, Linux/WSL. Sem rede, Cosign, subprocessos ou registros.

Opcionalmente, compara campos de um Statement in-toto v1 com predicado
SLSA de proveniência v1: nome do subject, digest SHA-256 e builder.id,
além da impressão digital do próprio documento. Isso **não autentica
uma assinatura**, não valida o esquema inteiro, não prova a origem do
artefato e **não atribui nível SLSA**. Para decisões de admissão que exigem
assinatura, uma verificação de confiança independente é indispensável.

## Escopo

Salve o RoE fora da cópia auditada. Ajuste raiz absoluta, prazo UTC futuro
de até sete dias e caminhos relativos. Obtenha os hashes esperados de uma
fonte independente confiável. Calcular o hash do único arquivo recebido e
usá-lo como seu próprio valor esperado não atesta de onde o arquivo veio.

~~~json
{
  "schema_version": 1,
  "root": "/home/operador/release",
  "expires_at": "2027-01-01T12:00:00Z",
  "max_total_bytes": 104857600,
  "artifacts": [
    {
      "path": "imagem.tar",
      "sha256": "<64 caracteres hexadecimais do artefato esperado>",
      "provenance": null
    }
  ]
}
~~~

Para conferir também uma declaração local, troque null por um objeto com
'path' para o JSON, 'sha256' esperado do documento, 'subject' com o nome
exato e 'builder' com o ID esperado. Pode usar URIs como identificadores
no subject e no builder: não serão abertas. O formato opcional não aceita
envelope DSSE nem consome recibos remotos.

~~~bash
ROE=/caminho/privado/roe.json
SCOPE=$(python3 -c 'import sys; from pathlib import Path; from supply.roe import canonical_digest,json_bytes; print(canonical_digest(json_bytes(Path(sys.argv[1]).read_bytes())))' "$ROE")
python3 -m supply.cli validate --roe "$ROE" --confirm-scope "$SCOPE"
python3 -m supply.cli run --roe "$ROE" --confirm-scope "$SCOPE"
python3 -m unittest -v supply.test_supply
~~~

'validate' verifica apenas o RoE; 'run' verifica os bytes autorizados.
Opcionalmente use '--saida-resumo' para criar arquivo novo 0600 em pasta
privada já existente e fora do checkout e da cópia auditada. O relatório não
contém caminhos, nomes, URIs, hashes, certificados ou conteúdo. A variável
'CORTEXLAB_SUPPLY_STOP' interrompe o trabalho entre blocos de leitura.

- SUP001: o artefato diverge do checksum esperado.
- SUP002: o documento de proveniência ou campos verificados não conferem.
- SUP003: campos conferem, mas a declaração continua sem autenticação.

Códigos: 0 integridade local OK ou RoE validado; 2 revisão; 3 bloqueio de
escopo/leitura; 4 falha operacional. Mesmo com saída 0, os campos
signature_status e slsa_status não afirmam assinatura nem conformidade.

## Modelo de ameaça

Limita a leitura a 24 artefatos, 256 KiB por declaração e até 4 GiB de
orçamento total, conforme o RoE. Faz leitura por blocos, recusa links
simbólicos e aborta em mudanças detectáveis durante a leitura. O hash do RoE
vincula a autorização à lista, aos hashes e ao prazo; não substitui assinatura.
Use uma cópia estável, fora de diretórios controlados por terceiros. Um
checksum igual indica que os bytes correspondem ao digest fornecido,
não que o produtor é confiável ou que o artefato está livre de falhas.

Referências: [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md)
e [SLSA Provenance](https://slsa.dev/spec/v1.0/provenance).
