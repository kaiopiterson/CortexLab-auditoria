# CortexLab Auditoria IaC offline

Lê apenas cópias locais JSON já disponíveis: plano Terraform 1.x
('terraform-plan'), template CloudFormation ('cloudformation') ou manifesto
Kubernetes ('kubernetes'). Requer Python 3.9+, biblioteca padrão e Linux/WSL
para abertura segura de arquivos. Nunca inicia ferramentas IaC, importa código
auditado, usa DNS ou acessa rede.

## Regras indicativas

| ID | Sinal |
|---|---|
| IAC001 | ACL S3 explicitamente pública |
| IAC002 | Ingresso em security group com CIDR aberto IPv4/IPv6 |
| IAC003 | Contêiner privilegiado em Pod, controlador compatível ou CronJob |
| IAC004 | Criptografia de armazenamento RDS explicitamente desativada |

A unidade é recurso para AWS/CloudFormation e contêiner para IAC003. O contador
de recursos não deve ser somado ao de achados. O motor não avalia HCL, YAML,
políticas S3, bloqueio público efetivo, roteamento, valores dinâmicos, funções
intrínsecas, recursos já implantados ou a política efetiva do cluster. No
Terraform, analisa resource_changes, não todo o inventário do estado.
Inconclusivos e cobertura vazia exigem revisão; zero achados não prova segurança.

## RoE e execução

Salve o objeto abaixo como roe.json fora da cópia auditada. Substitua a raiz
por um caminho absoluto canônico e a expiração por UTC futura, no máximo sete
dias. Informe somente arquivos efetivamente autorizados, sem links simbólicos.

~~~json
{
  "schema_version": 1,
  "expires_at": "2027-01-01T12:00:00Z",
  "root": "/home/operador/copia-iac",
  "inputs": [
    {"path": "plan.json", "format": "terraform-plan"},
    {"path": "stack.json", "format": "cloudformation"},
    {"path": "deploy.json", "format": "kubernetes"}
  ]
}
~~~

No checkout do CortexLab-auditoria:

~~~bash
ROE=/caminho/privado/roe.json
SCOPE=$(python3 -c 'import sys; from pathlib import Path; from iac.roe import canonical_digest,read_json; print(canonical_digest(read_json(Path(sys.argv[1]).read_bytes())))' "$ROE")
python3 -m iac.cli validate --roe "$ROE" --confirm-scope "$SCOPE"
python3 -m iac.cli run --roe "$ROE" --confirm-scope "$SCOPE"
python3 -m unittest -v iac.test_iac
~~~

O hash confirma o documento revisado; não é assinatura nem fixa a versão dos
arquivos analisados. 'validate' confirma o RoE sem abrir os documentos IaC.
Se quiser persistir, crie uma pasta privada fora da cópia e do checkout
('(umask 077; mkdir -p "$HOME/cortexlab-iac")') e acrescente
'--saida-resumo "$HOME/cortexlab-iac/iac-resumo.json"'. O arquivo novo fica
0600 e não é sobrescrito. Para impedir uma execução, configure
'CORTEXLAB_IAC_STOP' no ambiente antes de iniciá-la.

Códigos: 0 sem achados ou RoE válido; 2 achados, inconclusivos ou cobertura
vazia; 3 bloqueio de escopo; 4 documento inválido ou falha de escrita.

## Modelo de ameaça

O plano JSON pode conter informações sensíveis mesmo quando a ferramenta
original as mascara em tela. Trate os arquivos brutos como privados. A leitura
é limitada a 32 arquivos regulares autorizados, até 8 MiB por documento,
com abertura sem links. A saída usa apenas IDs fixos e contagens, sem nomes,
caminhos ou valores. Não é sandbox para uma cópia sendo alterada, assinatura
de integridade, isolamento contra outro processo do mesmo usuário ou garantia
contra inferências a partir das contagens. Use uma cópia estável e dados
fictícios sempre que possível. O módulo não altera o pipeline existente.
