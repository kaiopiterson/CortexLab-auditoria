# CortexLab Auditoria: cobertura e próximos passos

| Módulo | Implementado | Limite atual |
|---|---|---|
| ativo/ | Checagens fixas de cabeçalhos, TLS e autorização sintética em loopback | Não sonda redes externas ou executa exploração. |
| iac/ | Triagem de planos Terraform, templates CloudFormation e manifestos Kubernetes em JSON | Não interpreta HCL ou YAML diretamente, nem confirma configuração efetiva em produção. |
| sbom/ | Inventário CycloneDX 1.6 para npm v2/v3 e Pipenv; política local declarativa de licenças | Não resolve dependências, não consulta CVEs e não cobre outros ecossistemas. |
| avaliar/ | Contratos fixos sobre respostas sintéticas capturadas | Não se conecta automaticamente a modelos; não automatiza jailbreak nem extração. |
| supply/ | SHA-256 e consistência de campos de proveniência | Não autentica assinaturas, não roda Cosign e não atribui nível SLSA. |
| segredos/ | Triagem passiva de formatos; relatório por ID e contagem | Não valida credenciais, não inspeciona histórico e roda como etapa explícita, separada do pipeline padrão. |

Antes de usar em homologação: revisar o RoE, verificar permissões e retenção
dos relatórios e rodar a suíte completa com dados sintéticos. Para um selo
de publicação, faça o piloto em uma cópia estável e registre os formatos
e plataformas realmente testados. Não trate nenhuma checagem como garantia
de segurança, aprovação de licença ou evidência de conformidade.

Os próximos passos mais úteis são uma rotina reprodutível de testes em CI
com fixtures sintéticos e um piloto local com autorização. Cobertura de
novos formatos ou verificação de assinaturas deve ser decidida separadamente.
