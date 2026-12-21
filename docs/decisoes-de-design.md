# Decisões de Design (ADRs)

Registros curtos das escolhas críticas. Formato: contexto → decisão →
consequências.

## ADR-001: Zero dependências externas

**Contexto.** Ferramenta de segurança rodada em cópias sensíveis e em CI.
**Decisão.** Usar somente a biblioteca padrão do Python 3.9+.
**Consequências.** Supõe uma superfície de supply chain mínima e instalação
trivial; em troca, reimplementamos parsing/validação com cuidado e abrimos mão
de recursos de libs de terceiros. Regra inegociável (ver CONTRIBUTING.md).

## ADR-002: Consentimento por hash canônico do RoE

**Contexto.** Precisamos de uma autorização explícita, auditável e difícil de
alterar por engano.
**Decisão.** O RoE é um JSON; a execução exige `--confirm-scope` igual ao
SHA-256 do JSON canônico (chaves ordenadas, sem espaços, sem NaN). Prazo máximo
de 7 dias e kill-switch por variável de ambiente.
**Consequências.** Qualquer mudança no RoE invalida a confirmação, evitando
"escopo acidental". Não é assinatura nem autorização externa — apenas vincula o
documento revisado à execução.

## ADR-003: Saída por lista de campos permitidos

**Contexto.** O maior risco é vazar dados sensíveis no relatório.
**Decisão.** A saída compartilhável contém apenas contagens e IDs fixos
(`report.line`, `resumir.py`). O relatório bruto do `auditar.py`, que conserva
nomes de arquivo, nunca é publicado.
**Consequências.** Menos contexto no relatório; em troca, baixa chance de
exfiltração. Contagens ainda exigem revisão antes de compartilhar.

## ADR-004: Rede só em loopback, e só no `ativo/`

**Contexto.** Verificação "ativa" é útil, mas perigosa fora de controle.
**Decisão.** Apenas `ativo/` e `monitor_local.py` tocam a rede, restritos a
`127.0.0.1`/`localhost`, com allowlist de CIDR, TLS verificado, sem redirects e
com teto global de requisições. Negação prevalece.
**Consequências.** Nunca há varredura externa nem descoberta de alvos. Não prova
segurança da aplicação — só verifica contratos fixos no ambiente isolado.

## ADR-005: Abertura de arquivos sem seguir links

**Contexto.** Travessia de diretório e symlink podem escapar do escopo.
**Decisão.** Abrir cada componente do caminho com `O_NOFOLLOW`/`O_DIRECTORY`,
recusar não-regulares, e impor limites de tamanho por arquivo.
**Consequências.** Exige POSIX (Linux/WSL) para a leitura/gravação segura.

## ADR-006: Pipeline não funde módulos sem contrato de merge

**Contexto.** O checklist v1.0 pedia integrar iac/sbom/avaliar/supply ao
`pipeline_seguro.sh`. Hoje só `segredos/` expõe um merge sanitizado com testes
(`segredos.report.pipeline`).
**Decisão.** **Não** reescrever o core para fundir módulos sem o contrato de
merge descrito em CONTRIBUTING.md (valida RoE antes de ler, recebe o estático
por stdin, devolve só o resumo, sem gravar bruto). Até lá, os módulos são
orquestrados isoladamente (`docs/exemplos/pipeline-completo.sh`).
**Consequências.** Mantém intactas as garantias "sem JSON bruto em disco" e
"só publica se as duas etapas terminarem" do pipeline atual. A integração
in-core de cada módulo fica para quando houver o contrato + testes.
