# CortexLab Auditoria Defensiva v0.1

Primeira entrega portátil, sem instalação de dependências. Requer Python 3.9+.
Não usa rede, não executa código do projeto lido, não tenta login, não explora falhas e não altera o alvo. Os apontamentos são candidatos, não vulnerabilidades confirmadas nem prova de segurança. Use uma cópia local estável, com permissões de leitura mínimas, sem dados de clientes e sem segredos.

## 1. Executar no servidor, sem instalar na produção

Clone o repositório ou baixe e extraia o ZIP do GitHub. No terminal, entre na pasta do projeto e valide a execução:

    python3 teste.py
    python3 auditar.py fixtures

Depois faça a primeira leitura de um clone/cópia local de homologação:

    python3 auditar.py /caminho/meu-projeto-homolog > auditoria.json

No Windows, substitua python3 por py -3 e use o caminho da cópia. Grave a saída fora da pasta auditada. O JSON não inclui trechos dos arquivos nem valores encontrados, mas revela nomes, caminhos relativos e referências; mantenha-o privado. Não suba a ferramenta como serviço. Conteúdo com mais de 512 KiB, arquivos binários, certas pastas geradas e arquivos sensíveis comuns são ignorados. Limite de 50 mil arquivos visitados e 5 mil achados. Não distingue automaticamente código ativo, testes e exemplos. Não é sandbox para um diretório sendo modificado por terceiros.

## 2. Ordem do piloto

1. Reserve 25 min para revisar configuração de contêiner, CI e transporte; pausa de 5 min.
2. Escolher até três achados e registrar arquivo/linha, ambiente, evidência, correção, responsável e como verificar a correção. Não corrigir automaticamente.
3. Validar código corrigido em ambiente isolado, com testes funcionais já autorizados: acessar páginas públicas, entrar com duas contas fictícias permitidas e confirmar que permissões e dados seguem os requisitos declarados. Usar apenas fluxos esperados do produto, sem payloads ou sondagem. Em fluxos com e-mail, use uma caixa de teste sem entrega externa.
4. Rode novamente no mesmo escopo e compare. Ausência de um achado pode indicar mudança de cobertura. Para análise de dependências, gere e avalie um SBOM com ferramentas aprovadas. Esta versão lista arquivos, não consulta CVEs.

## 3. Preparação pós-quântica

Use inventario-cripto.csv como ficha manual. Comece por HTTPS no proxy/túnel, assinatura/autenticação, SSH, backups e dependências. Identifique onde termina o TLS e quem é responsável, inclusive serviços gerenciados. Separe o que o código sugere do que a configuração/documentação confirma. Não colete material de chave ou credenciais. Anote retenção, fornecedor, compatibilidade, homologação e plano de reversão. Não tire conclusões só do nome de um algoritmo, nem faça troca automática: use implementações mantidas e padrões existentes.

- NIST NCCoE: https://pages.nist.gov/nccoe-migration-post-quantum-cryptography/
- NIST CSRC: https://csrc.nist.gov/projects/post-quantum-cryptography
