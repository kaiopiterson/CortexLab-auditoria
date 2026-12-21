# Política de Segurança

## Natureza do projeto

O CortexLab-auditoria é uma suíte **defensiva, offline e local**. Não executa
exploração, não acessa rede (exceto `ativo/`, restrito a loopback) e emite
apenas saídas sanitizadas. Use somente em cópias autorizadas e sob o seu
próprio consentimento registrado (RoE).

## Versões suportadas

| Versão | Suportada |
|--------|-----------|
| 1.0.x  | ✅        |
| < 1.0  | ❌        |

## Como reportar uma vulnerabilidade

Prefira o canal privado do GitHub: aba **Security → Report a vulnerability**
(GitHub Security Advisories) do repositório. Se não for possível, abra uma
issue **sem detalhes sensíveis** pedindo um canal privado de contato.

Por favor inclua:
- versão (`python3 auditar.py --version`) e sistema operacional;
- descrição do impacto e do cenário;
- passos de reprodução com **dados sintéticos** (nunca credenciais ou dados
  reais);
- saída relevante já sanitizada (sem caminhos, valores ou segredos).

## Política de divulgação

- Confirmação de recebimento em até **7 dias**.
- Divulgação coordenada em até **90 dias** a partir do reporte, ou antes se
  houver correção disponível e acordo entre as partes.

## Escopo

É considerado vulnerabilidade, por exemplo:
- vazamento de dados sensíveis (caminhos, trechos, valores, segredos) em
  qualquer saída que deveria ser sanitizada;
- leitura fora do escopo autorizado pelo RoE, seguir symlink onde é proibido,
  ou escrever/sobrescrever fora da pasta privada;
- contorno do consentimento (hash canônico do RoE, prazo, kill-switch);
- em `ativo/`, qualquer requisição fora de loopback ou fora do allowlist.

**Fora de escopo:** o fato de a ferramenta não confirmar CVEs, não autenticar
assinaturas, não ser um DAST nem um sandbox — isso é limitação documentada, não
vulnerabilidade (ver `docs/modelo-de-ameaca.md`).

## Boas práticas ao reproduzir

Rode sempre com conta sem privilégios, pasta de saída privada (modo 0700) fora
da cópia auditada, e dados sintéticos. Nunca envie relatórios brutos a serviços
externos ou LLMs.
