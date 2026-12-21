"""Avaliação ativa autorizada: catálogo fixo, allowlist e aprovação humana.

Diferente de ativo/ (loopback, só biblioteca padrão), este módulo orquestra
scanners externos NÃO-destrutivos contra uma allowlist de alvos do laboratório.
Exceção documentada à regra de zero dependências: requer as ferramentas
instaladas (ver README). Nenhuma ação roda sem passar pela allowlist E pela
confirmação interativa de um humano. A LLM apenas PROPÕE (perfil, alvo); o
plano é tratado como dado não-confiável.
"""

__version__ = "1.0.0"
