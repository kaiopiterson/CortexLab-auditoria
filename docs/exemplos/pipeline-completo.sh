#!/usr/bin/env bash
# Exemplo end-to-end: orquestra os módulos como passos AUTORIZADOS e SEPARADOS.
#
# IMPORTANTE (decisão de design): este exemplo NÃO funde os módulos dentro do
# core `pipeline_seguro.sh`. Hoje apenas `segredos/` expõe uma camada de merge
# sanitizada (segredos.report.pipeline) validada por testes. Até que iac/sbom/
# avaliar/supply exponham um contrato de merge equivalente (ver CONTRIBUTING.md
# e docs/decisoes-de-design.md), cada módulo roda isolado, confirma seu próprio
# RoE e grava sua saída sanitizada em uma pasta privada. Nada de JSON bruto.
#
# Requisitos: Python 3.9+, Linux/WSL, cada RoE já revisado por você.
set -euo pipefail
umask 077

[[ $# -eq 2 ]] || { echo "Uso: bash pipeline-completo.sh CHECKOUT PASTA_PRIVADA"; exit 1; }
REPO="$(cd -- "$1" && pwd -P)"       # checkout do CortexLab-auditoria
OUT="$(cd -- "$2" && pwd -P)"        # pasta privada 0700, fora do checkout e das cópias
[[ -d "$OUT" ]] || { echo "Crie antes a pasta privada de saída (umask 077; mkdir)."; exit 1; }

# Calcula o hash canônico de um RoE (igual ao que cada módulo confirma).
hash_roe() { python3 -c 'import json,sys; from ativo.roe import canonical_digest; print(canonical_digest(json.load(open(sys.argv[1], encoding="utf-8"))))' "$1"; }

# Ajuste os caminhos dos RoE abaixo para os seus (revisados e com prazo válido).
export PYTHONPATH="$REPO"
cd "$REPO"

run_modulo() {
  local nome="$1" roe="$2"; shift 2
  [[ -f "$roe" ]] || { echo "[skip] $nome: RoE ausente ($roe)"; return 0; }
  local h; h="$(hash_roe "$roe")"
  echo "[*] $nome"
  python3 -m "$nome.cli" run --roe "$roe" --confirm-scope "$h" \
    --saida-resumo "$OUT/${nome}-resumo.json" "$@" \
    || echo "    (código != 0: revisão/bloqueio/falha — veja o resumo)"
}

# Triagem estática + (opcional) segredos, pelo pipeline seguro já existente:
#   bash pipeline_seguro.sh "$COPIA" "$OUT" [--segredos-roe ROE --confirm-scope HASH]

run_modulo iac     "$OUT/iac-roe.json"
run_modulo sbom    "$OUT/sbom-roe.json" --saida-sbom "$OUT/projeto.cdx.json"
run_modulo avaliar "$OUT/avaliar-roe.json"
run_modulo supply  "$OUT/supply-roe.json"

echo "[+] Resumos sanitizados em: $OUT"
echo "[!] Revise cada resumo antes de compartilhar. Não encaminhe o SBOM privado a serviços externos."
