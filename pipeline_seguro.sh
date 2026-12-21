#!/usr/bin/env bash
set -euo pipefail
umask 077

fail() { printf '%s\n' "$*" >&2; exit 1; }
[[ $# -eq 2 || $# -eq 6 ]] || fail 'Uso: bash pipeline_seguro.sh COPIA_LOCAL SAIDA_PRIVADA [--segredos-roe|--sbom-roe ROE --confirm-scope HASH]'
modulo=""
if [[ $# -eq 6 ]]; then
    [[ "$5" == --confirm-scope ]] || fail 'Opções de escopo inválidas.'
    case "$3" in
        --segredos-roe) modulo="segredos" ;;
        --sbom-roe) modulo="sbom" ;;
        *) fail 'Opções de escopo inválidas.' ;;
    esac
fi

[[ -d "$1" && ! -L "$1" ]] || fail 'Origem inválida: informe uma pasta, não um link.'
[[ -d "$2" && ! -L "$2" ]] || fail 'Crie primeiro uma pasta privada de saída, fora da origem.'
origem=$(cd -- "$1" && pwd -P)
destino=$(cd -- "$2" && pwd -P)
if [[ "$destino" == "$origem" || "$destino" == "$origem/"* ]]; then
    fail 'A saída deve ficar fora da pasta auditada.'
fi

python3 -I - "$destino" <<'PY_CHECK' || fail 'A pasta de saída precisa pertencer ao usuário e não pode dar acesso ao grupo ou a outros.'
import os
import stat
import sys

info = os.stat(sys.argv[1])
sys.exit(0 if info.st_uid == os.getuid() and not stat.S_IMODE(info.st_mode) & 0o077 else 1)
PY_CHECK

scripts=$(cd -- "$(dirname -- "$0")" && pwd -P)
projecao_modulo() {
    # Carrega apenas módulos do checkout da ferramenta, nunca do alvo.
    python3 -I -c 'import sys, importlib; sys.path.insert(0, sys.argv[1]); mod = importlib.import_module(sys.argv[2] + ".report"); sys.exit(mod.pipeline(sys.argv[3:]))' "$scripts" "$modulo" "$@"
}
if [[ $# -eq 6 ]]; then
    projecao_modulo validate "$origem" "$4" "$6" || fail "RoE de ${modulo} recusado. Nada foi publicado."
fi
run=$(mktemp -d -- "$destino/execucao.XXXXXXXX")
tmp="$run/.resumo.tmp"
cleanup() {
    rm -f -- "$tmp"
    rmdir -- "$run" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

if [[ $# -eq 6 ]]; then
    if ! python3 -I "$scripts/auditar.py" "$origem" |
        projecao_modulo merge "$origem" "$4" "$6" > "$tmp"; then
        fail 'Auditoria ou sanitização falhou. Nenhum relatório final foi publicado.'
    fi
else
    if ! python3 -I "$scripts/auditar.py" "$origem" |
        python3 -I "$scripts/resumir.py" - > "$tmp"; then
        fail 'Auditoria ou sanitização falhou. Nenhum relatório final foi publicado.'
    fi
fi
[[ -s "$tmp" ]] || fail 'Sanitização produziu saída vazia.'
mv -- "$tmp" "$run/sanitizado.json"
trap - EXIT INT TERM
printf '%s\n' "$run/sanitizado.json"
