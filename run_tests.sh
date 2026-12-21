#!/usr/bin/env bash
# Executa toda a suíte de testes com a biblioteca padrão (unittest).
# Testes da raiz (triagem estática, monitor, pipeline) + testes de cada módulo.
# Uso: bash run_tests.sh
set -euo pipefail
cd -- "$(dirname -- "$0")"

echo "== Raiz: triagem estática, monitor e pipeline =="
python3 -m unittest -v teste teste_monitor teste_pipeline

echo
echo "== Módulos (descoberta recursiva de test_*.py) =="
python3 -m unittest discover -v -s . -p "test_*.py"

echo
echo "[+] Todos os testes concluídos."
