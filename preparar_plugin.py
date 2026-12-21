"""Monta catálogo local independente do diretório de trabalho."""
import json
import shutil
import sys
from pathlib import Path

root = Path(__file__).resolve().parent
catalog = Path(sys.argv[1]).resolve()
plugin = catalog / "revisao"
catalog.mkdir(parents=True, exist_ok=False)
for folder in (".codex-plugin", "skills", "agente", "gateway", "mcp_servers"):
    shutil.copytree(root / folder, plugin / folder, ignore=shutil.ignore_patterns("__pycache__"))
for name in ("resumir.py", "revisao_mcp.py"):
    shutil.copyfile(root / name, plugin / name)
server = {"command": sys.executable, "args": ["-I", "-B", str(plugin / "revisao_mcp.py")]}
(plugin / ".mcp.json").write_text(json.dumps({"mcpServers": {"revisao": server}}), encoding="utf-8")
market = catalog / ".agents" / "plugins" / "marketplace.json"
market.parent.mkdir(parents=True)
market.write_text(json.dumps({"name": "cortexlab-local", "plugins": [{
    "name": "cortexlab-revisao", "source": {"source": "local", "path": "./revisao"},
    "policy": {"installation": "AVAILABLE", "authentication": "ON_INSTALL"},
    "category": "Productivity"}]}), encoding="utf-8")
print(catalog)
