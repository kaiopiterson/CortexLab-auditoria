"""Uma verificação HTTP local de saúde, sem seguir redirecionamentos."""
import argparse
from datetime import datetime, timezone
from http import client
import json
from time import monotonic

__version__ = "1.0.0"

ROUTES = ("/health", "/healthz", "/readyz")


def check(port, route):
    if type(port) is not int or not 1 <= port <= 65535 or route not in ROUTES:
        raise ValueError("Porta ou rota fora do escopo.")
    # Não lê proxy do ambiente, não usa DNS, nem recebe um host como entrada.
    conn = client.HTTPConnection("127.0.0.1", port, timeout=3)
    started = monotonic()
    status, cookie = None, False
    try:
        conn.request("GET", route, headers={"Connection": "close"})
        with conn.getresponse() as response:
            status = response.status
            cookie = response.getheader("Set-Cookie") is not None
            # Não lê o corpo nem serializa cabeçalhos ou detalhes de exceções.
        state = "ok" if status == 200 and not cookie else "revisar"
    except (OSError, client.HTTPException):
        state = "indisponivel"
    finally:
        conn.close()
    return {"verificacao":"http_local_saude_sem_sessao", "horario_utc":datetime.now(timezone.utc).isoformat(),
            "resultado":state, "http_status":status, "emitiu_cookie":cookie,
            "duracao_ms":round((monotonic()-started)*1000)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--version", action="version", version=f"cortexlab-auditoria {__version__}")
    parser.add_argument("--porta", type=int, required=True)
    parser.add_argument("--rota", choices=ROUTES, default="/health")
    args = parser.parse_args()
    if not 1 <= args.porta <= 65535:
        parser.error("Porta deve estar entre 1 e 65535.")
    result = check(args.porta, args.rota)
    print(json.dumps(result, ensure_ascii=True))
    return 0 if result["resultado"] == "ok" else 2


if __name__ == "__main__":
    raise SystemExit(main())
