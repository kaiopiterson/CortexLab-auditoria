"""Projeta somente contagens e IDs conhecidos; não copia trechos ou caminhos."""
from collections import Counter
from pathlib import Path
import argparse
import json
import sys

__version__ = "1.0.0"

RULES = ('CFG001', 'CFG002', 'CFG003', 'CFG004', 'CFG005', 'CFG006', 'CFG007', 'INV001')
COUNTERS = ('lidos', 'ignorados', 'vistos', 'erros_leitura', 'achados_omitidos')
MAX = 16 * 1024 * 1024


def read_json(path):
    if str(path) == '-':
        raw = sys.stdin.buffer.read(MAX + 1)
    else:
        with path.open('rb') as f:
            raw = f.read(MAX + 1)
    if len(raw) > MAX:
        raise ValueError('Arquivo acima do limite.')
    value = json.loads(raw)
    if not isinstance(value, dict):
        raise ValueError('JSON deve ser um objeto.')
    return value


def number(x):
    if type(x) is not int or not 0 <= x <= 10_000_000:
        raise ValueError('Contador inválido.')
    return x


def summarize(static, health=None):
    if static.get('tipo') != 'triagem_estatica_offline':
        raise ValueError('Tipo de relatório incompatível.')
    rows = static.get('achados')
    c = static.get('contagem')
    incomplete = static.get('cobertura_incompleta')
    if not isinstance(rows, list) or not isinstance(c, dict) or type(incomplete) is not bool:
        raise ValueError('Campos esperados ausentes ou inválidos.')
    counts = Counter()
    for row in rows:
        rule = row.get('regra') if isinstance(row, dict) else None
        counts[rule if isinstance(rule, str) and rule in RULES else 'desconhecido'] += 1
    counters = {k: number(c.get(k)) for k in COUNTERS}
    final = {'schema':'cortexlab.triagem.1', 'por_regra':dict(counts), 'contagem':counters,
             'cobertura_incompleta': incomplete or bool(counts['desconhecido']) or counters['lidos'] == 0}
    if health is not None:
        status = health.get('http_status')
        state = health.get('resultado')
        cookie = health.get('emitiu_cookie')
        if (health.get('verificacao') != 'http_local_saude_sem_sessao'
                or state not in ('ok', 'revisar', 'indisponivel') or type(cookie) is not bool
                or (status is not None and (type(status) is not int or not 100 <= status <= 599))):
            raise ValueError('Relatório de saúde incompatível.')
        expected = ('indisponivel' if status is None else
                    'ok' if status == 200 and not cookie else 'revisar')
        if state != expected:
            raise ValueError('Resultados de saúde inconsistentes.')
        final['saude_local'] = {'resultado':state,'http_status':status,'emitiu_cookie':cookie}
    return final


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--version', action='version', version=f'cortexlab-auditoria {__version__}')
    p.add_argument('estatico', type=Path, help='Relatório estático; use - para ler de stdin.')
    p.add_argument('--saude', type=Path)
    a = p.parse_args()
    if a.saude is not None and str(a.saude) == '-':
        p.error('--saude requer um arquivo local.')
    try:
        result = summarize(read_json(a.estatico), read_json(a.saude) if a.saude else None)
    except (ValueError, OSError, RecursionError):
        p.error('Relatório inválido, ilegível ou incompatível; nenhum resumo foi gerado.')
    print(json.dumps(result, ensure_ascii=True, indent=2))


if __name__ == '__main__':
    main()
