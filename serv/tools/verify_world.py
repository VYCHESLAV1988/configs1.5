#!/usr/bin/env python3
"""Проверить готовые данные world в client/map-new/ и serv/config-new/.

Запуск из корня репозитория: python serv/tools/verify_world.py
Абсолютный путь к скрипту позволяет запустить его из любой рабочей папки.
Проверка только читает четыре файла; исходные SEV до исправления не нужны.
Требуется Python 3.9 или новее, дополнительных библиотек нет.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import struct
import sys

# Проверяющий скрипт не должен создавать __pycache__ в репозитории.
sys.dont_write_bytecode = True
import convert_precinct
import convert_region


def require_equal(actual: bytes, expected: bytes, description: str):
    if actual == expected:
        return
    first = next((i for i, (a, b) in enumerate(zip(actual, expected)) if a != b),
                 min(len(actual), len(expected)))
    raise ValueError(
        f'{description}: первое отличие в байте {first}; '
        f'размер файла {len(actual)}, ожидается {len(expected)}')


def file_info(path: Path, data: bytes, repo: Path):
    return {'path': path.relative_to(repo).as_posix(), 'bytes': len(data),
            'sha256': hashlib.sha256(data).hexdigest()}


def verify_pair(repo: Path, name: str):
    client_path = repo / 'client' / 'map-new' / 'world' / f'{name}.clt'
    server_path = repo / 'serv' / 'config-new' / 'world' / f'{name}.sev'
    client_bytes, server_bytes = client_path.read_bytes(), server_path.read_bytes()
    if name == 'region':
        client = convert_region.parse_client(client_bytes)
        server = convert_region.parse_server(server_bytes)
        expected = convert_region.serialize(client)
        restored = convert_region.serialize(server)
        counts = {'regions': len(server['regions']),
                  'polygon_vertices': sum(len(r['points']) for r in server['regions']),
                  'transports': len(server['transports'])}
    else:
        client = convert_precinct.parse_client(client_path)
        server = convert_precinct.parse_server(server_bytes)
        expected = convert_precinct.encode_server(client)
        restored = convert_precinct.encode_server(server)
        counts = {'precincts': len(server['records']),
                  'polygon_vertices': sum(len(r['points']) for r in server['records'])}
    # Разборщики обязаны дойти до конца SEV и отвергают лишние байты.
    require_equal(restored, server_bytes, f'{name}.sev: обратная сериализация')
    # Побайтовое сравнение также проверяет порядок, timestamp и float32.
    require_equal(server_bytes, expected, f'{name}.sev: данные отличаются от клиента')
    return {'status': 'passed', 'pair': name, 'version': server['version'],
            'timestamp': server['timestamp'], **counts,
            'client': file_info(client_path, client_bytes, repo),
            'server': file_info(server_path, server_bytes, repo),
            'checks': {'exact_client_projection': True,
                       'exact_binary_roundtrip': True, 'exact_eof': True}}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[2],
                        help='Путь к репозиторию; по умолчанию определяется по пути скрипта')
    parser.add_argument('--json', action='store_true', help='Вывести результат в JSON')
    args = parser.parse_args()
    repo = args.repo.expanduser().resolve()
    results = []
    for name in ('region', 'precinct'):
        try:
            results.append(verify_pair(repo, name))
        except (OSError, ValueError, UnicodeError, OverflowError, struct.error) as error:
            results.append({'status': 'failed', 'pair': name, 'error': str(error)})
    passed = all(r['status'] == 'passed' for r in results)
    report = {'status': 'passed' if passed else 'failed',
              'scope': 'world_client_server_files', 'results': results}
    if args.json:
        print(json.dumps(report, ensure_ascii=False, indent=2))
    else:
        for result in results:
            if result['status'] == 'failed':
                print(f"FAIL {result['pair']}: {result['error']}")
                continue
            counts = ', '.join(f'{key}={result[key]}' for key in
                               ('regions', 'precincts', 'polygon_vertices', 'transports')
                               if key in result)
            print(f"OK {result['pair']}: version={result['version']}, "
                  f"timestamp={result['timestamp']}, {counts}")
            for side in ('client', 'server'):
                item = result[side]
                print(f"  {item['path']} ({item['bytes']} bytes) SHA256 {item['sha256']}")
        print('PASS: обе пары файлов совпадают с данными клиента.' if passed
              else 'FAIL: соответствие файлов не подтверждено.')
    return 0 if passed else 1


if __name__ == '__main__':
    raise SystemExit(main())
