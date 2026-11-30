#!/usr/bin/env python3
"""Package the preserved data trees and verify every archived file against its manifest.

These are review distributions, not a claim that the missing server maps or
reported NPC/path/water issues have been repaired. Outputs are ZIP files with
config-new/ or map-new/ at their root. Python standard library only.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import sys
import zipfile

sys.dont_write_bytecode = True
from build_maps import atomic_write, file_hash, reject_symlink_chain


def package(repo, output, side, report):
    source = repo / ('serv/config-new' if side == 'server' else 'client/map-new')
    prefix = 'config-new' if side == 'server' else 'map-new'
    original = report['source_inventories'][side]
    expected = {k: dict(v) for k, v in original['files'].items()}
    if side == 'server':
        for map_row in report['maps']:
            for kind, pair in map_row['pairs'].items():
                if pair['status'] in ('converted', 'unchanged'):
                    expected[f"{map_row['map']}/{kind}.sev"] = {
                        'bytes': pair['candidate_bytes'], 'sha256': pair['candidate_sha256']}
    actual_files = {p.relative_to(source).as_posix() for p in source.rglob('*') if p.is_file()}
    actual_dirs = {p.relative_to(source).as_posix() for p in source.rglob('*') if p.is_dir()}
    if actual_files != set(expected) or actual_dirs != set(original['directories']):
        raise ValueError('Prepared tree no longer matches the verified source file/directory set')
    reject_symlink_chain(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    if output.exists():
        raise ValueError(f'Refusing to overwrite an existing distribution: {output}')
    note = (
        'PW configs1.5 — часть 2, 30 ноября 2026\n\n'
        'Это полный перенос файлов ПРЕДОСТАВЛЕННОЙ стороны архива.\n'
        'Клиент: 72 папки / 2948 файлов, все байты сохранены.\n'
        'Сервер: 46 папок / 1152 файла; 45 region/precinct преобразованы, 1107 файлов сохранены.\n'
        'До 72 серверных карт комплект НЕ ДОСТРОЕН: в источнике отсутствуют 26 папок.\n'
        'Результат предназначен для проверки. NPCGEN/маршруты/вода имеют описанные ошибки;\n'
        'gs.conf не предоставлен, запуск и поведение на игровом сервере не проверены.\n'
        'Не заменяйте действующий сервер всем комплектом до устранения блокеров.\n'
        'Служебные отчёты в verification/ копировать в игровые каталоги не требуется.\n'
        'Источники, точные проверки и продолжение: https://github.com/VYCHESLAV1988/configs1.5\n'
    ).encode('utf-8')
    try:
        with zipfile.ZipFile(output, 'x', compression=zipfile.ZIP_DEFLATED,
                             compresslevel=6, allowZip64=True) as archive:
            archive.writestr('README-PART2.txt', note)
            archive.writestr(prefix + '/', b'')
            for rel in original['directories']:
                archive.writestr(f'{prefix}/{rel}/', b'')
            for rel, item in sorted(expected.items()):
                path = source / rel
                reject_symlink_chain(path)
                if path.stat().st_size != item['bytes'] or file_hash(path) != item['sha256']:
                    raise ValueError(f'Prepared file changed before packaging: {path}')
                archive.write(path, f'{prefix}/{rel}')
            for name in ('source-archives.json', 'map-sync-part2.json', 'npcgen-part2.json',
                         'elements-part2.json', 'geometry-part2.json'):
                archive.write(repo / 'serv/verification' / name, f'verification/{name}')
        with zipfile.ZipFile(output) as archive:
            for rel, item in expected.items():
                hasher = hashlib.sha256()
                count = 0
                with archive.open(f'{prefix}/{rel}') as stream:
                    for block in iter(lambda: stream.read(1024 * 1024), b''):
                        count += len(block)
                        hasher.update(block)
                if count != item['bytes'] or hasher.hexdigest() != item['sha256']:
                    raise ValueError(f'Archived file differs from verified data: {rel}')
            archived_files = {n[len(prefix)+1:] for n in archive.namelist()
                              if n.startswith(prefix+'/') and not n.endswith('/')}
            if archived_files != set(expected):
                raise ValueError('Archived game file set differs')
        return {'file_name': output.name, 'bytes': output.stat().st_size,
                'sha256': file_hash(output), 'game_file_count': len(expected),
                'map_folders': len(original['map_folders']),
                'all_game_files_sha256_verified_after_zip_readback': True,
                'server_runtime_ready': False}
    except Exception:
        # Keep a failed artifact distinct from the requested deliverable.
        if output.exists():
            output.rename(output.with_suffix(output.suffix + '.failed'))
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    repo = args.repo.resolve()
    report = json.loads((repo / 'serv/verification/map-sync-part2.json').read_text('utf-8'))
    if not report.get('build_performed') or any(
            x.get('status') != 'passed' for x in report.get('output_verification', {}).values()):
        raise ValueError('A verified full-file build is required')
    results = []
    for side, name in [('server', 'config-new-part2-review.zip'), ('client', 'map-new-part2.zip')]:
        print(f'Packaging {side}...', flush=True)
        results.append(package(repo, args.output / name, side, report))
        print(json.dumps(results[-1]), flush=True)
    atomic_write(repo / 'serv/verification/distribution-part2.json',
                 (json.dumps({'schema': 1, 'files': results}, ensure_ascii=False, indent=2)+'\n').encode())


if __name__ == '__main__':
    main()
