#!/usr/bin/env python3
"""Inventory and reproduce the complete supplied PW map trees without placeholders.

Originals: client/maps and serv/config. Outputs: client/map-new and
serv/config-new. Only validated region/precinct projections may replace an
existing server file. Other files, including nested archives, remain identical.
Client-only projections are candidates, never complete server maps.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import sys
import tempfile

sys.dont_write_bytecode = True
import convert_precinct
import convert_region


SOURCE_CONTRACT = {
    'repository': 'https://github.com/wladsoncedraz/Source-Server',
    'revision': '960ba0f71e3ed75c48794e3a9e50d2c1ac29e41e',
    'files': ['cgame/gs/template/el_region.cpp', 'cgame/gs/template/el_precinct.cpp'],
    'deployed_server_identity_confirmed': False,
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_hash(path):
    hasher = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            hasher.update(block)
    return hasher.hexdigest()


def inventory(root):
    """Include every regular file and every directory, with exact case."""
    if not root.is_dir() or root.is_symlink():
        raise ValueError(f'Expected an original directory: {root}')
    files, directories = {}, []
    for base, dirs, names in os.walk(root, followlinks=False):
        dirs.sort()
        for name in dirs:
            path = Path(base) / name
            if path.is_symlink():
                raise ValueError(f'Symlink in original tree: {path}')
            directories.append(path.relative_to(root).as_posix())
        for name in sorted(names):
            path = Path(base) / name
            if path.is_symlink() or not path.is_file():
                raise ValueError(f'Nonregular original file: {path}')
            files[path.relative_to(root).as_posix()] = {
                'bytes': path.stat().st_size, 'sha256': file_hash(path)}
    return {'files': files, 'directories': sorted(directories),
            'map_folders': sorted(p.name for p in root.iterdir() if p.is_dir()),
            'file_count': len(files), 'total_bytes': sum(f['bytes'] for f in files.values())}


def atomic_write(path, data):
    reject_symlink_chain(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(prefix='.pw-sync-', dir=path.parent)
    try:
        with os.fdopen(fd, 'wb') as stream:
            stream.write(data)
        os.replace(name, path)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def reject_symlink_chain(path):
    """Check the lexical path before resolution can hide a linked ancestor."""
    path = path.absolute()
    for part in (path, *path.parents):
        if part.is_symlink():
            raise ValueError(f'Symlink in write path: {part}')


def validate_report_destination(repo, destination):
    reject_symlink_chain(destination)
    target = destination.resolve()
    for relative in ('client/maps', 'serv/config', 'client/map-new',
                     'serv/config-new', 'serv/candidates'):
        protected = (repo.resolve() / relative).resolve()
        if target == protected or protected in target.parents:
            raise ValueError(f'Report destination is inside protected game data: {destination}')


def summary(name, model):
    if name == 'region':
        return {'version': model['version'], 'timestamp': model['timestamp'],
                'sanctuaries': len(model['regions']), 'transports': len(model['transports']),
                'source_tags': sorted({r['source_world'] for r in model['transports']}),
                'destination_tags': sorted({r['destination_world'] for r in model['transports']})}
    return {'version': model['version'], 'timestamp': model['timestamp'],
            'precincts': len(model['records']),
            'source_tags': sorted({r['source'] for r in model['records']}),
            'destination_tags': sorted({r['destination'] for r in model['records']}),
            'protected_precincts': sum(r['pk_protect'] for r in model['records'])}


def project_pair(client_path, server_path, name):
    """Return file-level verified bytes; a failed source blocks replacement."""
    result = {'client': client_path.as_posix(), 'server_original_present': server_path.is_file()}
    if not client_path.is_file():
        return dict(result, status='missing_client'), None
    try:
        client_bytes = client_path.read_bytes()
        if name == 'region':
            client = convert_region.parse_client(client_bytes)
            encode, parse = convert_region.serialize, convert_region.parse_server
        else:
            client = convert_precinct.parse_client(client_path)
            encode, parse = convert_precinct.encode_server, convert_precinct.parse_server
        candidate = encode(client)
        restored = parse(candidate)
        if encode(restored) != candidate:
            raise ValueError('Converted binary does not round-trip exactly')
        if name == 'region':
            if convert_region.native_expected(restored) != convert_region.native_expected(client):
                raise ValueError('Converted region fields differ from the client')
        elif restored != {'version': client['version'], 'timestamp': client['timestamp'],
                          'records': [convert_precinct.shared(r) for r in client['records']]}:
            raise ValueError('Converted precinct fields differ from the client')
        result.update(client_sha256=digest(client_bytes), candidate_sha256=digest(candidate),
                      candidate_bytes=len(candidate), converted=summary(name, restored),
                      exact_eof=True, exact_binary_roundtrip=True,
                      exact_shared_client_fields=True)
        if server_path.is_file():
            old_bytes = server_path.read_bytes()
            old = parse(old_bytes)
            if encode(old) != old_bytes:
                raise ValueError('Original binary does not round-trip exactly')
            result.update(original_sha256=digest(old_bytes), original_bytes=len(old_bytes),
                          original=summary(name, old),
                          status='unchanged' if candidate == old_bytes else 'converted')
        else:
            result['status'] = 'candidate_without_server_source'
        return result, candidate
    except (OSError, ValueError, UnicodeError, OverflowError, struct.error) as error:
        return dict(result, status='blocked', error=str(error)), None


def preflight_output(root, source_inventory, overrides):
    """Refuse to erase unknown work or follow destination symlinks."""
    reject_symlink_chain(root)
    if not root.exists():
        return
    if not root.is_dir() or root.is_symlink():
        raise ValueError(f'Unsafe output root: {root}')
    for path in root.rglob('*'):
        if path.is_symlink():
            raise ValueError(f'Symlink in output: {path}')
        rel = path.relative_to(root).as_posix()
        if path.is_dir():
            if rel not in source_inventory['directories']:
                raise ValueError(f'Unexpected output directory would be lost: {path}')
        elif not path.is_file() or rel not in source_inventory['files']:
            raise ValueError(f'Unexpected output file would be lost: {path}')
        else:
            permitted = {source_inventory['files'][rel]['sha256']}
            if rel in overrides:
                permitted.add(digest(overrides[rel]))
            if file_hash(path) not in permitted:
                raise ValueError(f'Output contains an unrecognized modification: {path}')


def build_tree(source, destination, source_inventory, overrides):
    destination.mkdir(parents=True, exist_ok=True)
    for rel in source_inventory['directories']:
        (destination / rel).mkdir(parents=True, exist_ok=True)
    for rel, info in source_inventory['files'].items():
        output = destination / rel
        expected = digest(overrides[rel]) if rel in overrides else info['sha256']
        if output.is_file() and file_hash(output) == expected:
            continue
        if rel in overrides:
            atomic_write(output, overrides[rel])
        else:
            output.parent.mkdir(parents=True, exist_ok=True)
            # Copies are independent. Never hard-link a ready file to its original.
            fd, name = tempfile.mkstemp(prefix='.pw-copy-', dir=output.parent)
            os.close(fd)
            try:
                shutil.copyfile(source / rel, name)
                os.replace(name, output)
            finally:
                if os.path.exists(name):
                    os.unlink(name)


def verify_tree(source, destination, original_inventory, overrides):
    actual_source, actual_output = inventory(source), inventory(destination)
    if actual_source != original_inventory:
        raise ValueError(f'Originals changed during preparation: {source}')
    if actual_output['directories'] != original_inventory['directories']:
        raise ValueError(f'Output directory set differs: {destination}')
    if set(actual_output['files']) != set(original_inventory['files']):
        raise ValueError(f'Output file set differs: {destination}')
    changed = []
    for rel, item in actual_output['files'].items():
        expected = ({'bytes': len(overrides[rel]), 'sha256': digest(overrides[rel])}
                    if rel in overrides else original_inventory['files'][rel])
        if item != expected:
            raise ValueError(f'Output byte mismatch: {destination / rel}')
        if item != original_inventory['files'][rel]:
            changed.append(rel)
    return {'status': 'passed', 'exact_file_set': True, 'exact_directory_set': True,
            'originals_unchanged': True, 'all_unmodified_bytes_preserved': True,
            'file_count': actual_output['file_count'], 'total_bytes': actual_output['total_bytes'],
            'map_folder_count': len(actual_output['map_folders']),
            'changed_files': changed,
            'byte_identical_file_count': actual_output['file_count'] - len(changed)}


def run(repo, build=False):
    repo = repo.resolve()
    client_root, server_root = repo / 'client/maps', repo / 'serv/config'
    client_inventory, server_inventory = inventory(client_root), inventory(server_root)
    client_names, server_names = set(client_inventory['map_folders']), set(server_inventory['map_folders'])
    maps, overrides, candidates = [], {}, {}
    for name in sorted(client_names | server_names):
        item = {'map': name, 'client_source_present': name in client_names,
                'server_source_present': name in server_names,
                'client_file_count': sum(p.startswith(name + '/') for p in client_inventory['files']),
                'server_file_count': sum(p.startswith(name + '/') for p in server_inventory['files']),
                'pairs': {}}
        for kind in ('region', 'precinct'):
            cp, sp = client_root / name / f'{kind}.clt', server_root / name / f'{kind}.sev'
            result, data = project_pair(cp, sp, kind)
            result['client'] = cp.relative_to(repo).as_posix()
            item['pairs'][kind] = result
            if data is not None:
                if result['status'] in ('converted', 'unchanged'):
                    overrides[f'{name}/{kind}.sev'] = data
                else:
                    # Missing original server files are not promoted, even in an
                    # existing map. Geometry, NPCGEN, routes and config are separate.
                    candidates[f'{name}/{kind}.sev'] = data
        if name not in server_names:
            item['server_readiness'] = 'missing_server_source'
        elif any(r['status'] in ('blocked', 'missing_client', 'candidate_without_server_source')
                 for r in item['pairs'].values()):
            item['server_readiness'] = 'retained_original_with_unresolved_pair'
        else:
            item['server_readiness'] = 'region_precinct_verified_runtime_not_checked'
        maps.append(item)
    pair_counts = dict(Counter(r['status'] for item in maps for r in item['pairs'].values()))
    report = {
        'schema': 1, 'scope': 'all_supplied_files_and_region_precinct_projection',
        'source_contract': SOURCE_CONTRACT,
        'requested_client_map_folders': 72, 'requested_server_map_folders': 72,
        'actual_client_map_folders': len(client_names), 'actual_server_map_folders': len(server_names),
        'missing_server_map_folders': sorted(client_names - server_names),
        'server_only_map_folders': sorted(server_names - client_names),
        'pair_status_counts': pair_counts, 'maps': maps,
        'source_inventories': {'client': client_inventory, 'server': server_inventory},
        'complete_72_server_maps': False,
        'runtime_verified': False,
        'blockers': [
            'The supplied server archive has 46 map folders, not the requested 72.',
            'Neither archive contains the deployed gs.conf; actual worldtag/path/terrain settings remain unverified.',
            'Client-only projections do not reconstruct NPCGEN, pathfinding, collision data or server map registration.',
            'Client PK region type 0 is refused: the inspected server format omits region type.',
            'NPCGEN/template/path and geometry checks are separate reports; preserved original bytes can still contain defects.',
        ],
        'build_performed': build,
    }
    if build:
        out_client, out_server = repo / 'client/map-new', repo / 'serv/config-new'
        preflight_output(out_client, client_inventory, {})
        preflight_output(out_server, server_inventory, overrides)
        candidate_root = repo / 'serv/candidates/regions'
        reject_symlink_chain(candidate_root)
        for rel, data in candidates.items():
            path = candidate_root / rel
            reject_symlink_chain(path)
            if path.exists() and (not path.is_file() or path.read_bytes() != data):
                raise ValueError(f'Unrecognized candidate would be overwritten: {path}')
        build_tree(client_root, out_client, client_inventory, {})
        build_tree(server_root, out_server, server_inventory, overrides)
        for rel, data in candidates.items():
            atomic_write(candidate_root / rel, data)
        report['output_verification'] = {
            'client': verify_tree(client_root, out_client, client_inventory, {}),
            'server': verify_tree(server_root, out_server, server_inventory, overrides),
        }
        report['candidate_files'] = [
            {'path': f'serv/candidates/regions/{rel}', 'bytes': len(data), 'sha256': digest(data),
             'ready_for_deployment': False} for rel, data in sorted(candidates.items())]
    report['status'] = 'file_preservation_verified_with_blockers' if build else 'audited_with_blockers'
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--repo', type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument('--build', action='store_true', help='Copy all files and apply supported projections')
    parser.add_argument('--report', type=Path, help='Default: serv/verification/map-sync-part2.json')
    args = parser.parse_args()
    try:
        destination = args.report or args.repo / 'serv/verification/map-sync-part2.json'
        validate_report_destination(args.repo, destination)
        report = run(args.repo, args.build)
        atomic_write(destination, (json.dumps(report, ensure_ascii=False, indent=2) + '\n').encode('utf-8'))
        print(json.dumps({k: report[k] for k in (
            'status', 'build_performed', 'actual_client_map_folders', 'actual_server_map_folders',
            'missing_server_map_folders', 'pair_status_counts', 'complete_72_server_maps',
            'runtime_verified')}, ensure_ascii=False, indent=2))
        if args.build:
            print(json.dumps(report['output_verification'], ensure_ascii=False, indent=2))
        print(f'Report: {destination}')
        # A successful read/copy is not a successful complete server conversion.
        return 2
    except (OSError, ValueError, OverflowError, struct.error) as error:
        print(f'FAIL: {error}', file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
