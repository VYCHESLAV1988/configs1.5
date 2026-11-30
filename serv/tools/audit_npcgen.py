#!/usr/bin/env python3
"""Read-only, bounded NPCGEN/path audit. No binary writers or game execution.

Python 3.9+, standard library only. Exit 0: checked scope has no errors;
1: audit completed with data errors; 2: audit could not complete.
Only NPCGEN 10/11, path container 1 and route 1/2/3 are accepted. Disk ABI
is little-endian i386 (int/size_t/unsigned long=4, bool=1), not host ABI.
Reference source identity is recorded; deployed server identity is unknown.
"""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import math
from pathlib import Path
import struct
import sys

sys.dont_write_bytecode = True

MAX_BYTES = 64 * 1024 * 1024
MAX_RECORDS = 1_000_000
MAX_ISSUES = 10_000
NPC_AREA = struct.Struct('<ii9fii3BIiii')       # 71 bytes
NPC10 = struct.Struct('<IIiIIffIII4B4i')        # 60 bytes
NPC11 = struct.Struct('<IIiIIffIII4B5i')        # 64 bytes
RES_AREA = struct.Struct('<5fi3BI3Bii')         # 42 bytes
RESOURCE = struct.Struct('<iiIIf')             # 20 bytes
DYNAMIC = struct.Struct('<I3f3BIB')            # 24 bytes
CONTROLLER = struct.Struct('<Ii128sBiiBB12ii')  # 199 bytes

SOURCE = {
    'repository': 'https://github.com/wladsoncedraz/Source-Server',
    'revision': '960ba0f71e3ed75c48794e3a9e50d2c1ac29e41e',
    'sha256': {
        'cgame/gs/template/npcgendata.h': 'b760c6fd4ea4cfc0ae078977a33c6f65b0505514dbdfb0f3e99f71cfb1da8a4c',
        'cgame/gs/template/npcgendata.cpp': '6ad426aa2805d5a1a3532d3b2c1cbc01e6550ff2bd5e4d45436e090a6bd27098',
        'cgame/gs/template/sevbezier.cpp': '6df3ee9ba33d6f9e2aa04d5a018a429a440faf046c15c9ec6785c62c26679bd7',
        'cgame/gs/template/sevbezier.h': '97617d767a0e26fd17502ae03aa6fc0f5610898e0fe346ec677f8d4551ceacaa',
        'cgame/gs/template/pathman.cpp': 'e317cf0a899aefcd16336c1b7d2e98b5e5ed1570082cdef8ac44454ace407b4d',
        'cgame/gs/npcgenerator.h': '6c05375dc5d87fba6f66805e1420d30d4f1e3fadb994dcffbafec991d8f7b45c',
        'cgame/gs/npcgenerator.cpp': '3a5bf903c9b62a2ebd4275a950f640fc709767220d743f511f425195630a8f1e',
        'cgame/gs/aipolicy.cpp': '67211c2734722ccd603b5485cc854e7ea4c727f2197473272d36f36547c52742',
        'cgame/gs/patrol_agent.h': '93b51752a932686d4565511f663f8f2297019c68e2a90a6e1a9304f21426822d',
    },
    'contracts': {
        'npcgen': 'npcgendata.cpp:61-314; packed structs in npcgendata.h; v10 lacks iRefreshLower',
        'path': 'sevbezier.cpp:215-273,625-648; route >=2 adds global/next IDs; observed v3 has exact same consumed layout',
        'controllers': 'npcgenerator.h:1206-1249; npcgenerator.cpp:3550-3586; id is internal key, positive iControllerID is event key',
        'patrol': 'aipolicy.cpp:94-110; positive NPC path ID targets local object ID; pathman.cpp:6-72 follows next-global chains',
    },
    'user_runtime_identity_confirmed': False,
}


class ParseError(ValueError):
    def __init__(self, code, offset, context, **details):
        self.issue = dict(severity='error', code=code, offset=offset,
                          context=context, **details)
        super().__init__(f'{code} at byte {offset}: {context}')


class Findings:
    def __init__(self):
        self.items = []
        self.counts = Counter()
        self.omitted = 0
        self.file = None

    def add(self, severity, code, offset, **details):
        if self.file is not None:
            details.setdefault('file', self.file)
        self.counts[(severity, code)] += 1
        if len(self.items) < MAX_ISSUES:
            self.items.append(dict(severity=severity, code=code, offset=offset, **details))
        else:
            self.omitted += 1

    def values(self, values, offset, context, nonnegative=False, **details):
        for i, value in enumerate(values):
            if not math.isfinite(value):
                self.add('error', 'nonfinite_float', offset + 4*i,
                         context=context, component=i, value=str(value), **details)
            elif nonnegative and value < 0:
                self.add('error', 'negative_extent', offset + 4*i,
                         context=context, component=i, value=value, **details)

    def boolean(self, values, offset, context):
        for i, value in enumerate(values):
            if value not in (0, 1):
                self.add('error', 'invalid_bool', offset+i, context=context, value=value)

    def area_flags(self, values, offset, context):
        # Load copies only bAutoRevive; raw bInitGen and bValidOnce are discarded.
        self.boolean(values[1:2], offset+1, context+' bAutoRevive')
        for i in (0, 2):
            if values[i] not in (0, 1):
                self.add('warning', 'noncanonical_ignored_area_flag', offset+i,
                         context=context, field='bInitGen' if i == 0 else 'bValidOnce',
                         value=values[i], note='Reference Load does not copy this raw field; preserve bytes.')


class Reader:
    def __init__(self, data):
        if not 4 <= len(data) <= MAX_BYTES:
            raise ParseError('input_size_limit', 0, 'file', bytes=len(data), limit=MAX_BYTES)
        self.data, self.offset, self.total = data, 0, 0

    def read(self, fmt, context):
        layout = struct.Struct(fmt) if isinstance(fmt, str) else fmt
        if layout.size > len(self.data) - self.offset:
            raise ParseError('truncated', self.offset, context, need=layout.size,
                             available=len(self.data)-self.offset)
        offset = self.offset
        self.offset += layout.size
        return offset, layout.unpack_from(self.data, offset)

    def count(self, count, offset, context, minimum_bytes=0):
        if not 0 <= count <= MAX_RECORDS:
            raise ParseError('invalid_count', offset, context, value=count, limit=MAX_RECORDS)
        self.total += count
        if self.total > MAX_RECORDS:
            raise ParseError('total_count_limit', offset, context, limit=MAX_RECORDS)
        if count * minimum_bytes > len(self.data) - self.offset:
            raise ParseError('truncated_records', self.offset, context, count=count,
                             record_bytes=minimum_bytes, available=len(self.data)-self.offset)

    def eof(self):
        if self.offset != len(self.data):
            raise ParseError('trailing_bytes', self.offset, 'EOF', bytes=len(self.data)-self.offset)


def parse_npcgen(data, findings=None):
    f = findings if findings is not None else Findings()
    r = Reader(data)
    _, (version,) = r.read('<I', 'version')
    if version not in (10, 11):
        raise ParseError('unsupported_npcgen_version', 0, 'version', value=version)
    _, counts = r.read('<4i', 'header')
    for i, count in enumerate(counts):
        r.count(count, 4+4*i, 'header count')
    areas, res_areas, dyn_count, ctrl_count = counts
    npc_refs, resource_refs, controller_refs, controllers = [], [], [], []
    row_layout = NPC11 if version == 11 else NPC10
    for ai in range(areas):
        off, area = r.read(NPC_AREA, f'npc area {ai}')
        typ, count = area[:2]
        r.count(count, off+4, f'npc area {ai} generators', row_layout.size)
        f.values(area[2:8], off+8, f'npc area {ai} position/direction')
        f.values(area[8:11], off+32, f'npc area {ai} extents', True)
        f.area_flags(area[13:16], off+52, f'npc area {ai} flags')
        if typ not in (0, 1):
            f.add('error', 'invalid_area_type', off, area_index=ai, value=typ)
        controller = area[17]
        controller_refs.append(dict(section='npc_area', index=ai, offset=off+59, id=controller))
        for gi in range(count):
            goff, gen = r.read(row_layout, f'npc area {ai} generator {gi}')
            f.values(gen[5:7], goff+20, f'npc area {ai} generator {gi} offsets')
            f.boolean(gen[10:14], goff+40, f'npc area {ai} generator {gi} flags')
            npc_refs.append(dict(id=gen[0], offset=goff, area_index=ai,
                                 generator_index=gi, path_id=gen[14], path_offset=goff+44,
                                 controller_id=controller, npc_type=area[11]))
    for ai in range(res_areas):
        off, area = r.read(RES_AREA, f'resource area {ai}')
        count = area[5]
        r.count(count, off+20, f'resource area {ai} records', RESOURCE.size)
        f.values(area[:3], off, f'resource area {ai} position')
        f.values(area[3:5], off+12, f'resource area {ai} extents', True)
        f.area_flags(area[6:9], off+24, f'resource area {ai} flags')
        controller_refs.append(dict(section='resource_area', index=ai, offset=off+34, id=area[13]))
        for ri in range(count):
            roff, resource = r.read(RESOURCE, f'resource area {ai} record {ri}')
            f.values(resource[4:5], roff+16, f'resource area {ai} record {ri} height')
            resource_refs.append(dict(id=resource[1], offset=roff+4, area_index=ai, resource_index=ri))
    for di in range(dyn_count):
        off, row = r.read(DYNAMIC, f'dynamic {di}')
        f.values(row[1:4], off+4, f'dynamic {di} position')
        controller_refs.append(dict(section='dynamic', index=di, offset=off+19, id=row[7]))
    for ci in range(ctrl_count):
        off, row = r.read(CONTROLLER, f'controller {ci}')
        f.boolean((row[3],), off+136, f'controller {ci} active')
        f.boolean(row[6:8], off+145, f'controller {ci} schedule flags')
        ctrl = dict(id=row[0], event_id=row[1], offset=off, index=ci,
                    active=bool(row[3]), active_schedule=not bool(row[6]),
                    stop_schedule=not bool(row[7]))
        controllers.append(ctrl)
        # -1 is the native wildcard. Only enabled schedules affect runtime.
        limits = ((1900, 2100), (0, 11), (0, 6), (1, 31), (0, 23), (0, 59))
        for which, enabled, start in (('active', ctrl['active_schedule'], 8),
                                       ('stop', ctrl['stop_schedule'], 14)):
            if not enabled:
                continue
            schedule = row[start:start+6]
            if schedule[5] < 0 or (schedule[2] >= 0 and schedule[3] >= 1) or schedule[3] == 0:
                f.add('error', 'rejected_native_controller_schedule', off+147+(start-8)*4,
                      controller_id=ctrl['id'], controller_index=ci, schedule=which,
                      values=list(schedule),
                      note='crontab_t::SetParam requires minute>=0, day!=0 and not both weekday and positive month-day.')
            for j, (value, bounds) in enumerate(zip(row[start:start+6], limits)):
                if value != -1 and not bounds[0] <= value <= bounds[1]:
                    f.add('error', 'invalid_controller_schedule', off+147+(start-8+j)*4,
                          controller_id=ctrl['id'], controller_index=ci, schedule=which,
                          component=j, value=value)
    r.eof()
    return dict(version=version, consumed_bytes=r.offset, exact_eof=True,
                counts=dict(npc_areas=areas, npc_generators=len(npc_refs), resource_areas=res_areas,
                            resources=len(resource_refs), dynamic_objects=dyn_count, controllers=ctrl_count),
                npc_refs=npc_refs, resource_refs=resource_refs,
                controller_refs=controller_refs, controllers=controllers)


def parse_paths(data, findings=None):
    f = findings if findings is not None else Findings()
    r = Reader(data)
    _, (version, count) = r.read('<ii', 'path header')
    if version != 1:
        raise ParseError('unsupported_path_version', 0, 'path header', value=version)
    r.count(count, 4, 'route count', 16)
    routes = []
    for index in range(count):
        off, (rv, local) = r.read('<Ii', f'route {index} header')
        if rv not in (1, 2, 3):
            raise ParseError('unsupported_route_version', off, f'route {index}', value=rv)
        global_id, next_id = -1, -1
        if rv >= 2:
            _, (global_id, next_id) = r.read('<ii', f'route {index} global IDs')
        poff, (points,) = r.read('<i', f'route {index} point count')
        r.count(points, poff, f'route {index} points', 24)
        for point in range(points):
            p, values = r.read('<6f', f'route {index} point {point}')
            f.values(values, p, f'route {index} point {point}', route_index=index,
                     local_id=local, point_index=point)
        soff, (segments,) = r.read('<i', f'route {index} segment count')
        r.count(segments, soff, f'route {index} segments', 36)
        for segment in range(segments):
            p, values = r.read('<6f2if', f'route {index} segment {segment}')
            f.values(values[:6], p, f'route {index} segment {segment} anchors',
                     route_index=index, local_id=local, segment_index=segment)
            f.values(values[8:], p+32, f'route {index} segment {segment} length',
                     route_index=index, local_id=local, segment_index=segment)
            for j, endpoint in enumerate(values[6:8]):
                if not 0 <= endpoint < points:
                    f.add('error', 'invalid_segment_point', p+24+j*4,
                          route_index=index, local_id=local, segment_index=segment,
                          endpoint='head' if j == 0 else 'tail', value=endpoint, point_count=points)
            if math.isfinite(values[8]) and values[8] <= 0:
                severity = 'error' if values[8] < 0 or segment == 0 else 'warning'
                f.add(severity, 'nonpositive_segment_length', p+32, route_index=index,
                      local_id=local, segment_index=segment, value=values[8],
                      note='First segment time zero divides by zero in initial native GetPos; later zero-length segments may be skipped.')
        routes.append(dict(index=index, offset=off, version=rv, local_id=local,
                           global_id=global_id, next_global_id=next_id,
                           points=points, segments=segments))
        if points < 2 or segments == 0:
            f.add('error' if segments == 0 else 'warning', 'empty_or_short_route', off, route_index=index, local_id=local,
                  points=points, segments=segments,
                  note='Native patrol needs two sampled waypoints; geometry alone does not prove sampling succeeds.')
    r.eof()
    return dict(version=version, consumed_bytes=r.offset, exact_eof=True,
                route_versions=dict(sorted(Counter(str(x['version']) for x in routes).items())), routes=routes)


def check_controllers(npc, f):
    ids, event_ids = {}, {}
    used = Counter(ref['id'] for ref in npc['controller_refs'])
    for ctrl in npc['controllers']:
        cid, event = ctrl['id'], ctrl['event_id']
        if cid == 0:
            f.add('error', 'explicit_controller_zero', ctrl['offset'], controller_index=ctrl['index'])
        if cid in ids:
            f.add('error', 'duplicate_controller_id', ctrl['offset'], id=cid,
                  index=ctrl['index'], previous_index=ids[cid]['index'], previous_offset=ids[cid]['offset'])
        else:
            ids[cid] = ctrl
        if event > 0:
            if event in event_ids:
                f.add('error' if used[cid] else 'warning', 'duplicate_controller_event_id', ctrl['offset']+4, id=event,
                      controller_id=cid, index=ctrl['index'], previous_index=event_ids[event]['index'],
                      references_to_rejected_controller=used[cid],
                      note='Native registration rejects later event duplicate; unused controller rows are conditional warnings.')
            else:
                event_ids[event] = ctrl
    conditional = Counter()
    for ref in npc['controller_refs']:
        cid = ref['id']
        if cid == 0:
            continue
        if cid not in ids:
            f.add('error', 'missing_controller', ref['offset'], reference=ref)
        elif not ids[cid]['active']:
            conditional[cid] += 1
    # This is informational context, not an invalid spawn or a missing template.
    return dict(used_inactive_controllers=[dict(controller_id=cid, references=count,
                 controller_index=ids[cid]['index'], offset=ids[cid]['offset'],
                 event_id=ids[cid]['event_id'], active_schedule=ids[cid]['active_schedule'])
                 for cid, count in sorted(conditional.items())],
                note='Inactive controllers may be enabled by events or schedules; no claim of broken/live spawn.')


def check_paths(paths, npc, f):
    local, globals_ = {}, {}
    for route in paths['routes']:
        ident, gid = route['local_id'], route['global_id']
        if ident in local:
            f.add('error', 'duplicate_local_path_id', route['offset']+4, id=ident,
                  route_index=route['index'], previous_index=local[ident]['index'])
        else:
            local[ident] = route
        if gid >= 0:
            if gid in globals_:
                f.add('error' if gid > 0 else 'warning', 'duplicate_global_path_id', route['offset']+8,
                      id=gid, route_index=route['index'], previous_index=globals_[gid]['index'])
            else:
                globals_[gid] = route
    edges = {}
    for route in paths['routes']:
        nxt = route['next_global_id']
        if nxt >= 0:
            if nxt not in globals_:
                f.add('error', 'missing_next_global_path', route['offset']+12,
                      route_index=route['index'], local_id=route['local_id'], id=nxt)
            else:
                edges[route['index']] = globals_[nxt]['index']
    # Iterative functional-graph walk: bounded O(routes), no recursion or native walker.
    done = set()
    for start in edges:
        chain, positions, at = [], {}, start
        while at not in done and at not in positions and at in edges:
            positions[at] = len(chain)
            chain.append(at)
            at = edges[at]
        if at in positions:
            cycle = chain[positions[at]:]
            f.add('error', 'path_chain_cycle', paths['routes'][at]['offset']+12,
                  route_indices=cycle, local_ids=[paths['routes'][i]['local_id'] for i in cycle],
                  note='Reference native path manager has no next-global cycle bound.')
        done.update(chain)
    if npc is not None:
        for ref in npc['npc_refs']:
            # <=0 means no initial patrol in ai_policy::ChangePath.
            if ref['path_id'] > 0 and ref['path_id'] not in local:
                f.add('error', 'missing_local_npc_path', ref['path_offset'], npc_id=ref['id'],
                      area_index=ref['area_index'], generator_index=ref['generator_index'],
                      id=ref['path_id'], controller_id=ref['controller_id'], file='npcgen.data')


def check_typed_ids(npc, elements, f):
    """Only three typed tables participate; arbitrary equal integers never match."""
    for ref in npc['npc_refs']:
        ident = ref['id']
        detail = dict(npc_id=ident, area_index=ref['area_index'],
                      generator_index=ref['generator_index'], controller_id=ref['controller_id'])
        if ident not in elements.monsters and ident not in elements.npcs:
            f.add('error', 'missing_typed_npc_template', ref['offset'], **detail)
        elif ident in elements.npcs:
            row = elements.npcs[ident]
            if not row['source_monster_valid']:
                f.add('error', 'unusable_npc_source_monster', ref['offset'], **detail,
                      id_src_monster=row['id_src_monster'], elements_record_offset=row['record_offset'],
                      note='Reference npc_stubs_manager skips NPC template when source monster is absent.')
    for ref in npc['resource_refs']:
        if ref['id'] not in elements.mines:
            f.add('error', 'missing_typed_resource_template', ref['offset'], resource_id=ref['id'],
                  area_index=ref['area_index'], resource_index=ref['resource_index'])


def read_bounded(path):
    if path.is_symlink() or not path.is_file():
        raise ValueError('Expected regular, non-symlink input file')
    size = path.stat().st_size
    if not 4 <= size <= MAX_BYTES:
        raise ValueError(f'Input size {size} outside 4..{MAX_BYTES}')
    with path.open('rb') as stream:
        data = stream.read(MAX_BYTES+1)
    if len(data) != size:
        raise ValueError('Input size changed while reading')
    return data


def audit_map(folder, relative_root, elements=None):
    f, parsed, files, io_errors = Findings(), {}, {}, []
    for name, parser in (('npcgen.data', parse_npcgen), ('path.sev', parse_paths)):
        f.file = name
        path = folder/name
        item = {'path': path.relative_to(relative_root).as_posix(), 'exact_eof': False}
        files[name] = item
        try:
            data = read_bounded(path)
            item.update(bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
            value = parser(data, f)
            parsed[name] = value
            item.update({k: v for k, v in value.items() if k in
                         ('version', 'consumed_bytes', 'exact_eof', 'counts', 'route_versions')})
            if name == 'path.sev':
                item['route_count'] = len(value['routes'])
        except ParseError as exc:
            issue = dict(exc.issue)
            f.add(issue.pop('severity'), issue.pop('code'), issue.pop('offset'), file=name, **issue)
        except (OSError, ValueError) as exc:
            io_errors.append(dict(file=name, error=str(exc)))
    npc, paths = parsed.get('npcgen.data'), parsed.get('path.sev')
    f.file = 'npcgen.data'
    conditional = check_controllers(npc, f) if npc is not None else None
    if npc is not None and elements is not None:
        check_typed_ids(npc, elements, f)
    if paths is not None:
        f.file = 'path.sev'
        check_paths(paths, npc, f)
    errors = sum(n for (severity, _), n in f.counts.items() if severity == 'error')
    warnings = sum(n for (severity, _), n in f.counts.items() if severity == 'warning')
    return dict(map=folder.name, status='incomplete' if io_errors else ('errors' if errors else 'passed'),
                files=files, errors=errors, warnings=warnings, findings=f.items,
                finding_counts={f'{severity}:{code}': n for (severity, code), n in sorted(f.counts.items())},
                findings_omitted=f.omitted, io_errors=io_errors, conditional_spawns=conditional,
                reference_counts=None if npc is None else dict(
                    unique_npc_ids=len({ref['id'] for ref in npc['npc_refs']}),
                    unique_resource_ids=len({ref['id'] for ref in npc['resource_refs']}),
                    npc_positive_path_references=sum(ref['path_id'] > 0 for ref in npc['npc_refs'])),
                typed_elements_validation='performed' if npc is not None and elements is not None else 'not_performed',
                crosschecks_complete=npc is not None and paths is not None)


def audit(config, relative_root, with_elements=True):
    elements = None
    typed_report = dict(requested=with_elements, structure_passed=False)
    if with_elements:
        try:
            from index_elements import build_index
            full_report, elements = build_index(config/'elements.data')
            typed_report.update({k: full_report[k] for k in
                ('structure_passed', 'version', 'consumed_bytes', 'fixed_table_count',
                 'total_fixed_records', 'typed_counts', 'layout_provenance', 'input')})
            typed_report['input']['path'] = (config/'elements.data').relative_to(relative_root).as_posix()
            typed_report['indexer_sha256'] = hashlib.sha256((Path(__file__).with_name('index_elements.py')).read_bytes()).hexdigest()
        except (ImportError, OSError, ValueError) as exc:
            typed_report['error'] = str(exc)
    folders = sorted(p for p in config.iterdir() if p.is_dir() and not p.is_symlink())
    maps = [audit_map(folder, relative_root, elements) for folder in folders]
    complete = bool(maps) and all(not m['io_errors'] and m['crosschecks_complete'] for m in maps)
    complete = complete and (not with_elements or elements is not None)
    errors, warnings = sum(m['errors'] for m in maps), sum(m['warnings'] for m in maps)
    totals = Counter()
    for m in maps:
        totals.update(m['files']['npcgen.data'].get('counts', {}))
        totals['routes'] += m['files']['path.sev'].get('route_count', 0)
    return dict(schema_version=1, audit_complete=complete,
                status='incomplete' if not complete else ('errors' if errors else 'passed'),
                scope='Supplied server map NPCGEN/path files; source-grounded Python decoding only',
                input_root=config.relative_to(relative_root).as_posix(),
                native_reference=SOURCE,
                auditor=dict(path='serv/tools/audit_npcgen.py',
                             sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest()),
                typed_elements=typed_report,
                limits=dict(max_file_bytes=MAX_BYTES, max_records=MAX_RECORDS,
                            max_saved_findings_per_map=MAX_ISSUES,
                            npcgen_versions=[10, 11], path_container_versions=[1], route_versions=[1, 2, 3]),
                abi=dict(endianness='little', int_bytes=4, size_t_bytes=4, long_bytes=4, bool_bytes=1),
                summary=dict(maps=len(maps), errors=errors, warnings=warnings,
                             maps_with_errors=[m['map'] for m in maps if m['errors']],
                             maps_incomplete=[m['map'] for m in maps if not m['crosschecks_complete'] or m['io_errors']],
                             totals=dict(sorted(totals.items()))),
                verification_limits=[
                    'Typed validation, when performed, uses only MONSTER_ESSENCE, NPC_ESSENCE and MINE_ESSENCE plus NPC source-monster references; it does not prove full template initialization.',
                    'AI/tasks, services, monster type dependencies and dynamic model IDs are not validated.',
                    'Position bounds, terrain/water/collision and navigation are outside this audit.',
                    'Route geometry checks do not execute Bezier sampling or prove two runtime waypoints.',
                    'Inactive/event-controlled spawns are conditional context, not automatically errors.',
                    'No binary source or ready data is written. No native game executable is run; deployed build and live behavior remain unverified.',
                ], maps=maps)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    repo = Path(__file__).resolve().parents[2]
    parser.add_argument('--config', type=Path, default=repo/'serv/config')
    parser.add_argument('--report', type=Path)
    parser.add_argument('--skip-elements', action='store_true', help='Audit map files without typed common-data crosschecks')
    args = parser.parse_args()
    config = args.config.resolve(strict=True)
    base = repo if config.is_relative_to(repo) else config.parent
    if args.report:
        output = args.report.resolve()
        if output == config or config in output.parents:
            parser.error('Report must be outside the input directory')
        if output.exists() and output.is_dir():
            parser.error('Report must be a file')
    result = audit(config, base, with_elements=not args.skip_elements)
    rendered = json.dumps(result, ensure_ascii=False, indent=2, allow_nan=False)+'\n'
    if args.report:
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(rendered, encoding='utf-8')
        print(json.dumps({k: result[k] for k in ('status', 'audit_complete', 'summary')}, ensure_ascii=False))
    else:
        print(rendered, end='')
    return 2 if not result['audit_complete'] else (1 if result['summary']['errors'] else 0)


if __name__ == '__main__':
    raise SystemExit(main())
