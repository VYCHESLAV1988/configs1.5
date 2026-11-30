#!/usr/bin/env python3
"""Audit and export supplied PW region v4/v5 client data to server format.

The source contract is CELRegionSet/CELRegion/CELTransportBox in el_region.cpp.
Server record kind 0 means polygon; it is NOT the client polygon type.
This converter deliberately accepts only sanctuary polygons (client type 1),
because the server export does not carry client region types.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import re
import struct
from pathlib import Path

INT = re.compile(r"[+-]?\d+\Z")
FLOAT = re.compile(r"[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\Z")


def sha(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def tokenize(text: str):
    """Tokenize quotes, commas, whitespace and C-style comments with locations."""
    i, line, tokens = 0, 1, []
    while i < len(text):
        if text[i].isspace() or text[i] == ',':
            line += text[i] == '\n'
            i += 1
        elif text.startswith('//', i):
            end = text.find('\n', i)
            i = len(text) if end == -1 else end
        elif text.startswith('/*', i):
            end = text.find('*/', i + 2)
            if end == -1:
                raise ValueError(f'Unterminated comment at line {line}')
            line += text[i:end + 2].count('\n')
            i = end + 2
        elif text[i] == '"':
            start_line, value = line, []
            i += 1
            while i < len(text) and text[i] != '"':
                if text[i] in '\r\n':
                    raise ValueError(f'Multiline name at line {start_line}')
                if text[i] == '\\':
                    if i + 1 >= len(text) or text[i + 1] not in '\\"':
                        raise ValueError(f'Unsupported quoted escape at line {line}')
                    i += 1
                value.append(text[i])
                i += 1
            if i >= len(text):
                raise ValueError(f'Unterminated quote at line {start_line}')
            i += 1
            tokens.append((''.join(value), start_line, True))
        else:
            start = i
            while i < len(text) and not text[i].isspace() and text[i] != ',':
                i += 1
            tokens.append((text[start:i], line, False))
    return tokens


class Tokens:
    def __init__(self, tokens):
        self.tokens, self.i = tokens, 0

    def pop(self):
        if self.i == len(self.tokens):
            raise ValueError('Unexpected EOF')
        token = self.tokens[self.i]
        self.i += 1
        return token

    def integer(self, minimum=-(2**31), maximum=2**31-1):
        value, line, quoted = self.pop()
        if quoted or not INT.fullmatch(value):
            raise ValueError(f'Invalid integer {value!r} at line {line}')
        value = int(value)
        if not minimum <= value <= maximum:
            raise ValueError(f'Integer out of range at line {line}: {value}')
        return value

    def float32(self):
        value, line, quoted = self.pop()
        if quoted or not FLOAT.fullmatch(value):
            raise ValueError(f'Invalid decimal {value!r} at line {line}')
        result = struct.unpack('<f', struct.pack('<f', float(value)))[0]
        if not math.isfinite(result):
            raise ValueError(f'Nonfinite coordinate at line {line}')
        return result

    def vector(self):
        return [self.float32() for _ in range(3)]


def parse_client(data: bytes):
    if not data.startswith((b'\xff\xfe', b'\xfe\xff')):
        raise ValueError('Expected UTF-16 client file with BOM')
    t = Tokens(tokenize(data.decode('utf-16', errors='strict')))
    if t.pop()[0] != 'version':
        raise ValueError('Missing version token')
    version = t.integer(4, 5)
    # CELRegionSet casts GetNextTokenAsInt to unsigned int for the timestamp.
    stamp = t.integer(-(2**31), 2**32-1) & 0xffffffff
    records, regions, transports = [], [], []
    while t.i < len(t.tokens):
        kind, line, quoted = t.pop()
        if quoted:
            raise ValueError(f'Quoted section at line {line}')
        if kind.lower() == '[region]':
            name, _, _ = t.pop()
            rtype = t.integer(0, 1)
            if rtype != 1:
                raise ValueError('Client PK region cannot be serialized as server sanctuary')
            count = t.integer(3, 100000)
            points = [t.vector() for _ in range(count)]
            record = dict(kind='region', index=len(regions), name=name,
                          client_type=rtype, points=points, client_line=line)
            regions.append(record)
        elif kind.lower() == '[trans]':
            record = dict(kind='transport', index=len(transports), client_line=line,
                          destination_world=t.integer(0), source_world=t.integer(0),
                          level_limit=t.integer(0) if version >= 5 else 1, position=t.vector(),
                          extents=t.vector(), target=t.vector())
            if any(v < 0 for v in record['extents']):
                raise ValueError(f'Negative transport extent at line {line}')
            transports.append(record)
        else:
            raise ValueError(f'Unexpected section {kind!r} at line {line}')
        records.append(record)
    return dict(version=version, timestamp=stamp, records=records,
                regions=regions, transports=transports)


def record_bytes(record, version=5):
    if record['kind'] == 'region':
        return struct.pack('<ii', 0, len(record['points'])) + b''.join(
            struct.pack('<3f', *p) for p in record['points'])
    common = (1, record['destination_world'], record['source_world'])
    vectors = record['position'] + record['extents'] + record['target']
    if version == 4:
        if record['level_limit'] != 1:
            raise ValueError('Cannot discard a transport level limit in region v4')
        return struct.pack('<3i9f', *common, *vectors)
    if version != 5:
        raise ValueError(f'Unsupported region version {version}')
    return struct.pack('<4i9f', *common, record['level_limit'], *vectors)


def serialize(model):
    if model['version'] not in (4, 5):
        raise ValueError(f"Unsupported region version {model['version']}")
    return struct.pack('<IiiI', model['version'], len(model['regions']),
                       len(model['transports']), model['timestamp']) + b''.join(
                           record_bytes(r, model['version']) for r in model['records'])


def parse_server(data: bytes):
    offset = 0

    def read(fmt):
        nonlocal offset
        size = struct.calcsize(fmt)
        if size > len(data) - offset:
            raise ValueError(f'Truncated binary at {offset}; need {size}')
        value = struct.unpack_from(fmt, data, offset)
        offset += size
        return value

    version, nr, nt, stamp = read('<IiiI')
    if version not in (4, 5) or not 0 <= nr <= 100000 or not 0 <= nt <= 100000:
        raise ValueError('Unsupported binary header')
    records, regions, transports = [], [], []
    while len(regions) < nr or len(transports) < nt:
        start = offset
        kind, = read('<i')
        if kind == 0:
            n, = read('<i')
            if not 3 <= n <= 100000 or len(regions) == nr:
                raise ValueError(f'Invalid polygon count at {start}')
            points = [list(read('<3f')) for _ in range(n)]
            record = dict(kind='region', index=len(regions), points=points)
            regions.append(record)
        elif kind == 1:
            if len(transports) == nt:
                raise ValueError(f'Excess transport at {start}')
            dst, src = read('<2i')
            level = read('<i')[0] if version >= 5 else 1
            record = dict(kind='transport', index=len(transports),
                          destination_world=dst, source_world=src, level_limit=level,
                          position=list(read('<3f')), extents=list(read('<3f')),
                          target=list(read('<3f')))
            transports.append(record)
        else:
            raise ValueError(f'Unknown binary record kind {kind} at {start}')
        coordinates = (record['points'] if kind == 0 else
                       [record['position'], record['extents'], record['target']])
        if not all(math.isfinite(v) for p in coordinates for v in p):
            raise ValueError(f'Nonfinite coordinate at {start}')
        record['offset'] = start
        record['bytes'] = offset - start
        records.append(record)
    if offset != len(data):
        raise ValueError(f'{len(data) - offset} trailing bytes at {offset}')
    return dict(version=version, timestamp=stamp, records=records,
                regions=regions, transports=transports)


def bits(vector):
    return [struct.unpack('<I', struct.pack('<f', v))[0] for v in vector]


def native_expected(model):
    return dict(timestamp=model['timestamp'], region_count=len(model['regions']),
                transport_count=len(model['transports']),
                regions=[dict(index=r['index'], points=[bits(p) for p in r['points']])
                         for r in model['regions']],
                transports=[dict(index=r['index'], destination_world=r['destination_world'],
                                 source_world=r['source_world'], level_limit=r['level_limit'],
                                 position=bits(r['position']), extents=bits(r['extents']),
                                 target=bits(r['target'])) for r in model['transports']])


def main():
    p = argparse.ArgumentParser()
    p.add_argument('--client', type=Path, required=True)
    p.add_argument('--original', type=Path, required=True)
    p.add_argument('--output-dir', type=Path, required=True)
    a = p.parse_args()
    a.output_dir.mkdir(parents=True, exist_ok=True)
    client_bytes, old_bytes = a.client.read_bytes(), a.original.read_bytes()
    client, old = parse_client(client_bytes), parse_server(old_bytes)
    candidate_bytes = serialize(client)
    candidate = parse_server(candidate_bytes)
    assert serialize(old) == old_bytes, 'Original round-trip failed'
    assert serialize(candidate) == candidate_bytes, 'Candidate round-trip failed'
    assert native_expected(client) == native_expected(candidate), 'Client projection differs'
    region_diff, transport_diff = [], []
    for key, changes in [('regions', region_diff), ('transports', transport_diff)]:
        for i in range(max(len(client[key]), len(old[key]))):
            cr = client[key][i] if i < len(client[key]) else None
            sr = old[key][i] if i < len(old[key]) else None
            if cr is None or sr is None or record_bytes(cr) != record_bytes(sr):
                changes.append(dict(index_zero_based=i, number_one_based=i+1,
                                    change='added' if sr is None else ('removed' if cr is None else 'changed'),
                                    original=sr, client=cr))
    payload_prefix_preserved = candidate_bytes[16:len(old_bytes)] == old_bytes[16:]
    out = a.output_dir / 'region.sev'
    out.write_bytes(candidate_bytes)
    report = dict(
        status='converted_and_exhaustively_compared', format_version=client['version'],
        source_contract=dict(repository='wladsoncedraz/Source-Server',
                             revision='960ba0f71e3ed75c48794e3a9e50d2c1ac29e41e',
                             files=['cgame/gs/template/el_region.cpp','cgame/gs/template/el_region.h'],
                             user_runtime_identity_confirmed=False),
        inputs=dict(client=dict(path=str(a.client), bytes=len(client_bytes), sha256=sha(client_bytes)),
                    original=dict(path=str(a.original), bytes=len(old_bytes), sha256=sha(old_bytes))),
        output=dict(path=str(out), bytes=len(candidate_bytes), sha256=sha(candidate_bytes)),
        headers=dict(original=dict(version=old['version'], regions=len(old['regions']),
                                   transports=len(old['transports']), timestamp=old['timestamp']),
                     candidate=dict(version=client['version'], regions=len(client['regions']),
                                    transports=len(client['transports']), timestamp=client['timestamp'])),
        region_type_note='Binary record kind 0 is polygon, not client type 0. All client types are 1 (sanctuary); server format omits names and types.',
        polygon_point_count=sum(len(r['points']) for r in client['regions']),
        region_changes=region_diff, transport_changes=transport_diff,
        original_payload_prefix_byte_identical=payload_prefix_preserved,
        original_file_bytes_changed_within_original_size=sum(x != y for x,y in zip(old_bytes,candidate_bytes)),
        changed_original_offsets=[i for i,(x,y) in enumerate(zip(old_bytes,candidate_bytes)) if x != y],
        appended_bytes=len(candidate_bytes)-len(old_bytes),
        checks=dict(original_binary_strict_parse=True, original_roundtrip_byte_identical=True,
                    candidate_binary_strict_parse=True, candidate_roundtrip_byte_identical=True,
                    exhaustive_client_projection_matches_candidate=True,
                    native_reference_loader_validation='pending'))
    (a.output_dir / 'region-report.json').write_text(json.dumps(report, ensure_ascii=False, indent=2)+'\n')
    (a.output_dir / 'client-projection.json').write_text(json.dumps(native_expected(client), indent=2)+'\n')
    (a.output_dir / 'old-projection.json').write_text(json.dumps(native_expected(old), indent=2)+'\n')
    print(json.dumps({k:report[k] for k in ['status','headers','polygon_point_count',
                                         'original_payload_prefix_byte_identical','changed_original_offsets',
                                         'appended_bytes','output']}, indent=2))


if __name__ == '__main__':
    main()
