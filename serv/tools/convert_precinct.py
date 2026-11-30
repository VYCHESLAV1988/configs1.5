#!/usr/bin/env python3
"""Strict PW precinct v7 client text -> server binary, per CELPrecinct::Load.

Client version 7 and original server versions 6/7 are accepted. Server serialization excludes client-only labels,
IDs, marks, music and sound exactly as the native reader does. Record order,
all shared fields and float32 coordinate values are preserved.
"""
from __future__ import annotations
import argparse
import collections
import hashlib
import json
import math
from pathlib import Path
import re
import struct


TOKEN = re.compile(r'\s+|//[^\r\n]*|"[^"\r\n]*"|[^\s"]+')


class Tokens:
    def __init__(self, text: str):
        self.tokens = []
        pos = 0
        for match in TOKEN.finditer(text):
            if match.start() != pos:
                raise ValueError(f"Invalid client text at character {pos}")
            token = match.group()
            if not token.isspace() and not token.startswith('//'):
                self.tokens.append((token, text.count('\n', 0, match.start()) + 1))
            pos = match.end()
        if pos != len(text):
            raise ValueError(f"Unparsed client text at character {pos}")
        self.i = 0

    def take(self):
        if self.i >= len(self.tokens):
            raise ValueError("Unexpected end of client file")
        token, line = self.tokens[self.i]
        self.i += 1
        return token

    def string(self):
        token = self.take()
        if not (token.startswith('"') and token.endswith('"')):
            raise ValueError(f"Expected quoted string, got {token!r}")
        return token[1:-1]

    def integer(self):
        value = self.take()
        if not re.fullmatch(r'[+-]?\d+', value):
            raise ValueError(f"Expected integer, got {value!r}")
        return int(value)

    def count(self):
        value = self.integer()
        if not 0 <= value <= 1000000:
            raise ValueError(f"Invalid item count {value}")
        return value

    def real(self):
        token = self.take().removesuffix(',')
        if not re.fullmatch(r'[+-]?(?:\d+(?:\.\d*)?|\.\d+)(?:[Ee][+-]?\d+)?', token):
            raise ValueError(f"Expected float, got {token!r}")
        number = float(token)
        number = struct.unpack('<f', struct.pack('<f', number))[0]
        if not math.isfinite(number):
            raise ValueError("Nonfinite coordinate")
        return number

    def vector(self):
        return [self.real() for _ in range(3)]

    def done(self):
        return self.i == len(self.tokens)


def parse_client(path: Path):
    data = path.read_bytes()
    if not data.startswith(b'\xff\xfe'):
        raise ValueError("Expected UTF-16LE BOM in precinct.clt")
    tokens = Tokens(data.decode('utf-16'))
    if tokens.take() != 'version':
        raise ValueError("Missing version keyword")
    version = tokens.integer()
    if version != 7:
        raise ValueError(f"Unsupported client version {version}, expected 7")
    timestamp = tokens.integer()
    # The native text reader casts a signed int to unsigned int. Some client
    # exports therefore spell a valid uint32 timestamp as a negative number.
    if not -(2**31) <= timestamp <= 2**32 - 1:
        raise ValueError("Client timestamp is outside the 32-bit representation")
    timestamp &= 0xffffffff
    records = []
    while not tokens.done():
        name = tokens.string()
        client_id = tokens.integer()
        point_count, mark_count = tokens.count(), tokens.count()
        priority, destination = tokens.integer(), tokens.integer()
        music_count = tokens.count()
        music_interval, music_loop = tokens.integer(), tokens.integer()
        source, domain, protect_raw = tokens.integer(), tokens.integer(), tokens.integer()
        city = tokens.vector()
        points = [tokens.vector() for _ in range(point_count)]
        marks = [{'name': tokens.string(), 'position': tokens.vector()} for _ in range(mark_count)]
        sound = tokens.string()
        music = [tokens.string() for _ in range(music_count)]
        night_sound = tokens.string()
        records.append({
            'priority': priority, 'destination': destination, 'source': source,
            'domain': domain, 'pk_protect': protect_raw > 0,
            'city': city, 'points': points,
            'client': {'id': client_id, 'name': name, 'marks': marks,
                       'music_interval': music_interval, 'music_loop': music_loop,
                       'sound': sound, 'music': music, 'night_sound': night_sound},
        })
    return {'version': version, 'timestamp': timestamp, 'records': records}


def parse_server(data: bytes):
    if len(data) < 12:
        raise ValueError("Truncated server header")
    version, count, timestamp = struct.unpack_from('<IiI', data)
    if version not in (6, 7) or not 0 <= count <= 1000000:
        raise ValueError("Unsupported server header")
    offset = 12
    records = []
    prefix = '<5iB3f' if version == 7 else '<5i3f'
    prefix_size = struct.calcsize(prefix)
    for index in range(count):
        if offset + prefix_size > len(data):
            raise ValueError(f"Truncated record {index}")
        values = struct.unpack_from(prefix, data, offset)
        point_count, priority, destination, source, domain = values[:5]
        protect = values[5] if version == 7 else 0
        city = list(values[6:] if version == 7 else values[5:])
        offset += prefix_size
        if not 0 <= point_count <= 1000000 or protect not in (0, 1):
            raise ValueError(f"Invalid record {index}")
        end = offset + point_count * 12
        if end > len(data):
            raise ValueError(f"Truncated points for record {index}")
        points = [list(v) for v in struct.iter_unpack('<3f', data[offset:end])]
        offset = end
        if any(not math.isfinite(value) for vector in [city, *points] for value in vector):
            raise ValueError(f"Nonfinite coordinates in record {index}")
        records.append({'priority': priority, 'destination': destination, 'source': source,
                        'domain': domain, 'pk_protect': bool(protect), 'city': city, 'points': points})
    if offset != len(data):
        raise ValueError(f"Unexpected trailing bytes: {len(data) - offset}")
    return {'version': version, 'timestamp': timestamp, 'records': records}


def encode_server(document):
    version = document['version']
    if version not in (6, 7):
        raise ValueError(f"Unsupported server version {version}")
    records = document['records']
    output = bytearray(struct.pack('<IiI', version, len(records), document['timestamp']))
    for record in records:
        common = (len(record['points']), record['priority'], record['destination'],
                  record['source'], record['domain'])
        if version == 7:
            output.extend(struct.pack('<5iB3f', *common, int(record['pk_protect']), *record['city']))
        else:
            if record['pk_protect']:
                raise ValueError("Cannot discard PK protection in a v6 server record")
            output.extend(struct.pack('<5i3f', *common, *record['city']))
        for point in record['points']:
            output.extend(struct.pack('<3f', *point))
    return bytes(output)


def shared(record):
    return {k: v for k, v in record.items() if k != 'client'}


def compare(original, client):
    changes = []
    totals = collections.Counter()
    max_point_delta = 0.0
    max_city_delta = 0.0
    for index, (old, new) in enumerate(zip(original['records'], client['records'])):
        entry = {'index_zero_based': index, 'client_id': new['client']['id'],
                 'client_name': new['client']['name'], 'fields': {}}
        for field in ['priority', 'destination', 'source', 'domain', 'pk_protect']:
            if old[field] != new[field]:
                entry['fields'][field] = {'old': old[field], 'new': new[field]}
                totals[field + '_records'] += 1
        if old['city'] != new['city']:
            delta = [b - a for a, b in zip(old['city'], new['city'])]
            max_city_delta = max(max_city_delta, *map(abs, delta))
            entry['fields']['city'] = {'old': old['city'], 'new': new['city'], 'delta': delta}
            totals['city_records'] += 1
        if len(old['points']) != len(new['points']):
            entry['fields']['point_count'] = {'old': len(old['points']), 'new': len(new['points'])}
            totals['point_count_records'] += 1
        vertices = []
        for vertex, (a, b) in enumerate(zip(old['points'], new['points'])):
            if a != b:
                delta = [y - x for x, y in zip(a, b)]
                max_delta = max(map(abs, delta))
                max_point_delta = max(max_point_delta, max_delta)
                vertices.append({'vertex_zero_based': vertex, 'old': a, 'new': b, 'delta': delta})
                totals['changed_vertices'] += 1
                if max_delta <= 0.000001:
                    totals['vertices_changed_within_1e_6'] += 1
                else:
                    totals['vertices_changed_over_1e_6'] += 1
        if vertices:
            entry['fields']['points'] = vertices
            totals['geometry_records'] += 1
        if entry['fields']:
            changes.append(entry)
    return {
        'comparison_mode': 'positional record comparison; insertions cause cascading index differences',
        'alignment_warning': 'Use precinct-aligned-diff.json for geometry-matched counts. Server records have no client IDs; positional differences are not a count of uniquely changed geographic areas.',
        'record_counts': {'original': len(original['records']), 'client': len(client['records'])},
        'timestamp': {'original': original['timestamp'], 'client': client['timestamp']},
        'changed_records': len(changes), 'counts': dict(totals),
        'max_absolute_point_coordinate_delta': max_point_delta,
        'max_absolute_city_coordinate_delta': max_city_delta,
        'changes': changes,
        'original_unpaired_records': original['records'][len(client['records']):],
        'client_unpaired_records': client['records'][len(original['records']):],
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('--client', type=Path, required=True)
    parser.add_argument('--server', type=Path, required=True)
    parser.add_argument('--output-dir', type=Path, required=True)
    args = parser.parse_args()
    args.output_dir.mkdir(parents=True, exist_ok=True)
    original_bytes = args.server.read_bytes()
    original = parse_server(original_bytes)
    client = parse_client(args.client)
    assert encode_server(original) == original_bytes, "Original binary roundtrip mismatch"
    result = encode_server(client)
    parsed_result = parse_server(result)
    assert parsed_result == {'version': client['version'], 'timestamp': client['timestamp'],
                             'records': [shared(r) for r in client['records']]}, "Converted data disagrees with client"
    output = args.output_dir / 'precinct.sev'
    output.write_bytes(result)
    report = compare(original, client)
    report['validation'] = {'original_binary_roundtrip': True, 'candidate_readback_matches_client': True,
                            'candidate_exact_eof': True, 'binary_bool_size': 1,
                            'candidate_bytes': len(result), 'original_bytes': len(original_bytes)}
    report['sha256'] = {'client': hashlib.sha256(args.client.read_bytes()).hexdigest(),
                        'original': hashlib.sha256(original_bytes).hexdigest(),
                        'candidate': hashlib.sha256(result).hexdigest()}
    (args.output_dir / 'precinct-diff.json').write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding='utf-8')
    (args.output_dir / 'precinct-client-decoded.json').write_text(json.dumps(client, ensure_ascii=False, indent=2), encoding='utf-8')
    print(json.dumps({key: value for key, value in report.items() if key not in ('changes', 'original_unpaired_records', 'client_unpaired_records')}, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
