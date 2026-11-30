#!/usr/bin/env python3
"""Regression checks for observed legacy layouts and lossless full-tree copying."""
from __future__ import annotations

import copy
from pathlib import Path
import struct
import tempfile
import unittest

import build_maps
import convert_precinct
import convert_region


class FormatRegressionTests(unittest.TestCase):
    def test_precinct_v6_has_no_bool_byte(self):
        original = struct.pack('<IiI5i6f', 6, 1, 0xf1234567,
                               1, 17, 101, 202, 303,
                               1.5, -2.0, 3.25, 10.0, 20.0, 30.0)
        parsed = convert_precinct.parse_server(original)
        record = parsed['records'][0]
        self.assertEqual(record['city'], [1.5, -2.0, 3.25])
        self.assertEqual(record['points'], [[10.0, 20.0, 30.0]])
        self.assertEqual(record['domain'], 303)
        self.assertIs(record['pk_protect'], False)
        self.assertEqual(convert_precinct.encode_server(parsed), original)
        for malformed in (original[:-1], original + b'\0'):
            with self.assertRaises(ValueError):
                convert_precinct.parse_server(malformed)

    def test_v6_does_not_silently_drop_protection(self):
        document = {'version': 6, 'timestamp': 1, 'records': [{
            'priority': 0, 'destination': 1, 'source': 1, 'domain': 0,
            'pk_protect': True, 'city': [0.0, 0.0, 0.0], 'points': []}]}
        with self.assertRaisesRegex(ValueError, 'discard PK protection'):
            convert_precinct.encode_server(document)

    def test_region_v4_default_level_and_signed_timestamp(self):
        text = ('version 4\n-2\n[trans]\n101 202\n'
                '1 2 3\n4 5 6\n7 8 9\n')
        model = convert_region.parse_client(text.encode('utf-16'))
        self.assertEqual(model['timestamp'], 0xfffffffe)
        self.assertEqual(model['transports'][0]['level_limit'], 1)
        expected = struct.pack('<IiiI3i9f', 4, 0, 1, 0xfffffffe,
                               1, 101, 202, *range(1, 10))
        self.assertEqual(convert_region.serialize(model), expected)
        loaded = convert_region.parse_server(expected)
        self.assertEqual(loaded['transports'][0]['target'], [7.0, 8.0, 9.0])
        self.assertEqual(convert_region.serialize(loaded), expected)
        changed = copy.deepcopy(model)
        changed['transports'][0]['level_limit'] = 40
        with self.assertRaisesRegex(ValueError, 'discard a transport level'):
            convert_region.serialize(changed)
        with self.assertRaises(ValueError):
            convert_region.parse_server(expected[:-1])

    def test_client_pk_region_stays_blocked(self):
        text = 'version 5\n1\n[region]\n"arena" 0 3\n0 0 0\n1 0 0\n0 0 1\n'
        with self.assertRaisesRegex(ValueError, 'PK region'):
            convert_region.parse_client(text.encode('utf-16'))


class PreservationTests(unittest.TestCase):
    def test_every_file_and_empty_directory_survives_independently(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, output = root / 'source', root / 'output'
            (source / 'Map/Empty').mkdir(parents=True)
            (source / 'Map/Mixed.DATA').write_bytes(b'\xff\xfe\0\r\n\x80')
            (source / 'Map/region.sev').write_bytes(b'original')
            (source / 'backup.rar').write_bytes(b'RAR-preserve-unchanged')
            inv = build_maps.inventory(source)
            edits = {'Map/region.sev': b'converted'}
            build_maps.preflight_output(output, inv, edits)
            build_maps.build_tree(source, output, inv, edits)
            check = build_maps.verify_tree(source, output, inv, edits)
            self.assertEqual(check['changed_files'], ['Map/region.sev'])
            self.assertEqual(check['byte_identical_file_count'], 2)
            self.assertTrue((output / 'Map/Empty').is_dir())
            self.assertNotEqual((source / 'Map/Mixed.DATA').stat().st_ino,
                                (output / 'Map/Mixed.DATA').stat().st_ino)
            # A user edit in an output is protected on a second run.
            (output / 'Map/Mixed.DATA').write_bytes(b'user edit')
            with self.assertRaisesRegex(ValueError, 'unrecognized modification'):
                build_maps.preflight_output(output, inv, edits)
            self.assertEqual((source / 'Map/Mixed.DATA').read_bytes(), b'\xff\xfe\0\r\n\x80')

    def test_extra_output_and_source_symlink_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source, output = root / 'source', root / 'output'
            source.mkdir()
            output.mkdir()
            (source / 'known').write_bytes(b'x')
            inv = build_maps.inventory(source)
            (output / 'unknown').write_bytes(b'do not delete')
            with self.assertRaisesRegex(ValueError, 'Unexpected output file'):
                build_maps.preflight_output(output, inv, {})
            (source / 'linked').symlink_to(source / 'known')
            with self.assertRaisesRegex(ValueError, 'Nonregular original file'):
                build_maps.inventory(source)

    def test_report_cannot_overwrite_game_data(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            for base in ('client/maps', 'serv/config', 'client/map-new',
                         'serv/config-new', 'serv/candidates'):
                with self.assertRaisesRegex(ValueError, 'protected game data'):
                    build_maps.validate_report_destination(repo, repo / base / 'data.bin')
            build_maps.validate_report_destination(repo, repo / 'serv/verification/report.json')

    def test_candidate_parent_symlink_cannot_redirect_write(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp)
            source = repo / 'serv/config'
            source.mkdir(parents=True)
            candidate = repo / 'serv/candidates/regions'
            candidate.parent.mkdir(parents=True)
            candidate.symlink_to(source, target_is_directory=True)
            with self.assertRaisesRegex(ValueError, 'Symlink in write path'):
                build_maps.atomic_write(candidate / 'a01/region.sev', b'candidate')
            self.assertFalse((source / 'a01').exists())


if __name__ == '__main__':
    unittest.main()
