#!/usr/bin/env python3
"""Small native-layout fixtures, corruption boundaries and reference graph tests."""
import struct
import unittest
from types import SimpleNamespace

import audit_npcgen as audit


def controller(ident=7, event=77, active=0):
    return struct.pack('<Ii128sBiiBB12ii', ident, event, b'fixture', active,
                       0, 0, 1, 1, *([-1]*12), 0)


def npc_fixture(version=11, path=101, ctrl=7, controllers=None):
    controls = [controller()] if controllers is None else controllers
    header = struct.pack('<I4i', version, 1, 1, 1, len(controls))
    area = struct.pack('<ii9fii3BIiii', 0, 1, 1., 2., 3., 0., 1., 0., 4., 5., 6.,
                       0, 0, 1, 1, 0, 99, ctrl, 0, 10)
    row = struct.pack('<IIiIIffIII4B4i', 500, 1, 60, 0, 0, 0., 0.,
                      0, 0, 0, 0, 1, 1, 1, path, 0, 1, 0)
    if version == 11:
        row += struct.pack('<i', 10)
    resource_area = struct.pack('<5fi3BI3Bii', 1., 2., 3., 4., 5., 1,
                                1, 1, 0, 101, 0, 0, 0, ctrl, 2)
    resource = struct.pack('<iiIIf', 0, 600, 60, 1, 0.)
    dynamic = struct.pack('<I3f3BIB', 700, 1., 2., 3., 0, 0, 0, ctrl, 16)
    return header+area+row+resource_area+resource+dynamic+b''.join(controls)


def route(local=101, global_id=201, next_id=-1, version=3, endpoint=1, length=8.):
    data = struct.pack('<Ii', version, local)
    if version >= 2:
        data += struct.pack('<ii', global_id, next_id)
    data += struct.pack('<i12f', 2, *([0.]*6), 8., 0., 0., 1., 0., 0.)
    data += struct.pack('<i6f2if', 1, *([0.]*6), 0, endpoint, length)
    return data


def path_fixture(*routes):
    return struct.pack('<ii', 1, len(routes))+b''.join(routes)


class AuditTests(unittest.TestCase):
    def test_known_v10_v11_offsets_and_all_sections(self):
        for version, length in ((10, 436), (11, 440)):
            data = npc_fixture(version)
            self.assertEqual(len(data), length)
            f = audit.Findings()
            result = audit.parse_npcgen(data, f)
            self.assertEqual(result['counts'], dict(npc_areas=1, npc_generators=1,
                resource_areas=1, resources=1, dynamic_objects=1, controllers=1))
            self.assertEqual(result['npc_refs'][0]['offset'], 91)
            self.assertEqual(result['npc_refs'][0]['path_offset'], 135)
            self.assertEqual(result['controllers'][0]['offset'], length-199)
            self.assertTrue(result['exact_eof'])
            self.assertEqual(f.items, [])

    def test_every_truncation_rejected(self):
        for parser, data in ((audit.parse_npcgen, npc_fixture()),
                             (audit.parse_paths, path_fixture(route()))):
            for end in range(len(data)):
                with self.subTest(parser=parser.__name__, cut=end), self.assertRaises(audit.ParseError):
                    parser(data[:end])

    def test_trailing_data_rejected(self):
        for parser, data in ((audit.parse_npcgen, npc_fixture()),
                             (audit.parse_paths, path_fixture(route()))):
            with self.assertRaises(audit.ParseError) as caught:
                parser(data+b'x')
            self.assertEqual(caught.exception.issue['code'], 'trailing_bytes')
            self.assertEqual(caught.exception.issue['offset'], len(data))

    def test_unsupported_versions_fail_closed(self):
        for parser, data, offset in ((audit.parse_npcgen, npc_fixture(), 0),
                                    (audit.parse_paths, path_fixture(route()), 0),
                                    (audit.parse_paths, path_fixture(route()), 8)):
            damaged = bytearray(data)
            struct.pack_into('<I', damaged, offset, 999)
            with self.assertRaises(audit.ParseError):
                parser(damaged)

    def test_negative_and_huge_nested_count(self):
        for count in (-1, audit.MAX_RECORDS+1):
            data = bytearray(npc_fixture())
            struct.pack_into('<i', data, 24, count)
            with self.assertRaises(audit.ParseError) as caught:
                audit.parse_npcgen(data)
            self.assertEqual(caught.exception.issue['offset'], 24)

    def test_nonfinite_and_negative_extent_have_exact_offsets(self):
        data = bytearray(npc_fixture())
        struct.pack_into('<f', data, 28, float('nan'))
        struct.pack_into('<f', data, 52, -1.)
        f = audit.Findings()
        audit.parse_npcgen(data, f)
        self.assertEqual([(x['code'], x['offset']) for x in f.items],
                         [('nonfinite_float', 28), ('negative_extent', 52)])

    def test_ignored_flags_warn_but_runtime_bool_errors(self):
        data = bytearray(npc_fixture())
        data[72:75] = b'\xff\x02\xff'
        f = audit.Findings()
        audit.parse_npcgen(data, f)
        self.assertEqual(f.counts[('error', 'invalid_bool')], 1)
        self.assertEqual(f.counts[('warning', 'noncanonical_ignored_area_flag')], 2)

    def test_missing_controller_is_not_inactive_controller(self):
        f = audit.Findings()
        npc = audit.parse_npcgen(npc_fixture(), f)
        conditional = audit.check_controllers(npc, f)
        self.assertEqual(f.items, [])
        self.assertEqual(conditional['used_inactive_controllers'][0]['references'], 3)
        npc = audit.parse_npcgen(npc_fixture(ctrl=8))
        audit.check_controllers(npc, f)
        self.assertEqual(f.counts[('error', 'missing_controller')], 3)

    def test_default_controller_zero_allowed_but_explicit_zero_rejected(self):
        f = audit.Findings()
        audit.check_controllers(audit.parse_npcgen(npc_fixture(ctrl=0, controllers=[])), f)
        self.assertEqual(f.items, [])
        audit.check_controllers(audit.parse_npcgen(npc_fixture(ctrl=0, controllers=[controller(0)])), f)
        self.assertEqual(f.items[0]['code'], 'explicit_controller_zero')

    def test_duplicate_events_unused_warning_used_error(self):
        controls = [controller(), controller(8)]
        for used, severity in ((7, 'warning'), (8, 'error')):
            f = audit.Findings()
            audit.check_controllers(audit.parse_npcgen(npc_fixture(ctrl=used, controllers=controls)), f)
            self.assertEqual(f.counts[(severity, 'duplicate_controller_event_id')], 1)

    def test_path_versions_and_local_not_global_reference(self):
        for version in (1, 2, 3):
            f = audit.Findings()
            paths = audit.parse_paths(path_fixture(route(version=version)), f)
            audit.check_paths(paths, audit.parse_npcgen(npc_fixture(path=101)), f)
            self.assertEqual(f.items, [])
            audit.check_paths(paths, audit.parse_npcgen(npc_fixture(path=201)), f)
            self.assertEqual(f.items[-1]['code'], 'missing_local_npc_path')
            self.assertEqual(f.items[-1]['offset'], 135)
            self.assertEqual(f.items[-1]['file'], 'npcgen.data')

    def test_nonpositive_npc_path_means_no_patrol(self):
        for path in (0, -1):
            f = audit.Findings()
            audit.check_paths(audit.parse_paths(path_fixture()), audit.parse_npcgen(npc_fixture(path=path)), f)
            self.assertEqual(f.items, [])

    def test_bad_segment_index_and_nan(self):
        f = audit.Findings()
        audit.parse_paths(path_fixture(route(endpoint=2, length=float('nan'))), f)
        self.assertEqual({x['code'] for x in f.items}, {'nonfinite_float', 'invalid_segment_point'})
        bad = next(x for x in f.items if x['code']=='invalid_segment_point')
        self.assertEqual((bad['local_id'], bad['segment_index'], bad['offset']), (101, 0, 108))

    def test_cycle_report_once_and_missing_next(self):
        f = audit.Findings()
        paths = audit.parse_paths(path_fixture(route(next_id=202), route(102, 202, 201)))
        audit.check_paths(paths, None, f)
        self.assertEqual(f.counts[('error', 'path_chain_cycle')], 1)
        self.assertEqual(f.items[0]['local_ids'], [101, 102])
        f = audit.Findings()
        audit.check_paths(audit.parse_paths(path_fixture(route(next_id=999))), None, f)
        self.assertEqual(f.items[0]['code'], 'missing_next_global_path')

    def test_duplicate_route_keys(self):
        f = audit.Findings()
        audit.check_paths(audit.parse_paths(path_fixture(route(), route())), None, f)
        self.assertEqual({x['code'] for x in f.items}, {'duplicate_local_path_id', 'duplicate_global_path_id'})

    def test_zero_initial_segment_is_error(self):
        f = audit.Findings()
        audit.parse_paths(path_fixture(route(length=0.)), f)
        self.assertEqual(f.counts[('error', 'nonpositive_segment_length')], 1)

    def test_enabled_schedule_must_pass_native_crontab_condition(self):
        data = bytearray(npc_fixture())
        ctrl_offset = len(data)-199
        data[ctrl_offset+145] = 0  # enable the fixture's all-minus-one activation date
        f = audit.Findings()
        audit.parse_npcgen(data, f)
        self.assertEqual(f.counts[('error', 'rejected_native_controller_schedule')], 1)

    def test_typed_tables_cannot_substitute_for_each_other(self):
        npc = audit.parse_npcgen(npc_fixture())
        f = audit.Findings()
        # NPC500 exists only as a mine, resource600 only as a monster: both fail.
        index = SimpleNamespace(monsters={600: {}}, npcs={}, mines={500: {}})
        audit.check_typed_ids(npc, index, f)
        self.assertEqual({x['code'] for x in f.items},
                         {'missing_typed_npc_template', 'missing_typed_resource_template'})

    def test_present_but_unusable_npc_is_not_a_valid_template(self):
        f = audit.Findings()
        index = SimpleNamespace(monsters={}, mines={600: {}}, npcs={500:
            dict(source_monster_valid=False, id_src_monster=999, record_offset=300)})
        audit.check_typed_ids(audit.parse_npcgen(npc_fixture()), index, f)
        self.assertEqual(f.items[0]['code'], 'unusable_npc_source_monster')
        self.assertEqual(f.items[0]['npc_id'], 500)
        self.assertEqual(f.items[0]['offset'], 91)


if __name__ == '__main__':
    unittest.main()
