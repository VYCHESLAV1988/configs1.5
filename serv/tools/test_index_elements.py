#!/usr/bin/env python3
"""Synthetic boundary and typed-membership tests; no source data mutations."""
import hashlib
from pathlib import Path
import struct
import tempfile
import unittest

from index_elements import (ElementsFormatError, TABLES, VERSION, build_index,
                            parse_elements)


def record(typ, ident, source=0, mine_spawns=()):
    size = next(size for name, _, size in TABLES if name == typ)
    data = bytearray(size)
    struct.pack_into('<I', data, 0, ident)
    if typ == 'NPC_ESSENCE':
        struct.pack_into('<I', data, 212, source)
    if typ == 'MINE_ESSENCE':
        for slot, monster in enumerate(mine_spawns):
            struct.pack_into('<I', data, 452 + 16 * slot, monster)
    return bytes(data)


def fixture(rows=None, talk=None):
    rows = rows or {}
    output = bytearray(struct.pack('<II', VERSION, 123))
    for typ, member, _ in TABLES:
        output += struct.pack('<I', len(rows.get(typ, [])))
        output += b''.join(rows.get(typ, []))
        if member == 'armorrune_essence_array':
            output += struct.pack('<III', 0, 0, 123)
        elif member == 'npc_essence_array':
            output += struct.pack('<I', 0) if talk is None else talk
        elif member == 'war_tankcallin_essence_array':
            output += struct.pack('<II', 0, 0)
    return bytes(output)


class ElementsIndexTests(unittest.TestCase):
    def test_empty_file_has_all_tables_and_exact_eof(self):
        data = fixture()
        report, index = parse_elements(data)
        self.assertEqual(report['fixed_table_count'], 196)
        self.assertEqual(report['consumed_bytes'], len(data))
        self.assertEqual(report['total_fixed_records'], 0)
        self.assertEqual(index.monsters, {})

    def test_only_correct_typed_tables_supply_membership(self):
        data = fixture({
            'EQUIPMENT_ADDON': [record('EQUIPMENT_ADDON', 999)],
            'MONSTER_ESSENCE': [record('MONSTER_ESSENCE', 10)],
            'NPC_ESSENCE': [record('NPC_ESSENCE', 20, source=10)],
            'MINE_ESSENCE': [record('MINE_ESSENCE', 30, mine_spawns=(10,))],
        })
        report, index = parse_elements(data)
        self.assertEqual(set(index.monsters), {10})
        self.assertEqual(set(index.npcs), {20})
        self.assertEqual(set(index.mines), {30})
        self.assertNotIn(999, index.monsters | index.npcs | index.mines)
        self.assertTrue(index.npcs[20]['source_monster_valid'])
        self.assertTrue(report['cross_references_passed'])

    def test_source_monster_must_exist_in_monster_table(self):
        report, index = parse_elements(fixture({
            'MONSTER_ESSENCE': [record('MONSTER_ESSENCE', 10)],
            'NPC_ESSENCE': [record('NPC_ESSENCE', 20, source=10),
                            record('NPC_ESSENCE', 21, source=20),
                            record('NPC_ESSENCE', 22, source=0)],
            'MINE_ESSENCE': [record('MINE_ESSENCE', 30, mine_spawns=(10, 20, 0, 999))],
        }))
        self.assertFalse(index.npcs[21]['source_monster_valid'])
        self.assertEqual(report['npc_source_monsters']['zero_source'], 1)
        self.assertEqual(report['npc_source_monsters']['absent_monster'], 1)
        self.assertEqual([row['id_monster'] for row in report['mine_spawn_monsters']['unresolved']], [20, 999])

    def test_duplicate_and_cross_type_ids_rejected(self):
        for second in ('MONSTER_ESSENCE', 'NPC_ESSENCE'):
            with self.subTest(second=second):
                rows = {'MONSTER_ESSENCE': [record('MONSTER_ESSENCE', 10)]}
                rows.setdefault(second, []).append(record(second, 10))
                with self.assertRaisesRegex(ElementsFormatError, 'duplicate typed ID 10'):
                    parse_elements(fixture(rows))

    def test_zero_typed_id_rejected(self):
        with self.assertRaisesRegex(ElementsFormatError, 'zero typed ID'):
            parse_elements(fixture({'MINE_ESSENCE': [record('MINE_ESSENCE', 0)]}))

    def test_unknown_version_rejected(self):
        data = bytearray(fixture())
        struct.pack_into('<I', data, 0, VERSION + 1)
        with self.assertRaisesRegex(ElementsFormatError, 'unsupported version'):
            parse_elements(data)

    def test_trailing_byte_rejected(self):
        with self.assertRaisesRegex(ElementsFormatError, 'trailing bytes'):
            parse_elements(fixture() + b'\x00')

    def test_truncation_rejected(self):
        data = fixture({'MONSTER_ESSENCE': [record('MONSTER_ESSENCE', 10)]})
        for length in (0, 7, 9, 100, len(data) - 1):
            with self.subTest(length=length), self.assertRaises(ElementsFormatError):
                parse_elements(data[:length])

    def test_negative_or_unbounded_table_count_rejected(self):
        for count in (0xFFFFFFFF, 1_000_001):
            data = bytearray(fixture())
            struct.pack_into('<I', data, 8, count)
            with self.subTest(count=count), self.assertRaisesRegex(ElementsFormatError, 'invalid count'):
                parse_elements(data)

    def test_exporter_bound_rejected(self):
        data = bytearray(fixture())
        report, _ = parse_elements(data)
        struct.pack_into('<I', data, report['exporters'][0]['offset'] + 4, 1025)
        with self.assertRaisesRegex(ElementsFormatError, 'exporter length'):
            parse_elements(data)

    def test_dynamic_dialogue_is_consumed_and_bounded(self):
        # One dialogue, one window, two UTF-16 code units, one 136-byte option.
        talk = (struct.pack('<I', 1) + bytes(132) + struct.pack('<I', 1) +
                struct.pack('<III', 1, 0, 2) + b'A\x00\x00\x00' +
                struct.pack('<I', 1) + bytes(136))
        data = bytearray(fixture(talk=talk))
        report, _ = parse_elements(data)
        self.assertEqual(report['talk']['windows'], 1)
        self.assertEqual(report['talk']['text_units'], 2)
        self.assertEqual(report['talk']['options'], 1)
        # Corrupt the actual window count, not an unrelated byte pattern.
        struct.pack_into('<I', data, report['talk']['offset'] + 4 + 132, 0xFFFFFFFF)
        with self.assertRaisesRegex(ElementsFormatError, 'talk windows'):
            parse_elements(data)

    def test_file_snapshot_hash_and_immutability(self):
        data = fixture()
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'elements.data'
            path.write_bytes(data)
            report, _ = build_index(path)
            self.assertEqual(report['input']['sha256'], hashlib.sha256(data).hexdigest())
            self.assertEqual(path.read_bytes(), data)
            self.assertTrue(report['input']['unchanged'])


if __name__ == '__main__':
    unittest.main()
