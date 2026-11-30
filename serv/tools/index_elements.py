#!/usr/bin/env python3
"""Read-only, bounded elements127 typed index; does not claim a running GS test.

The 196 fixed-table layouts below come from the hash-pinned i386 C++ declarations
and loader order. Every byte is structurally consumed, including two exporter
blocks and variable talk_proc records. Only MONSTER_ESSENCE, NPC_ESSENCE and
MINE_ESSENCE contribute IDs. Neither raw byte hits nor IDs from unrelated tables
are accepted as template membership.

API: report, index = build_index(path). index.monsters/npcs/mines map IDs to
rows with id/type/record_offset. NPC rows include id_src_monster and
source_monster_valid; mine rows include npcgen_monster_ids.
"""
from __future__ import annotations

import argparse
from dataclasses import dataclass, field
import hashlib
import json
from pathlib import Path
import re
import struct
import subprocess
import tempfile

VERSION = 0x3000007F
MAX_INPUT_BYTES = 512 * 1024 * 1024
MAX_RECORDS = 1_000_000
MAX_EXPORTER_BYTES = 1024
NPC_SOURCE_MONSTER_OFFSET = 212
MINE_NPCGEN_OFFSET = 452
MINE_NPCGEN_STRIDE = 16
TALK_OPTION_SIZE = 136
SOURCE_REVISION = "960ba0f71e3ed75c48794e3a9e50d2c1ac29e41e"
SOURCE_REPOSITORY = "https://github.com/wladsoncedraz/Source-Server.git"
SOURCE_HASHES = {
    "cgame/gs/template/elementdataman.cpp": "c0dee12b53fd8af409ce550c77a49eacd8ca12dea80035933ec8e986aa91ae6b",
    "cgame/gs/template/elementdataman.h": "f68467b331ed3658afa6024bc220b6e77bdeb761f4e0762b1a8b7470b53cbbeb",
    "cgame/gs/template/exptypes.h": "770f5ee0957824347ed57fcfaffd31916ff6b0359acec4b470d1ea1562845305",
    "cgame/gs/npcgenerator.cpp": "3a5bf903c9b62a2ebd4275a950f640fc709767220d743f511f425195630a8f1e",
}
EDITOR_CONFIG_SHA256 = "e170bbb09117f2532f1e7978accc2ab4455e810a34ca6127dec00d02771ebaa1"
# type, native array member, i386 sizeof(record), in load_data() order.
_TABLE_SPEC = """EQUIPMENT_ADDON equipment_addon_array 84
WEAPON_MAJOR_TYPE weapon_major_type_array 68
WEAPON_SUB_TYPE weapon_sub_type_array 356
WEAPON_ESSENCE weapon_essence_array 1424
ARMOR_MAJOR_TYPE armor_major_type_array 68
ARMOR_SUB_TYPE armor_sub_type_array 72
ARMOR_ESSENCE armor_essence_array 1132
DECORATION_MAJOR_TYPE decoration_major_type_array 68
DECORATION_SUB_TYPE decoration_sub_type_array 72
DECORATION_ESSENCE decoration_essence_array 1172
MEDICINE_MAJOR_TYPE medicine_major_type_array 68
MEDICINE_SUB_TYPE medicine_sub_type_array 68
MEDICINE_ESSENCE medicine_essence_array 376
MATERIAL_MAJOR_TYPE material_major_type_array 68
MATERIAL_SUB_TYPE material_sub_type_array 68
MATERIAL_ESSENCE material_essence_array 368
DAMAGERUNE_SUB_TYPE damagerune_sub_type_array 68
DAMAGERUNE_ESSENCE damagerune_essence_array 364
ARMORRUNE_SUB_TYPE armorrune_sub_type_array 68
ARMORRUNE_ESSENCE armorrune_essence_array 624
SKILLTOME_SUB_TYPE skilltome_sub_type_array 68
SKILLTOME_ESSENCE skilltome_essence_array 348
FLYSWORD_ESSENCE flysword_essence_array 776
WINGMANWING_ESSENCE wingmanwing_essence_array 488
TOWNSCROLL_ESSENCE townscroll_essence_array 348
UNIONSCROLL_ESSENCE unionscroll_essence_array 348
REVIVESCROLL_ESSENCE revivescroll_essence_array 352
ELEMENT_ESSENCE element_essence_array 348
TASKMATTER_ESSENCE taskmatter_essence_array 208
TOSSMATTER_ESSENCE tossmatter_essence_array 888
PROJECTILE_TYPE projectile_type_array 68
PROJECTILE_ESSENCE projectile_essence_array 892
QUIVER_SUB_TYPE quiver_sub_type_array 68
QUIVER_ESSENCE quiver_essence_array 340
STONE_SUB_TYPE stone_sub_type_array 68
STONE_ESSENCE stone_essence_array 436
MONSTER_ADDON monster_addon_array 84
MONSTER_TYPE monster_type_array 196
MONSTER_ESSENCE monster_essence_array 1664
NPC_TALK_SERVICE npc_talk_service_array 72
NPC_SELL_SERVICE npc_sell_service_array 3368
NPC_BUY_SERVICE npc_buy_service_array 72
NPC_REPAIR_SERVICE npc_repair_service_array 72
NPC_INSTALL_SERVICE npc_install_service_array 200
NPC_UNINSTALL_SERVICE npc_uninstall_service_array 200
NPC_TASK_IN_SERVICE npc_task_in_service_array 1092
NPC_TASK_OUT_SERVICE npc_task_out_service_array 1124
NPC_TASK_MATTER_SERVICE npc_task_matter_service_array 644
NPC_SKILL_SERVICE npc_skill_service_array 1096
NPC_HEAL_SERVICE npc_heal_service_array 72
NPC_TRANSMIT_SERVICE npc_transmit_service_array 460
NPC_TRANSPORT_SERVICE npc_transport_service_array 328
NPC_PROXY_SERVICE npc_proxy_service_array 72
NPC_STORAGE_SERVICE npc_storage_service_array 68
NPC_MAKE_SERVICE npc_make_service_array 1228
NPC_DECOMPOSE_SERVICE npc_decompose_service_array 72
NPC_TYPE npc_type_array 68
NPC_ESSENCE npc_essence_array 876
FACE_TEXTURE_ESSENCE face_texture_essence_array 480
FACE_SHAPE_ESSENCE face_shape_essence_array 348
FACE_EMOTION_TYPE face_emotion_type_array 196
FACE_EXPRESSION_ESSENCE face_expression_essence_array 336
FACE_HAIR_ESSENCE face_hair_essence_array 472
FACE_MOUSTACHE_ESSENCE face_moustache_essence_array 340
COLORPICKER_ESSENCE colorpicker_essence_array 208
CUSTOMIZEDATA_ESSENCE customizedata_essence_array 332
RECIPE_MAJOR_TYPE recipe_major_type_array 68
RECIPE_SUB_TYPE recipe_sub_type_array 68
RECIPE_ESSENCE recipe_essence_array 428
ENEMY_FACTION_CONFIG enemy_faction_config_array 196
CHARRACTER_CLASS_CONFIG character_class_config_array 208
PARAM_ADJUST_CONFIG param_adjust_config_array 676
PLAYER_ACTION_INFO_CONFIG player_action_info_config_array 616
TASKDICE_ESSENCE taskdice_essence_array 504
TASKNORMALMATTER_ESSENCE tasknormalmatter_essence_array 344
FACE_FALING_ESSENCE face_faling_essence_array 340
PLAYER_LEVELEXP_CONFIG player_levelexp_config_array 668
MINE_TYPE mine_type_array 68
MINE_ESSENCE mine_essence_array 560
NPC_IDENTIFY_SERVICE npc_identify_service_array 72
FASHION_MAJOR_TYPE fashion_major_type_array 68
FASHION_SUB_TYPE fashion_sub_type_array 72
FASHION_ESSENCE fashion_essence_array 736
FACETICKET_MAJOR_TYPE faceticket_major_type_array 68
FACETICKET_SUB_TYPE faceticket_sub_type_array 68
FACETICKET_ESSENCE faceticket_essence_array 488
FACEPILL_MAJOR_TYPE facepill_major_type_array 68
FACEPILL_SUB_TYPE facepill_sub_type_array 68
FACEPILL_ESSENCE facepill_essence_array 3436
SUITE_ESSENCE suite_essence_array 292
GM_GENERATOR_TYPE gm_generator_type_array 68
GM_GENERATOR_ESSENCE gm_generator_essence_array 344
PET_TYPE pet_type_array 68
PET_ESSENCE pet_essence_array 684
PET_EGG_ESSENCE pet_egg_essence_array 628
PET_FOOD_ESSENCE pet_food_essence_array 360
PET_FACETICKET_ESSENCE pet_faceticket_essence_array 344
FIREWORKS_ESSENCE fireworks_essence_array 480
WAR_TANKCALLIN_ESSENCE war_tankcallin_essence_array 344
NPC_WAR_TOWERBUILD_SERVICE npc_war_towerbuild_service_array 148
PLAYER_SECONDLEVEL_CONFIG player_secondlevel_config_array 1092
NPC_RESETPROP_SERVICE npc_resetprop_service_array 368
NPC_PETNAME_SERVICE npc_petname_service_array 76
NPC_PETLEARNSKILL_SERVICE npc_petlearnskill_service_array 584
NPC_PETFORGETSKILL_SERVICE npc_petforgetskill_service_array 76
SKILLMATTER_ESSENCE skillmatter_essence_array 356
REFINE_TICKET_ESSENCE refine_ticket_essence_array 444
DESTROYING_ESSENCE destroying_essence_array 344
NPC_EQUIPBIND_SERVICE npc_equipbind_service_array 92
NPC_EQUIPDESTROY_SERVICE npc_equipdestroy_service_array 76
NPC_EQUIPUNDESTROY_SERVICE npc_equipundestroy_service_array 76
BIBLE_ESSENCE bible_essence_array 392
SPEAKER_ESSENCE speaker_essence_array 348
AUTOHP_ESSENCE autohp_essence_array 356
AUTOMP_ESSENCE automp_essence_array 356
DOUBLE_EXP_ESSENCE double_exp_essence_array 348
TRANSMITSCROLL_ESSENCE transmitscroll_essence_array 344
DYE_TICKET_ESSENCE dye_ticket_essence_array 372
GOBLIN_ESSENCE goblin_essence_array 1356
GOBLIN_EQUIP_TYPE goblin_equip_type_array 68
GOBLIN_EQUIP_ESSENCE goblin_equip_essence_array 392
GOBLIN_EXPPILL_ESSENCE goblin_exppill_essence_array 352
SELL_CERTIFICATE_ESSENCE sell_certificate_essence_array 612
TARGET_ITEM_ESSENCE target_item_essence_array 452
LOOK_INFO_ESSENCE look_info_essence_array 344
UPGRADE_PRODUCTION_CONFIG upgrade_production_config_array 708
ACC_STORAGE_BLACKLIST_CONFIG acc_storage_blacklist_config_array 2116
FACE_HAIR_TEXTURE_MAP face_hair_texture_map_array 1092
MULTI_EXP_CONFIG multi_exp_config_array 468
INC_SKILL_ABILITY_ESSENCE inc_skill_ability_essence_array 356
GOD_EVIL_CONVERT_CONFIG god_evil_convert_config_array 1092
WEDDING_CONFIG wedding_config_array 908
WEDDING_BOOKCARD_ESSENCE wedding_bookcard_essence_array 356
WEDDING_INVITECARD_ESSENCE wedding_invitecard_essence_array 344
SHARPENER_ESSENCE sharpener_essence_array 372
FACE_THIRDEYE_ESSENCE face_thirdeye_essence_array 336
FACTION_FORTRESS_CONFIG faction_fortress_config_array 1956
FACTION_BUILDING_SUB_TYPE faction_building_sub_type_array 68
FACTION_BUILDING_ESSENCE faction_building_essence_array 280
FACTION_MATERIAL_ESSENCE faction_material_essence_array 376
CONGREGATE_ESSENCE congregate_essence_array 508
ENGRAVE_MAJOR_TYPE engrave_major_type_array 68
ENGRAVE_SUB_TYPE engrave_sub_type_array 68
ENGRAVE_ESSENCE engrave_essence_array 560
NPC_ENGRAVE_SERVICE npc_engrave_service_array 132
NPC_RANDPROP_SERVICE npc_randprop_service_array 228
RANDPROP_TYPE randprop_type_array 68
RANDPROP_ESSENCE randprop_essence_array 280
WIKI_TABOO_CONFIG wiki_taboo_config_array 5188
FORCE_CONFIG force_config_array 736
FORCE_TOKEN_ESSENCE force_token_essence_array 356
NPC_FORCE_SERVICE npc_force_service_array 72
PLAYER_DEATH_DROP_CONFIG player_death_drop_config_array 1092
DYNSKILLEQUIP_ESSENCE dynskillequip_essence_array 360
CONSUME_POINTS_CONFIG consume_points_config_array 8260
ONLINE_AWARDS_CONFIG online_awards_config_array 2632
COUNTRY_CONFIG country_config_array 1660
GM_ACTIVITY_CONFIG gm_activity_config_array 136
FASHION_WEAPON_CONFIG fashion_weapon_config_array 128
PET_EVOLVE_CONFIG pet_evolve_config_array 428
PET_EVOLVED_SKILL_CONFIG pet_evolved_skill_config_array 84
MONEY_CONVERTIBLE_ESSENCE money_convertible_essence_array 344
STONE_CHANGE_RECIPE_TYPE stone_change_recipe_type_array 68
STONE_CHANGE_RECIPE stone_change_recipe_array 148
MERIDIAN_CONFIG meridian_config_array 308
PET_EVOLVED_SKILL_RAND_CONFIG pet_evolved_skill_rand_config_array 440
AUTOTASK_DISPLAY_CONFIG autotask_display_config_array 4292
TOUCH_SHOP_CONFIG touch_shop_config_array 2244
TITLE_CONFIG title_config_array 1128
COMPLEX_TITLE_CONFIG complex_title_config_array 1164
MONSTER_SPIRIT_ESSENCE monster_spirit_essence_array 356
PLAYER_SPIRIT_CONFIG player_spirit_config_array 232
PLAYER_REINCARNATION_CONFIG player_reincarnation_config_array 148
HISTORY_STAGE_CONFIG history_stage_config_array 588
HISTORY_ADVANCE_CONFIG history_advance_config_array 196
AUTOTEAM_CONFIG autoteam_config_array 1148
PLAYER_REALM_CONFIG player_realm_config_array 868
CHARIOT_CONFIG chariot_config_array 784
CHARIOT_WAR_CONFIG chariot_war_config_array 92
POKER_LEVELEXP_CONFIG poker_levelexp_config_array 488
POKER_SUITE_ESSENCE poker_suite_essence_array 96
POKER_DICE_ESSENCE poker_dice_essence_array 2396
POKER_SUB_TYPE poker_sub_type_array 80
POKER_ESSENCE poker_essence_array 728
TOKEN_SHOP_CONFIG token_shop_config_array 324
SHOP_TOKEN_ESSENCE shop_token_essence_array 348
GT_CONFIG gt_config_array 76
RAND_SHOP_CONFIG rand_shop_config_array 2128
PROFIT_TIME_CONFIG profit_time_config_array 72
FACTION_PVP_CONFIG faction_pvp_config_array 468
UNIVERSAL_TOKEN_ESSENCE universal_token_essence_array 476
TASK_LIST_CONFIG task_list_config_array 1092
TASK_DICE_BY_WEIGHT_CONFIG task_dice_by_weight_config_array 204
FASHION_SUITE_ESSENCE fashion_suite_essence_array 224
FASHION_BEST_COLOR_CONFIG fashion_best_color_config_array 580
SIGN_AWARD_CONFIG sign_award_config_array 316"""
TABLES = tuple((typ, member, int(size)) for typ, member, size in
               (line.split() for line in _TABLE_SPEC.splitlines()))
TYPED_NAMES = {"MONSTER_ESSENCE": "monsters", "NPC_ESSENCE": "npcs", "MINE_ESSENCE": "mines"}


class ElementsFormatError(ValueError):
    """The exact supported layout, bounds or typed identity is invalid."""


@dataclass
class TypedIndex:
    monsters: dict[int, dict] = field(default_factory=dict)
    npcs: dict[int, dict] = field(default_factory=dict)
    mines: dict[int, dict] = field(default_factory=dict)


class Reader:
    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def skip(self, count: int, label: str) -> int:
        offset = self.pos
        if count < 0 or count > len(self.data) - offset:
            raise ElementsFormatError(f"truncated {label} at {offset}: need {count} bytes")
        self.pos += count
        return offset

    def u32(self, label: str) -> int:
        return struct.unpack_from("<I", self.data, self.skip(4, label))[0]

    def count(self, label: str, minimum_bytes: int) -> int:
        offset = self.pos
        count = self.u32(label)
        if count > MAX_RECORDS or count * minimum_bytes > len(self.data) - self.pos:
            raise ElementsFormatError(f"invalid count {label}={count} at {offset}")
        return count


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _read_exporter(reader: Reader, timestamp: bool) -> dict:
    row = {"offset": reader.pos, "tag": reader.u32("exporter tag")}
    length = reader.u32("exporter length")
    if length > MAX_EXPORTER_BYTES:
        raise ElementsFormatError(f"exporter length {length} exceeds 1024 at {row['offset']}")
    reader.skip(length, "exporter payload")
    row["length"] = length
    if timestamp:
        row["timestamp"] = reader.u32("exporter timestamp")
    row["end"] = reader.pos
    return row


def _read_talk(reader: Reader) -> dict:
    start = reader.pos
    count = reader.count("talk_proc", 136)
    windows = options = text_units = 0
    for _ in range(count):
        reader.skip(132, "talk id and name[64]")
        nwindow = reader.count("talk windows", 16)
        windows += nwindow
        if windows > MAX_RECORDS:
            raise ElementsFormatError("total talk windows exceeds limit")
        for _ in range(nwindow):
            reader.skip(8, "window id and parent")
            units = reader.count("talk text UTF-16 units", 2)
            text_units += units
            reader.skip(units * 2, "talk text")
            noption = reader.count("talk options", TALK_OPTION_SIZE)
            options += noption
            if options > MAX_RECORDS:
                raise ElementsFormatError("total talk options exceeds limit")
            reader.skip(noption * TALK_OPTION_SIZE, "talk options")
    return {"count": count, "windows": windows, "options": options,
            "text_units": text_units, "offset": start, "end": reader.pos}


def _typed_row(data: bytes, typ: str, offset: int) -> dict:
    row = {"id": struct.unpack_from("<I", data, offset)[0],
           "type": typ, "record_offset": offset}
    if typ == "NPC_ESSENCE":
        row["id_src_monster"] = struct.unpack_from("<I", data, offset + NPC_SOURCE_MONSTER_OFFSET)[0]
    elif typ == "MINE_ESSENCE":
        row["npcgen_monster_ids"] = [struct.unpack_from("<I", data,
            offset + MINE_NPCGEN_OFFSET + n * MINE_NPCGEN_STRIDE)[0] for n in range(4)]
    return row


def parse_elements(data: bytes) -> tuple[dict, TypedIndex]:
    """Parse an in-memory snapshot; reject truncation, trailing bytes and typed collisions."""
    if not 8 <= len(data) <= MAX_INPUT_BYTES:
        raise ElementsFormatError(f"input size outside 8..{MAX_INPUT_BYTES}")
    reader = Reader(data)
    version = reader.u32("version")
    if version != VERSION:
        raise ElementsFormatError(f"unsupported version {version:#010x}; expected {VERSION:#010x}")
    timestamp = reader.u32("timestamp")
    index = TypedIndex()
    tables, exporters = [], []
    total = 0
    seen_typed: dict[int, str] = {}
    talk = None
    for typ, member, size in TABLES:
        start = reader.pos
        count = reader.count(member, size)
        total += count
        if total > MAX_RECORDS:
            raise ElementsFormatError("total fixed records exceeds limit")
        records_offset = reader.skip(count * size, member)
        tables.append({"type": typ, "member": member, "offset": start,
                       "records_offset": records_offset, "count": count,
                       "record_size": size, "end": reader.pos})
        if typ in TYPED_NAMES:
            destination = getattr(index, TYPED_NAMES[typ])
            for n in range(count):
                row = _typed_row(data, typ, records_offset + n * size)
                ident = row["id"]
                if ident == 0:
                    raise ElementsFormatError(f"zero typed ID in {typ} at {row['record_offset']}")
                if ident in seen_typed:
                    raise ElementsFormatError(f"duplicate typed ID {ident}: {seen_typed[ident]} and {typ}")
                seen_typed[ident] = typ
                destination[ident] = row
        if member == "armorrune_essence_array":
            exporters.append(_read_exporter(reader, timestamp=True))
        elif member == "npc_essence_array":
            talk = _read_talk(reader)
        elif member == "war_tankcallin_essence_array":
            exporters.append(_read_exporter(reader, timestamp=False))
    if reader.pos != len(data):
        raise ElementsFormatError(f"trailing bytes: consumed {reader.pos} of {len(data)}")
    npc_missing, mine_missing = [], []
    for ident, row in sorted(index.npcs.items()):
        source = row["id_src_monster"]
        row["source_monster_valid"] = source in index.monsters
        if not row["source_monster_valid"]:
            npc_missing.append({"npc_id": ident, "id_src_monster": source,
                                "reason": "zero_source" if source == 0 else "absent_monster",
                                "field_offset": row["record_offset"] + NPC_SOURCE_MONSTER_OFFSET})
    mine_references = 0
    for ident, row in sorted(index.mines.items()):
        for slot, source in enumerate(row["npcgen_monster_ids"]):
            if not source:
                continue
            mine_references += 1
            if source not in index.monsters:
                mine_missing.append({"mine_id": ident, "slot": slot, "id_monster": source,
                                     "field_offset": row["record_offset"] + MINE_NPCGEN_OFFSET + slot * MINE_NPCGEN_STRIDE})
    report = {"schema_version": 1, "structure_passed": True,
              "scope": "Strict elements127 structural walk and three typed ID tables; no deployed GS test or complete template initialization validation.",
              "version": f"{version:#010x}", "timestamp": timestamp,
              "consumed_bytes": reader.pos, "file_size": len(data),
              "fixed_table_count": len(tables), "total_fixed_records": total,
              "tables": tables, "exporters": exporters, "talk": talk,
              "typed_counts": {typ: len(getattr(index, name)) for typ, name in TYPED_NAMES.items()},
              "typed_ids": {typ: sorted(getattr(index, name)) for typ, name in TYPED_NAMES.items()},
              "npc_source_monsters": {
                  "checked": len(index.npcs), "valid": len(index.npcs) - len(npc_missing),
                  "zero_source": sum(row["reason"] == "zero_source" for row in npc_missing),
                  "absent_monster": sum(row["reason"] == "absent_monster" for row in npc_missing),
                  "unresolved": npc_missing},
              "mine_spawn_monsters": {"nonzero_references": mine_references,
                                      "unresolved": mine_missing},
              "cross_references_passed": not npc_missing and not mine_missing,
              "native_loader_executed": False, "deployed_server_tested": False,
              "layout_provenance": {
                  "repository": SOURCE_REPOSITORY, "revision": SOURCE_REVISION,
                  "source_sha256": SOURCE_HASHES,
                  "abi": {"architecture": "i386", "byte_order": "little", "pack": 4,
                          "int": 4, "long": 4, "size_t": 4, "pointer": 4, "time_t": 4, "namechar": 2},
                  "field_offsets": {"MONSTER_ESSENCE.id": 0, "NPC_ESSENCE.id": 0,
                      "MINE_ESSENCE.id": 0, "NPC_ESSENCE.id_src_monster": NPC_SOURCE_MONSTER_OFFSET,
                      "MINE_ESSENCE.npcgen": MINE_NPCGEN_OFFSET,
                      "MINE_ESSENCE.npcgen_stride": MINE_NPCGEN_STRIDE},
                  "independent_editor_config": {"file": "PerfectWorld/cfg/PW_1.5.2_v127.cfg",
                      "sha256": EDITOR_CONFIG_SHA256, "matching_fixed_sizes": 196},
                  "generation_method": "g++ -m32 sizeof/offsetof constants from unchanged pinned exptypes.h; loader table order from pinned elementdataman.cpp/.h; freestanding declarations of stdio/stdint only."}}
    return report, index


def build_index(path: str | Path) -> tuple[dict, TypedIndex]:
    path = Path(path).resolve(strict=True)
    before = path.stat()
    if not 8 <= before.st_size <= MAX_INPUT_BYTES:
        raise ElementsFormatError(f"input size outside 8..{MAX_INPUT_BYTES}")
    with path.open("rb") as stream:
        data = stream.read(MAX_INPUT_BYTES + 1)
    digest = hashlib.sha256(data).hexdigest()
    report, index = parse_elements(data)
    after = path.stat()
    digest_after = sha256(path)
    if ((before.st_ino, before.st_size, before.st_mtime_ns) !=
        (after.st_ino, after.st_size, after.st_mtime_ns) or digest != digest_after):
        raise ElementsFormatError("input changed while being indexed")
    repo = Path(__file__).resolve().parents[2]
    display_path = path.relative_to(repo).as_posix() if path.is_relative_to(repo) else str(path)
    report["input"] = {"path": display_path, "size_bytes": len(data), "sha256": digest,
                       "sha256_after": digest_after, "unchanged": True}
    report["indexer"] = {"path": "serv/tools/index_elements.py", "sha256": sha256(Path(__file__))}
    return report, index


def verify_layout_source(source: Path) -> dict:
    """Reproduce the constants without linking/running a loader or changing source."""
    source = source.resolve(strict=True)
    for relative, expected in SOURCE_HASHES.items():
        if sha256(source / relative) != expected:
            raise ElementsFormatError(f"source hash mismatch: {relative}")
    cpp = (source / "cgame/gs/template/elementdataman.cpp").read_text(encoding="latin1")
    header = (source / "cgame/gs/template/elementdataman.h").read_text(encoding="latin1")
    loader = cpp[cpp.index("int elementdataman::load_data("):]
    loader = loader[:loader.index("\n}") + 2]
    declarations = dict((member, typ) for typ, member in
                        re.findall(r"array<([A-Z_0-9]+)>\s+(\w+);", header))
    order = re.findall(r"if\((\w+_array)\.load\(file\)\s*!=\s*0\s*\)", loader)
    if (len(declarations) != 196 or len(order) != 196 or len(set(order)) != 196 or
        [(declarations[member], member) for member in order] != [(t, m) for t, m, _ in TABLES]):
        raise ElementsFormatError("pinned source table sequence mismatch")
    expected = {member: size for _, member, size in TABLES}
    expressions = [(member, f"sizeof({typ})") for typ, member, _ in TABLES]
    for typ, member, expected_offset in [("MONSTER_ESSENCE", "id", 0),
            ("NPC_ESSENCE", "id", 0), ("MINE_ESSENCE", "id", 0),
            ("NPC_ESSENCE", "id_src_monster", NPC_SOURCE_MONSTER_OFFSET),
            ("MINE_ESSENCE", "npcgen", MINE_NPCGEN_OFFSET)]:
        key = f"offset_{typ}_{member}"
        expressions.append((key, f"__builtin_offsetof({typ},{member})"))
        expected[key] = expected_offset
    expressions.extend([("talk_option_size", "sizeof(talk_proc::option)"),
                        ("mine_spawn_stride", "sizeof(((MINE_ESSENCE*)0)->npcgen[0])")])
    expected.update(talk_option_size=TALK_OPTION_SIZE, mine_spawn_stride=MINE_NPCGEN_STRIDE)
    with tempfile.TemporaryDirectory(prefix="elements127-i386-") as directory:
        work = Path(directory)
        (work / "stdio.h").write_text("typedef __SIZE_TYPE__ size_t; struct FILE; size_t fread(void*, size_t, size_t, FILE*); size_t fwrite(const void*, size_t, size_t, FILE*);\n")
        (work / "stdlib.h").write_text("#define NULL 0\n")
        (work / "stdint.h").write_text("typedef unsigned long long uint64_t; typedef long long int64_t;\n")
        # No C++ record declaration is copied, resized or rewritten.
        code = '#include "' + str(source / "cgame/gs/template/exptypes.h") + '"\n'
        code += 'static_assert(sizeof(void*)==4 && sizeof(long)==4 && sizeof(int)==4 && sizeof(size_t)==4 && sizeof(namechar)==2,"i386 ABI");\n'
        code += 'static_assert(ELEMENTDATA_VERSION==0x3000007f,"source version");\nextern "C" {\n'
        code += "".join(f"unsigned {key} = {expr};\n" for key, expr in expressions) + "}\n"
        (work / "sizes.cpp").write_text(code)
        command = ["g++", "-m32", "-std=gnu++11", "-ffreestanding", "-nostdinc", "-nostdinc++",
                   "-I", str(work), "-S", str(work / "sizes.cpp"), "-o", str(work / "sizes.s")]
        process = subprocess.run(command, capture_output=True, text=True, timeout=30)
        if process.returncode:
            raise ElementsFormatError("i386 layout compilation failed: " + process.stderr[:2000])
        assembly = (work / "sizes.s").read_text()
        values = {key: (0 if directive == "zero" else int(value)) for key, directive, value in
                  re.findall(r"^(\w+):\n\s+\.(long|zero)\s+(\d+)\n", assembly, re.M)}
        if values != expected:
            raise ElementsFormatError("compiled i386 sizes/offsets differ from embedded constants")
    return {"passed": True, "source_sha256_verified": SOURCE_HASHES,
            "compiler": subprocess.check_output(["g++", "--version"], text=True).splitlines()[0],
            "compiler_flags": "-m32 -std=gnu++11 -ffreestanding -nostdinc -nostdinc++ -S",
            "fixed_table_sizes_checked": 196, "other_layout_constants_checked": len(expected) - 196,
            "native_loader_executed": False}


def verify_editor_config(path: Path) -> dict:
    if sha256(path) != EDITOR_CONFIG_SHA256:
        raise ElementsFormatError("independent editor config hash mismatch")
    lines = path.read_text().splitlines()
    sizes = {}
    widths = {"int32": 4, "float": 4, "int16": 2, "int64": 8, "double": 8, "byte": 1}
    for i, line in enumerate(lines):
        if re.match(r"\d+ - ", line):
            name = line.split(" - ", 1)[1]
            types = lines[i + 3].split(";")
            if any("AUTO" in typ for typ in types):
                continue  # The dynamic dialogue list is not a fixed record table.
            sizes[name] = sum(int(typ.split(":")[1]) if ":" in typ else widths[typ] for typ in types)
    if sizes != {typ: size for typ, _, size in TABLES}:
        raise ElementsFormatError("independent editor fixed table sizes mismatch")
    return {"passed": True, "sha256": EDITOR_CONFIG_SHA256, "fixed_table_sizes_checked": len(sizes)}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elements", nargs="?", type=Path,
                        default=Path(__file__).resolve().parents[1] / "config/elements.data")
    parser.add_argument("--output", type=Path)
    parser.add_argument("--verify-layout-source", type=Path)
    parser.add_argument("--verify-editor-config", type=Path)
    args = parser.parse_args()
    try:
        if args.output:
            output = args.output.resolve()
            source_directory = args.elements.resolve().parent
            if output == source_directory or source_directory in output.parents:
                raise ElementsFormatError("report output must be outside the input directory")
            if args.verify_layout_source:
                native_source = args.verify_layout_source.resolve()
                if output == native_source or native_source in output.parents:
                    raise ElementsFormatError("report output must be outside the native reference source")
        report, _ = build_index(args.elements)
        if args.verify_layout_source:
            report["layout_reverification"] = verify_layout_source(args.verify_layout_source)
        if args.verify_editor_config:
            report["editor_config_reverification"] = verify_editor_config(args.verify_editor_config)
        if args.output:
            args.output.parent.mkdir(parents=True, exist_ok=True)
            args.output.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        summary = {key: report[key] for key in ["structure_passed", "consumed_bytes", "fixed_table_count",
                                               "total_fixed_records", "typed_counts", "cross_references_passed"]}
        summary["npc_source_unresolved"] = len(report["npc_source_monsters"]["unresolved"])
        summary["mine_spawn_unresolved"] = len(report["mine_spawn_monsters"]["unresolved"])
        summary["input_sha256"] = report["input"]["sha256"]
        print(json.dumps(summary))
        return 0  # Structural index success; unresolved references remain explicit findings.
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(json.dumps({"structure_passed": False, "error": str(exc)}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
