#!/usr/bin/env python3
"""Audit immutable PW geometry and emit unpromoted, source-derived water candidates.

Client contracts: MyAceEditor TerrainFile, EcwldFile, WaterDraft (see report).
Server contracts: native terrain.cpp and WaterAreaMap.cpp. No invented heights,
fallback water plane, missing-block zero filling, or implicit /800 conversion.
Requires Python 3.10+ and NumPy. External reference checkouts are optional;
their pinned revisions and file hashes document the implemented contracts.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
from pathlib import Path
import re
import struct
import zlib

import numpy as np


CONTRACTS = (
    ('client', 'PerfectWorld/TerrainFile.cs', 'fc9df9a852a98fa02ac6c8cd8032f4537121353195292030ac2ec9f4e420e44f'),
    ('client', 'PerfectWorld/EcwldFile.cs', '88948af36db09ba4898dc92d9c89af1d120c8b6295d32ea3e093139c1c6584f9'),
    ('client', 'PerfectWorld/WorldEdit/HeightFiles.cs', '9338fb3e6708b92b2c5db4076dde612a78bf8044055dee1c89b8167bf26ccb38'),
    ('client', 'PerfectWorld/WorldEdit/WaterDraft.cs', '0e6d0c503fbd6a2db6f6cba5dc1c2844e49691eeff5fd0685bb2537c22aacc9b'),
    ('server', 'cgame/gs/terrain.cpp', '54a77c914b95e2fba7d9a618e72a94490dd0f0ad52b599c3d1764d7ffc031bc3'),
    ('server', 'cgame/gs/mapresman.cpp', '6555ca5c762716578abaa19fb9524c1e5edce754e002513462dd56bca5bb2fe4'),
    ('server', 'cgame/gs/pathfinding/WaterAreaMap.cpp', 'ad8d798100fa84879dcb4d50f569a37b82dc77e69a004ed8bccc8216bb8b3bda'),
    ('server', 'cgame/gs/pathfinding/WaterAreaMap.h', '6d915f96c767f5803ddbfaf7cf56faac51921c203d49f06faabe3957e7ab20b5'),
    ('server', 'cgame/gs/pathfinding/GlobalWaterAreaMap.cpp', 'f85a5e7afa54ec6743edbfeb6d48fffddbf9b93291548a353a3cfc6cb6f2d91b'),
)
CONTRACT_REPOS = {
    'client': ('https://github.com/ipasetto/MyAceEditor', 'b1fe6f8437625d7d5844b58214bdd303c475cc0c'),
    'server': ('https://github.com/wladsoncedraz/Source-Server', '960ba0f71e3ed75c48794e3a9e50d2c1ac29e41e'),
}


class Invalid(ValueError):
    pass


def need(condition, message):
    if not condition:
        raise Invalid(message)


def u32(b, o):
    need(0 <= o <= len(b) - 4, f"u32 outside file at offset {o}")
    return struct.unpack_from("<I", b, o)[0]


def i32(b, o):
    need(0 <= o <= len(b) - 4, f"i32 outside file at offset {o}")
    return struct.unpack_from("<i", b, o)[0]


def sha(b):
    return hashlib.sha256(b).hexdigest()


def provenance(path, root):
    b = path.read_bytes()
    return {"path": path.relative_to(root).as_posix(), "bytes": len(b), "sha256": sha(b)}


def failure(ex, root):
    return str(ex).replace(str(root) + '/', '')


def trn(path):
    b = path.read_bytes()
    need(len(b) >= 0x54 and u32(b, 0) == 0x54524E32, "invalid TRN2 header")
    need(u32(b, 4) == 1, "unsupported TRN2 version")
    width, length, block = struct.unpack_from("<3f", b, 8)
    cpb = i32(b, 20)
    rows, cols, cpp, cell = struct.unpack_from("<iiif", b, 0x38)
    need(all(math.isfinite(x) and x > 0 for x in (width, length, block, cell)), "invalid TRN2 geometry")
    need(0 < cpb <= cpp <= 4096 and cpp % cpb == 0 and 0 < rows * cols <= 4096, "invalid TRN2 grid dimensions")
    need(width == cols * cpp * cell and length == rows * cpp * cell and block == cpb * cell, "inconsistent TRN2 geometry")
    # TRN2 stores piece basenames at +0x50, after one opaque u32. This
    # table matters for login: it references Q18_1, not login_1.
    p = u32(b, 0x50)
    prefix = u32(b, p); p += 4
    names = []
    for _ in range(rows * cols):
        n = i32(b, p);p += 4
        need(0 < n <= 1024 and p+n <= len(b), "invalid TRN2 piece name")
        name = b[p:p+n].decode("gbk");p += n
        need('/' not in name and '\\' not in name and name not in ('.','..'), "unsafe TRN2 piece name")
        names.append(name)
    need(p == len(b), "unsupported trailing TRN2 piece-name data")
    return dict(width=width, length=length, block=block, cpb=cpb, rows=rows, cols=cols, cpp=cpp, cell=cell, piece_names=names, piece_name_table_prefix=prefix)


def piece_heights(path, t, piece):
    b = path.read_bytes()
    need(len(b) >= 16 and u32(b, 0) == 0x54424B42, "invalid BKBT header")
    version, count, flags = struct.unpack_from("<3I", b, 4)
    need(version in (4, 5, 6), f"unsupported BKBT version {version}")
    side = t["cpb"] + 1
    bpp = t["cpp"] // t["cpb"]
    need(count == bpp * bpp and len(b) >= 16 + 4 * count, "BKBT count/table mismatch")
    offsets = struct.unpack_from(f"<{count}I", b, 16)
    need(len(set(offsets)) == count and list(offsets) == sorted(offsets), "BKBT duplicate/unsorted block offsets")
    out = np.full((t["cpp"] + 1, t["cpp"] + 1), np.nan, dtype=np.float32)
    seen = set()
    pr, pc = divmod(piece - 1, t["cols"])
    prev = 16 + 4 * count
    seam_max = 0.0
    for o in offsets:
        head = 36 if version == 6 else 32
        need(o >= prev and o + head <= len(b), f"BKBT block header outside payload at offset {o}")
        row, col = struct.unpack_from("<hh", b, o + 4)
        sizes = struct.unpack_from("<4I", b, o + 16)
        end = o + head + sum(sizes)
        need(end <= len(b), f"BKBT block sizes exceed file at offset {o + 16}")
        z = zlib.decompressobj()
        raw = z.decompress(b[o + head:o + head + sizes[0]], side * side * 4 + 1)
        need(len(raw) == side * side * 4 and z.eof and not z.unused_data and not z.unconsumed_tail, f"BKBT invalid height stream at offset {o + head}")
        grid = np.frombuffer(raw, dtype="<f4").reshape(side, side)
        need(bool(np.isfinite(grid).all()), f"BKBT nonfinite height at offset {o + head}")
        lr, lc = row - pr * bpp, col - pc * bpp
        need(0 <= lr < bpp and 0 <= lc < bpp and (lr, lc) not in seen, f"BKBT invalid/duplicate global block row/col {row},{col} at offset {o + 4}")
        seen.add((lr, lc))
        target = out[lr * t["cpb"]:lr * t["cpb"] + side, lc * t["cpb"]:lc * t["cpb"] + side]
        existing = np.isfinite(target)
        if existing.any():
            seam_max = max(seam_max, float(np.max(np.abs(target[existing] - grid[existing]))))
        target[:] = grid
        prev = end
    need(bool(np.isfinite(out).all()), "BKBT missing height samples")
    return out, {"version": version, "flags": flags, "blocks": count, "min_metres": float(out.min()), "max_metres": float(out.max()), "block_seam_max_delta_metres": seam_max, "trailing_bytes": len(b) - prev}


def ecw_water(path):
    b = path.read_bytes()
    need(len(b) >= 116 and u32(b, 0) == 0x45435744, "invalid ECWLD header")
    version = i32(b, 4)
    need(version == 12, f"unsupported ECWLD version {version}; no guessed layout")
    count = i32(b, 24)
    need(0 <= count <= 1000000 and 116 + 4 * count <= len(b), "invalid ECWLD block table")
    offsets = struct.unpack_from(f"<{count}I", b, 116)
    refs = {}
    p = None
    for o in sorted(set(x for x in offsets if x)):
        need(o >= 116 + 4 * count and o + 44 <= len(b), f"ECWLD block out of bounds at {o}")
        need(p is None or o == p, f"ECWLD noncontiguous parsed block at {o}, previous ended {p}")
        counts = struct.unpack_from("<10i", b, o + 4)
        need(all(0 <= n <= 1000000 for n in counts), f"ECWLD invalid item count at {o+4}")
        p = o + 44
        for kind, slot in enumerate((0, 1, 3, 4, 2, 5, 6, 7, 8, 9)):
            for _ in range(counts[slot]):
                start = p
                if kind == 0:
                    p += 16
                elif kind == 5:
                    p += 60
                    n = i32(b, p); need(n >= 0, f"negative ECWLD string length at {p}"); p += 4 + n
                elif kind == 6:
                    p += 40
                    for _ in range(2):
                        n = i32(b, p); need(n >= 0, f"negative ECWLD string length at {p}"); p += 4 + n
                elif kind == 9:
                    p += 32
                    n = i32(b, p); need(n >= 0, f"negative ECWLD string length at {p}"); p += 4 + n
                else:
                    p += 8
                need(p <= len(b), f"ECWLD item beyond EOF at {start}")
                if kind == 1:
                    ident, bsd_offset = struct.unpack_from("<Ii", b, start)
                    need(ident not in refs or refs[ident]["bsd_offset"] == bsd_offset, f"conflicting ECWLD water ID {ident}")
                    refs.setdefault(ident, {"id": ident, "bsd_offset": bsd_offset, "ecwld_offsets": []})["ecwld_offsets"].append(start)
    for o in (36, 40):
        val = u32(b, o)
        need(not val or ((p or 116 + 4 * count) <= val <= len(b)), f"ECWLD type list offset invalid at {o}")
    return list(refs.values()), {"version": version, "width": struct.unpack_from('<f',b,8)[0], "length": struct.unpack_from('<f',b,12)[0], "blocks": count, "water_reference_count": sum(len(r["ecwld_offsets"]) for r in refs.values()), "unique_water_ids": len(refs)}


def water_entry(b, o, end):
    need(12 <= o and o + 4 <= end <= len(b), f"water entry boundary invalid at offset {o}")
    version = u32(b, o)
    need(version in (0x10000000, 0x10001000, 0x10002000, 0x10003000), f"unsupported referenced water version 0x{version:08x} at offset {o}")
    p = o + 8 + (4 if version > 0x10000000 else 0)
    need(p + 4 <= end, f"truncated water height at {p}")
    height = struct.unpack_from("<f", b, p)[0]
    height_offset = p
    p += 4 + (4 if version >= 0x10002000 else 0)
    need(p + 24 <= end, f"truncated water grid at {p}")
    cols, rows, cell, x, y, z = struct.unpack_from("<ii4f", b, p)
    for field, value, off in (("cols", cols, p), ("rows", rows, p+4)):
        need(0 < value <= 4096, f"invalid water {field}={value} at offset {off}")
    for field, value, off in (("height", height, height_offset), ("cell", cell, p+8), ("x", x, p+12), ("y", y, p+16), ("z", z, p+20)):
        need(math.isfinite(value), f"nonfinite water {field} at offset {off}; bits=0x{u32(b,off):08x}")
    need(0 < cell < 10000, f"invalid water cell={cell} at offset {p+8}")
    mask = p + 24 + (1 if version == 0x10003000 else 0)
    need(mask + cols * rows <= end, f"water mask exceeds entry at offset {mask}; required={cols*rows}, available={end-mask}")
    return {"version": f"0x{version:08x}", "entry_offset": o, "entry_end": end, "height_offset": height_offset, "cols": cols, "rows": rows, "cell": cell, "height": height, "x": x, "y": y, "z": z, "visible_cells": sum(bool(v & 1) for v in b[mask:mask+cols*rows])}


def read_client_water(directory, t, root):
    refs, ecw = ecw_water(directory / (directory.name + ".ecwld"))
    need(ecw['width'] == t['width'] and ecw['length'] == t['length'], 'ECWLD and TRN2 extent mismatch')
    bsd_path = directory / (directory.name + ".ecbsd")
    bsd = bsd_path.read_bytes()
    sources = {str(bsd_path): provenance(bsd_path, root), str(directory / (directory.name + ".ecwld")): provenance(directory / (directory.name + ".ecwld"), root)}
    cache = {}
    areas, errors = [], []
    for ref in refs:
        chain = dict(ref)
        try:
            o = ref["bsd_offset"]
            need(0 <= o <= len(bsd)-8, f"ECBSD water record out of bounds at offset {o}")
            sub, idx = struct.unpack_from("<ii", bsd, o)
            chain.update(subterrain=sub, entry_index=idx)
            need(0 <= sub < t["rows"] * t["cols"], f"invalid ECBSD subterrain {sub} at offset {o}")
            path = directory / "bsdata" / f"{sub+1}.dat"
            chain['dat_path'] = path.relative_to(root).as_posix()
            if sub not in cache:
                data = path.read_bytes()
                sources[str(path)] = provenance(path, root)
                need(len(data) >= 16 and u32(data, 0) == 0x42584F4D, "invalid MOXB container")
                n = i32(data, len(data)-4);table = len(data)-4-4*n
                need(n >= 0 and table >= 12, "invalid MOXB footer count")
                offsets = struct.unpack_from(f"<{n}i", data, table)
                need(all(12 <= x < table for x in offsets), "MOXB entry offset outside payload")
                cache[sub] = data, offsets, table
            data, offsets, table = cache[sub]
            need(0 <= idx < len(offsets), f"invalid ECBSD entry index {idx} at offset {o+4}")
            start = offsets[idx]; end = min((x for x in offsets if x > start), default=table)
            chain.update(entry_offset=start, entry_end=end, table_offset=table, entry_offset_field=table+4*idx)
            area = water_entry(data, start, end)
            pr, pc = divmod(sub, t["cols"])
            pm = t["cpp"] * t["cell"]
            cx = -t["width"]/2 + (pc+0.5)*pm
            cz = t["length"]/2 - (pr+0.5)*pm
            # Native writer stores five float32 values; round the coordinate
            # subtraction once, as the source float arithmetic does.
            rect = list(struct.unpack("<5f", struct.pack("<5f", area["x"]-cx, area["z"]-cz, area["cols"]*area["cell"]/2, area["rows"]*area["cell"]/2, area["height"])))
            area.update(ref, subterrain=sub, entry_index=idx, dat_path=path.relative_to(root).as_posix(), server_rectangle=rect)
            areas.append(area)
        except (Invalid, OSError) as ex:
            errors.append({**chain, "error": failure(ex,root)})
    return areas, errors, ecw, list(sources.values())


def parse_wmap(b):
    need(len(b) >= 16, "WMAP truncated header")
    ver, width, length, count = struct.unpack_from("<Iffi", b)
    need(ver == 0xCC000001, f"invalid WMAP version 0x{ver:08x} at offset 0")
    need(all(math.isfinite(x) and x > 0 for x in (width, length)), "invalid WMAP dimensions at offset 4/8")
    need(count >= 0 and len(b) == 16 + 20*count, f"WMAP length/count mismatch: count={count}, bytes={len(b)}")
    rects = []
    for n in range(count):
        r = list(struct.unpack_from("<5f", b, 16+n*20))
        for k, val in enumerate(r):
            need(math.isfinite(val), f"nonfinite WMAP rectangle {n} field {k} at offset {16+n*20+k*4}; bits=0x{u32(b,16+n*20+k*4):08x}")
        need(r[2] > 0 and r[3] > 0, f"nonpositive WMAP rectangle half-extents at offset {24+n*20}")
        rects.append(r)
    return width, length, rects


def compare_rectangles(a, b):
    return sorted(tuple(x) for x in a) == sorted(tuple(x) for x in b)


def overlap_priority(areas):
    """Different-height overlaps require the exporter's precedence contract."""
    conflicts = []
    for i, a in enumerate(areas):
        for b in areas[i+1:]:
            if a['subterrain'] != b['subterrain']: continue
            p, q = a['server_rectangle'], b['server_rectangle']
            if p[4] != q[4] and abs(p[0]-q[0]) <= p[2]+q[2] and abs(p[1]-q[1]) <= p[3]+q[3]:
                conflicts.append({'piece':a['subterrain']+1,'ids':[a['id'],b['id']],'heights':[p[4],q[4]]})
    return conflicts


def audit_server_files(root):
    inventory = []
    for path in sorted((root/'serv/config').rglob('*')):
        if path.suffix not in ('.hmap','.wmap'): continue
        b = path.read_bytes();entry = provenance(path,root);inventory.append(entry)
        try:
            if path.suffix == '.hmap':
                need(len(b)%4==0, 'HMAP partial float32')
                vals = np.frombuffer(b,dtype='<f4')
                need(bool(np.isfinite(vals).all()), 'HMAP nonfinite float32')
                side = math.isqrt(len(vals))
                entry.update(samples=len(vals), inferred_square_side=side if side*side==len(vals) else None, normalized_min=float(vals.min()), normalized_max=float(vals.max()))
            else:
                w,l,rects=parse_wmap(b);entry.update(width=w,length=l,rectangles=len(rects))
        except Invalid as ex:
            entry['error']=str(ex)
    return inventory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parents[2])
    parser.add_argument("--emit-candidates", action="store_true")
    parser.add_argument('--client-reference-root',type=Path,help='Optional checkout of pinned MyAceEditor, to verify source hashes')
    parser.add_argument('--server-reference-root',type=Path,help='Optional checkout of pinned Source-Server, to verify source hashes')
    args = parser.parse_args(); root = args.root.resolve()
    output=root/"serv/verification/geometry-part2.json"
    previous = json.loads(output.read_text()) if output.exists() else {}
    report = {"schema": 1, "scope": "all supplied client map folders and server HMAP/WMAP files", "runtime_verified": False,
              "terrain_policy": "Audit metre heights and compare original normalized samples at documented /800 hypothesis. No normalized HMAP generated: deployed vHeightMin/vHeightMax absent.",
              "water_policy": "Candidates use only complete ECWLD->ECBSD->BSDATA references. Server stores full rectangles, not client visibility masks. Empty pieces come only from an explicitly parsed scene with zero water references for that piece.",
              "maps": []}
    report['contract_sources']=[]
    for kind,path,digest in CONTRACTS:
        repository,revision=CONTRACT_REPOS[kind]
        refroot=args.client_reference_root if kind=='client' else args.server_reference_root
        if refroot is not None:
            need(sha((refroot/path).read_bytes())==digest,f'reference source hash mismatch: {repository}/{path}')
        report['contract_sources'].append({'repository':repository,'revision':revision,'path':path,'sha256':digest,'verified_in_this_run':refroot is not None})
    report['server_geometry_inventory'] = audit_server_files(root)
    for directory in sorted((root / "client/maps").iterdir()):
        if not directory.is_dir(): continue
        name = directory.name; server = root / "serv/config" / name
        result = {"map": name, "server_present": server.is_dir(), "terrain": {"pieces": [], "errors": []}, "water": {"errors": [], "server_files": []}}
        report["maps"].append(result); terrain = result["terrain"]; water = result["water"]
        try:
            trn_path = directory / (name + ".trn2")
            t = trn(trn_path); terrain["grid"] = t; terrain["source"] = provenance(trn_path, root)
        except (OSError, Invalid) as ex:
            terrain["errors"].append(failure(ex,root));water["errors"].append("No verified TRN2 geometry for coordinate transform")
            continue
        for piece in range(1, t["rows"] * t["cols"] + 1):
            item = {"piece": piece}; terrain["pieces"].append(item)
            wanted = t['piece_names'][piece-1] + '.t2bk'
            matches = [p for p in directory.glob('*.t2bk') if p.name.lower()==wanted.lower()]
            p = matches[0] if len(matches)==1 else directory/wanted
            try:
                item["source"] = provenance(p, root)
                grid, info = piece_heights(p, t, piece);item.update(info)
                existing = server / "map" / f"{piece}.hmap"
                if existing.exists():
                    b = existing.read_bytes();item["server_source"] = provenance(existing, root)
                    need(len(b) == grid.size * 4, f"HMAP size {len(b)}, expected {grid.size*4} from client grid")
                    h = np.frombuffer(b, dtype="<f4").reshape(grid.shape)
                    need(bool(np.isfinite(h).all()), "HMAP has nonfinite normalized samples")
                    delta = np.abs(grid.astype(np.float64) - h.astype(np.float64)*800)
                    item["server_normalized_min_max"] = [float(h.min()), float(h.max())]
                    item["comparison_heightmin0_heightmax800"] = {"max_delta_metres": float(delta.max()), "mean_delta_metres": float(delta.mean()), "fraction_within_1cm": float((delta <= 0.01).mean()), "configuration_confirmed": False}
                else:
                    item["missing_server_hmap"] = True
            except (OSError, Invalid, zlib.error) as ex:
                item["error"] = failure(ex,root); terrain["errors"].append({"piece": piece, "error": failure(ex,root)})
        actual = {p.name for p in directory.glob("*.t2bk")}
        expected = {(p+'.t2bk').lower() for p in t['piece_names']}
        terrain["unreferenced_t2bk"] = sorted(p for p in actual if p.lower() not in expected)
        terrain["extra_server_hmap"] = sorted(p.name for p in (server/"map").glob("*.hmap") if p.stem not in {str(x) for x in range(1,t["rows"]*t["cols"]+1)})
        try:
            areas, errors, ecw, sources = read_client_water(directory, t, root)
            water.update(scene=ecw, areas=areas, sources=sources);water["errors"].extend(errors)
        except (OSError, Invalid) as ex:
            water["errors"].append(failure(ex,root));areas=[]
        config = server/"watermap/watermap.conf"
        if config.exists():
            water["server_config_source"] = provenance(config,root)
            matches = dict(re.findall(r"(Map Width|Map Length|Submap Width|Submap Length)\s*=\s*([-+0-9.eE]+)",config.read_text()))
            water["server_config"] = matches
        changed = False; invalid_server = False; substantive = False
        candidate_bodies = {}
        pm = t["cpp"]*t["cell"]
        for piece in range(1,t["rows"]*t["cols"]+1):
            rects=[a["server_rectangle"] for a in areas if a["subterrain"]==piece-1]
            candidate=struct.pack("<Iffi",0xCC000001,pm,pm,len(rects))+b"".join(struct.pack("<5f",*r) for r in rects)
            need(parse_wmap(candidate)==(pm,pm,rects), "water candidate serialization mismatch")
            candidate_bodies[f"{piece}.wmap"]=candidate
            old=server/"watermap"/f"{piece}.wmap";entry={"piece":piece,"client_rectangles":len(rects)}
            water["server_files"].append(entry)
            if old.exists():
                entry["source"]=provenance(old,root)
                try:
                    w,l,r=parse_wmap(old.read_bytes());entry.update(dimensions=[w,l],rectangles=len(r),matches_client=(w==pm and l==pm and compare_rectangles(r,rects)))
                    if not entry["matches_client"]:changed=True
                    if len(r)==len(rects):
                        entry['sorted_rectangle_max_delta_metres']=max([max(abs(x-y) for x,y in zip(a,b)) for a,b in zip(sorted(r),sorted(rects))] or [0.0])
                    if w!=pm or l!=pm or len(r)!=len(rects) or entry.get('sorted_rectangle_max_delta_metres',0)>0.001:substantive=True
                except Invalid as ex:
                    entry["error"]=str(ex);invalid_server=True;changed=True;substantive=True
            else:
                entry["missing"]=True;changed=True;substantive=True
        water["differs_from_original_server"] = changed
        water['has_difference_above_1mm_or_missing_or_count_change']=substantive
        water["original_server_has_invalid_wmap"] = invalid_server
        water['unreferenced_server_wmap'] = sorted(p.name for p in (server/'watermap').glob('*.wmap') if p.stem not in {str(x) for x in range(1,t['rows']*t['cols']+1)})
        water['overlap_priority_unresolved']=overlap_priority(areas)
        if water["errors"]:
            water["candidate_status"]="blocked_client_water_errors"
        elif water['overlap_priority_unresolved']:
            water['candidate_status']='blocked_overlapping_height_priority'
        elif changed:
            water["candidate_status"]="source_derived_not_runtime_verified"
            dest=root/"serv/candidates/geometry"/name/"watermap"
            candidate_bodies["watermap.conf"]=(f"Map Width = {t['cols']}\nMap Length = {t['rows']}\nSubmap Width = {pm:.1f}\nSubmap Length = {pm:.1f}\n").encode()
            water["candidate_files"]=[]
            if args.emit_candidates:
                dest.mkdir(parents=True,exist_ok=True)
            for filename,body in candidate_bodies.items():
                target=dest/filename
                if args.emit_candidates:
                    target.write_bytes(body)
                if target.exists() and target.read_bytes()==body:
                    water["candidate_files"].append(provenance(target,root))
        else:
            water["candidate_status"]="original_server_already_matches_client"
    if args.emit_candidates:
        retained={f['path'] for m in report['maps'] for f in m['water'].get('candidate_files',[])}
        for m in previous.get('maps',[]):
            for f in m['water'].get('candidate_files',[]):
                path=root/f['path']
                if f['path'] not in retained and path.exists():
                    need(path.resolve().is_relative_to((root/'serv/candidates/geometry').resolve()),'unsafe prior candidate path')
                    need(sha(path.read_bytes())==f['sha256'],'prior candidate was independently modified; refusing removal')
                    path.unlink()
    report["summary"]={"client_folders":len(report["maps"]),"server_folders":sum(m["server_present"] for m in report["maps"]),"terrain_maps_without_parse_errors":sum(not m["terrain"]["errors"] for m in report["maps"]),"water_maps_with_candidate_differences":sum(m["water"].get("candidate_status")=="source_derived_not_runtime_verified" for m in report["maps"]),"water_maps_blocked_client_data":sum(bool(m["water"]["errors"]) for m in report["maps"]),"water_maps_blocked_overlap_priority":sum(bool(m['water'].get('overlap_priority_unresolved')) for m in report['maps']),"hmap_candidates":0,"candidates_emitted":args.emit_candidates,'server_geometry_files':len(report['server_geometry_inventory'])}
    output.parent.mkdir(parents=True,exist_ok=True)
    output.write_text(json.dumps(report,indent=2,ensure_ascii=False,allow_nan=False)+"\n")
    print(json.dumps(report["summary"],ensure_ascii=False))


if __name__ == "__main__":
    main()
