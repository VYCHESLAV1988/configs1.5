"""Focused malformed-data and original-source regression checks."""
from pathlib import Path
import struct
import tempfile
import unittest

import audit_geometry as g

ROOT = Path(__file__).resolve().parents[2]


class GeometryAuditTests(unittest.TestCase):
    def test_wmap_rejects_nonfinite_height_and_reports_field_offset(self):
        data = struct.pack('<Iffi5f',0xCC000001,1024,1024,1,0,0,16,16,float('nan'))
        with self.assertRaisesRegex(g.Invalid,'offset 32'):
            g.parse_wmap(data)

    def test_wmap_rejects_extra_payload_not_silently_accept(self):
        data=struct.pack('<Iffi',0xCC000001,1024,1024,0)+b'extra'
        with self.assertRaisesRegex(g.Invalid,'length/count mismatch'):
            g.parse_wmap(data)

    def test_water_ref_to_nonwater_is_rejected_not_skipped(self):
        data=b'\0'*12+struct.pack('<I',0xf0)+b'\0'*60
        with self.assertRaisesRegex(g.Invalid,'0x000000f0 at offset 12'):
            g.water_entry(data,12,len(data))

    def test_incomplete_water_mask_is_rejected(self):
        data=b'\0'*12+struct.pack('<IIIffii4fB',0x10003000,1,0,160,3,32,32,32,0,160,0,0)
        with self.assertRaisesRegex(g.Invalid,'mask exceeds entry'):
            g.water_entry(data,12,len(data))

    def test_different_height_overlap_includes_touching_boundary(self):
        a={'id':1,'subterrain':0,'server_rectangle':[0,0,16,16,100]}
        b={'id':2,'subterrain':0,'server_rectangle':[32,0,16,16,200]}
        self.assertEqual(g.overlap_priority([a,b])[0]['ids'],[1,2])
        b['server_rectangle'][4]=100
        self.assertEqual(g.overlap_priority([a,b]),[])

    def test_login_uses_actual_trn_piece_reference(self):
        directory=ROOT/'client/maps/login'
        t=g.trn(directory/'login.trn2')
        self.assertEqual(t['piece_names'],['Q18_1'])
        heights,info=g.piece_heights(directory/'q18_1.t2bk',t,1)
        self.assertEqual(heights.shape,(513,513))
        self.assertEqual(info['block_seam_max_delta_metres'],0)

    def test_truncated_bkbt_payload_is_rejected(self):
        directory=ROOT/'client/maps/a01';t=g.trn(directory/'a01.trn2')
        with tempfile.TemporaryDirectory() as temp:
            path=Path(temp)/'bad.t2bk';path.write_bytes((directory/'a01_1.t2bk').read_bytes()[:1100])
            with self.assertRaisesRegex(g.Invalid,'sizes exceed file'):
                g.piece_heights(path,t,1)

    def test_a33_bad_reference_retains_exact_chain(self):
        directory=ROOT/'client/maps/a33';t=g.trn(directory/'a33.trn2')
        areas,errors,scene,sources=g.read_client_water(directory,t,ROOT)
        self.assertEqual(len(areas),5)
        self.assertEqual(len(errors),1)
        bad=errors[0]
        self.assertEqual((bad['id'],bad['bsd_offset'],bad['subterrain'],bad['entry_index'],bad['entry_offset']),(1388,60209,2,58,95361))
        self.assertIn('0x000000f0',bad['error'])

    def test_a25_water_is_sourced_at_160_not_old_server_306(self):
        directory=ROOT/'client/maps/a25';t=g.trn(directory/'a25.trn2')
        areas,errors,scene,sources=g.read_client_water(directory,t,ROOT)
        self.assertEqual(errors,[])
        self.assertEqual(len(areas),8)
        self.assertEqual({a['height'] for a in areas},{160.0})
        _,_,old=g.parse_wmap((ROOT/'serv/config/a25/watermap/1.wmap').read_bytes())
        self.assertEqual(len(old),2)
        self.assertTrue(all(r[4]>306 for r in old))


if __name__=='__main__':
    unittest.main()
