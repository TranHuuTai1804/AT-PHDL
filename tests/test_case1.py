"""Kiểm thử tích hợp TH1 (Thành viên B) bằng volume FAT32 sinh tại chỗ, không dùng ảnh/đáp án của giảng viên.

Mỗi ảnh có bố cục FAT32 đầy đủ (Boot Sector + bản sao sector 6, FSInfo + bản sao sector 7, hai bảng FAT,
thư mục gốc có nhãn volume và DATA, thư mục DATA có '.'/'..'), rồi ba trường SC (0x0D), SB (0x0E),
SF (0x24) bị ghi giá trị sai ở cả sector 0 lẫn sector 6 như đề mô tả.

Chạy: python -m unittest discover -s tests -v
"""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import random
import struct
import tempfile
import unittest

from bai_lam import BaiLam
from binio import AnhDia
from tienich import NhatKy, ThuMucKetQua

BPS = 512
EOC = 0x0FFFFFFF


def _entry(name11, attr, cluster, size=0):
    raw = bytearray(32)
    raw[0:11] = name11
    raw[11] = attr
    struct.pack_into('<H', raw, 0x14, cluster >> 16)
    struct.pack_into('<H', raw, 0x1A, cluster & 0xFFFF)
    struct.pack_into('<I', raw, 0x1C, size)
    return bytes(raw)


def _ten83(ten):
    goc, _, duoi = ten.partition('.')
    return goc.encode().ljust(8, b' ') + duoi.encode().ljust(3, b' ')


def _payload(rng, duoi, size):
    if duoi == 'TXT':
        dong = b'Bao cao do an phuc hoi du lieu FAT32.\r\n'
        return (dong * (size // len(dong) + 1))[:size]
    dau = {'JPG': b'\xff\xd8\xff\xe0\x00\x10JFIF\x00', 'PNG': b'\x89PNG\r\n\x1a\n',
           'PDF': b'%PDF-1.4\n', 'BIN': b''}[duoi]
    duoi_b = {'JPG': b'\xff\xd9', 'PDF': b'%%EOF\n'}.get(duoi, b'')
    than = bytes(rng.randrange(256) for _ in range(size - len(dau) - len(duoi_b)))
    return dau + than + duoi_b


TAP_TIN = [('A12.JPG', 9000), ('B34.PNG', 20000), ('C56.PDF', 6000), ('D78.TXT', 300), ('E90.JPG', 15000)]


def tao_anh(folder, sc, sb, sai, so_cluster=400, tap_tin=TAP_TIN, fsinfo_trong=None,
            chu_ky_gia=False, phan_manh=False, seed=1):
    """Sinh volume FAT32, trả về (đường dẫn ảnh, {đường dẫn: nội dung}).

    sai = (SC_ghi, SB_ghi, SF_ghi) ghi vào sector 0 và sector 6.
    fsinfo_trong: None = số trống đúng; số khác = ghi đè giá trị đó (vd. 0xFFFFFFFF).
    chu_ky_gia: chèn chữ ký F8 FF FF 0F FF FF FF 0F vào đầu sector SB + 5 của cả hai bảng FAT.
    phan_manh: tập tin thứ hai bị tách làm hai run (có khe 3 cluster).
    """
    rng = random.Random(seed)
    nf, n = 2, so_cluster
    sf = -(-((n + 2) * 4) // BPS)
    ss = sb + nf * sf
    tot = ss + n * sc + (sc - 1)          # để dư vài sector như mkfs.fat
    cs = BPS * sc
    anh = bytearray(tot * BPS)
    fat = [0] * (n + 2)
    fat[0], fat[1] = 0x0FFFFFF8, EOC
    fat[2] = fat[3] = EOC                 # gốc = 2, DATA = 3, mỗi thư mục 1 cluster

    def off(c):
        return (ss + (c - 2) * sc) * BPS

    ke_tiep = 4
    dir_data = bytearray()
    dir_data += _entry(b'.          ', 0x10, 3)
    dir_data += _entry(b'..         ', 0x10, 0)
    muon = {}
    for i, (ten, size) in enumerate(tap_tin):
        data = _payload(rng, ten.rsplit('.', 1)[1], size)
        can = max(1, -(-size // cs))
        if phan_manh and i == 1 and can > 1:
            cac = list(range(ke_tiep, ke_tiep + can // 2)) + \
                list(range(ke_tiep + can // 2 + 3, ke_tiep + can + 3))
            ke_tiep += can + 3
        else:
            cac = list(range(ke_tiep, ke_tiep + can))
            ke_tiep += can
        for j, c in enumerate(cac):
            fat[c] = cac[j + 1] if j + 1 < len(cac) else EOC
            manh = data[j * cs:(j + 1) * cs]
            anh[off(c):off(c) + len(manh)] = manh
        dir_data += _entry(_ten83(ten), 0x20, cac[0], size)
        muon['DATA/' + ten] = data
    assert ke_tiep <= n + 2, 'số cluster quá nhỏ cho bộ tập tin'
    anh[off(3):off(3) + len(dir_data)] = dir_data
    goc = _entry(b'LAB_FAT32  ', 0x08, 0) + _entry(b'DATA       ', 0x10, 3)
    anh[off(2):off(2) + len(goc)] = goc

    bang = struct.pack('<%dI' % len(fat), *fat)
    for k in range(nf):
        o = (sb + k * sf) * BPS
        anh[o:o + len(bang)] = bang
        if chu_ky_gia:
            g = (sb + k * sf + 5) * BPS
            anh[g:g + 8] = struct.pack('<II', 0x0FFFFFF8, EOC)

    boot = bytearray(BPS)
    boot[0:3], boot[3:11] = b'\xeb\x58\x90', b'mkfs.fat'
    struct.pack_into('<HBHBHHBHHHII', boot, 0x0B, BPS, sc, sb, nf, 0, 0, 0xF8, 0, 32, 64, 0, tot)
    struct.pack_into('<IHHIHH', boot, 0x24, sf, 0, 0, 2, 1, 6)
    boot[0x52:0x5A] = b'FAT32   '
    boot[0x1FE:0x200] = b'\x55\xaa'
    trong = sum(1 for v in fat[2:] if v == 0) if fsinfo_trong is None else fsinfo_trong
    fsi = bytearray(BPS)
    struct.pack_into('<I', fsi, 0, 0x41615252)
    struct.pack_into('<III', fsi, 0x1E4, 0x61417272, trong, ke_tiep - 1)
    struct.pack_into('<I', fsi, 0x1FC, 0xAA550000)
    for s, buf in ((0, boot), (6, boot), (1, fsi), (7, fsi)):
        anh[s * BPS:(s + 1) * BPS] = buf

    sc_sai, sb_sai, sf_sai = sai               # làm hỏng cả bản chính lẫn bản sao
    for s in (0, 6):
        anh[s * BPS + 0x0D] = sc_sai
        struct.pack_into('<H', anh, s * BPS + 0x0E, sb_sai)
        struct.pack_into('<I', anh, s * BPS + 0x24, sf_sai)

    duong_dan = Path(folder) / f'th1_sc{sc}_sb{sb}.img'
    duong_dan.write_bytes(bytes(anh))
    return duong_dan, muon, (sc, sb, sf)


class Case1Tests(unittest.TestCase):
    def chay(self, tmp, anh):
        dest, log_path = Path(tmp) / 'out', Path(tmp) / 'log.jsonl'
        truoc = hashlib.sha256(anh.read_bytes()).hexdigest()
        with contextlib.redirect_stderr(io.StringIO()):
            log = NhatKy(str(log_path))
            try:
                with AnhDia(str(anh)) as img:
                    out = ThuMucKetQua(str(dest))
                    BaiLam(log).case1(img, out)
                    out.ket_thuc()
            finally:
                log.tep.close()
        self.assertEqual(truoc, hashlib.sha256(anh.read_bytes()).hexdigest(), 'ảnh đầu vào bị thay đổi')
        nhan = {p.relative_to(dest).as_posix(): p.read_bytes()
                for p in dest.rglob('*') if p.is_file() and p.name != 'SHA256SUMS'}
        logs = [json.loads(s) for s in log_path.read_text(encoding='utf-8').splitlines()]
        return nhan, logs

    @staticmethod
    def gia_tri_dung(logs):
        return {r['offset']: r['gia_tri_dung'] for r in logs
                if r['loai'] == 'quyet_dinh' and 'gia_tri_dung' in r}

    def kiem_day_du(self, sc, sb, sai, **kw):
        with tempfile.TemporaryDirectory() as tmp:
            anh, muon, (sc_dung, sb_dung, sf_dung) = tao_anh(tmp, sc, sb, sai, **kw)
            nhan, logs = self.chay(tmp, anh)
            self.assertEqual(muon, nhan)
            self.assertEqual({'0xd': sc_dung, '0xe': sb_dung, '0x24': sf_dung}, self.gia_tri_dung(logs))
            return logs

    def test_nhieu_hinh_hoc_va_gia_tri_sai(self):
        # (SC thật, SB thật, (SC ghi, SB ghi, SF ghi)); không bộ nào trùng bộ mẫu/ảnh nhóm
        for sc, sb, sai in [(1, 32, (8, 40, 999)), (2, 38, (1, 6, 4000)), (4, 32, (64, 1, 99999)),
                            (8, 32, (16, 40, 1037)), (16, 12, (2, 128, 8)), (32, 64, (4, 32, 1))]:
            with self.subTest(sc=sc, sb=sb, sai=sai):
                logs = self.kiem_day_du(sc, sb, sai)
                chan_doan = [r for r in logs if r['loai'] == 'quyet_dinh' and r['msg'].startswith('Chẩn đoán')]
                self.assertTrue(chan_doan and chan_doan[0]['phep_kiem_that_bai'], 'thiếu bằng chứng chẩn đoán')
                fsinfo = [r for r in logs if r['msg'].startswith('Kiểm chứng (b)')]
                self.assertEqual([sc], fsinfo[0]['gia_tri']['SC_thoa_n=F+U'])
                ky = [r for r in logs if r['msg'] == 'Kiểm chứng (d) chữ ký đầu tập tin'][0]
                self.assertEqual((5, 0), (ky['khop'], ky['sai']))

    def test_chu_ky_fat_gia_ben_trong_bang_bi_loai(self):
        logs = self.kiem_day_du(8, 32, (2, 37, 5), so_cluster=2000, chu_ky_gia=True)
        quet = [r for r in logs if r['msg'].startswith('Quét các sector')][0]
        self.assertIn(37, quet['gia_tri']['sector'])          # SB + 5 có chữ ký giả nhưng bị loại

    def test_tap_tin_phan_manh(self):
        self.kiem_day_du(4, 32, (1, 16, 64), phan_manh=True)

    def test_fsinfo_khong_biet_van_phuc_hoi(self):
        logs = self.kiem_day_du(8, 32, (16, 40, 1037), fsinfo_trong=0xFFFFFFFF)
        self.assertTrue(any('0xFFFFFFFF' in r['msg'] and r['msg'].startswith('Kiểm chứng (b)') for r in logs))

    def test_fsinfo_cu_chi_canh_bao(self):
        logs = self.kiem_day_du(8, 32, (16, 40, 1037), fsinfo_trong=12345)
        self.assertTrue(any(r['loai'] == 'canh_bao' and r['msg'].startswith('Kiểm chứng (b)') for r in logs))

    def test_chu_ky_tap_tin_sai_chi_canh_bao_va_khong_xet_duoi_la(self):
        bo = [('A12.JPG', 9000), ('B34.JPG', 7000), ('C56.BIN', 5000)]
        with tempfile.TemporaryDirectory() as tmp:
            anh, muon, _ = tao_anh(tmp, 4, 32, (8, 40, 3), tap_tin=bo)
            p = anh.read_bytes()
            # ghi đè chữ ký JPEG của B34.JPG (dữ liệu tập tin, không phải siêu dữ liệu TH1)
            sf = -(-((400 + 2) * 4) // BPS)
            nhan_sai = None                                      # cluster đầu của JPEG thứ hai
            for c in range(4, 40):
                oc = (32 + 2 * sf + (c - 2) * 4) * BPS
                if p[oc:oc + 3] == b'\xff\xd8\xff' and c != 4:
                    nhan_sai = oc
                    break
            self.assertIsNotNone(nhan_sai)
            p = bytearray(p)
            p[nhan_sai:nhan_sai + 3] = b'XYZ'
            anh.write_bytes(bytes(p))
            muon['DATA/B34.JPG'] = b'XYZ' + muon['DATA/B34.JPG'][3:]
            nhan, logs = self.chay(tmp, anh)
            self.assertEqual(muon, nhan)                         # vẫn trích xuất đủ
            ky = [r for r in logs if r['msg'] == 'Kiểm chứng (d) chữ ký đầu tập tin'][0]
            self.assertEqual((1, 1, 1), (ky['khop'], ky['sai'], ky['khong_xet']))


if __name__ == '__main__':
    unittest.main()
