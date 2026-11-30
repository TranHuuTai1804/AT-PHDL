"""PHẦN LÀM BÀI CỦA NHÓM (Hệ thống tập tin: FAT32).

Quy tắc:
  * Tự giải mã mọi cấu trúc từ byte (dùng binio.AnhDia). Cấm thư viện phân tích hệ thống tập tin
    (pytsk3, dfvfs, pyfatfs, libntfs, libext2fs...) và cấm gọi công cụ ngoài (subprocess, os.system).
  * Không cố định offset / số cluster / giá trị của ảnh nhóm: chương trình sẽ chạy trên ảnh ẩn.
  * Không ghi lên ảnh đầu vào; muốn sửa thì img.sao_chep(...).
  * Ghi nhật ký mọi bước quan trọng: self.log.buoc(...), self.log.quyet_dinh(...).
  * Tách lõi dùng chung trong fat32.py (Thành viên A).
"""
from case2 import phuc_hoi_case2
from fat32 import doc_bpb, doc_fat, duyet_cay


class BaiLam:
    def __init__(self, log):
        self.log = log

    # ------------------------------------------------------------------ --info (Thành viên A)
    def info(self, img):
        """Đọc ảnh FAT32 nguyên vẹn, ghi nhật ký từng bước và trả về thông tin volume + danh sách tập tin."""
        ts = doc_bpb(img, self.log)
        fat = doc_fat(img, ts, k=0, log=self.log)
        danh_sach_tap_tin = duyet_cay(img, ts, fat, log=self.log)

        self.log.quyet_dinh(
            f"Hoàn tất đọc thông tin volume FAT32: cluster_size={ts.cluster_size}, tìm thấy {len(danh_sach_tap_tin)} tập tin",
            cluster_size=ts.cluster_size,
            so_tap_tin=len(danh_sach_tap_tin),
        )

        return {
            "fs": "fat32",
            "bytes_per_sector": ts.bps,
            "sectors_per_cluster": ts.sc,
            "cluster_size": ts.cluster_size,
            "reserved_sectors": ts.sb,
            "fat_count": ts.nf,
            "fat_size_sectors": ts.sf,
            "total_sectors": ts.tot_sec,
            "total_clusters": ts.so_cluster,
            "root_cluster": ts.root_clus,
            "fat_offset": ts.off_fat(0),
            "data_offset": ts.data_offset,
            "files": [
                {"path": duong_dan, "size": entry.kich_thuoc}
                for duong_dan, entry in danh_sach_tap_tin
            ],
        }

    # ------------------------------------------------------------- tình huống (B, C, D)
    def case1(self, img, out):
        """Tình huống 1 (Thành viên B) — sai tham số boot sector (SC, SB, SF).
        Suy ra giá trị đúng, tạo ThamSo rồi gọi trich_xuat_tat_ca(img, ts, fat, out, self.log).
        Cài đặt chi tiết trong case1.py."""
        from case1 import phuc_hoi_case1
        phuc_hoi_case1(img, out, self.log)

    def case2(self, img, out):
        """Tình huống 2 (Thành viên C) — sai directory entry.
        Tìm chuỗi mồ côi trong bảng FAT, ghép đúng tên với dữ liệu và lưu các tập tin."""
        return phuc_hoi_case2(img, out, self.log)

    def case3(self, img, out):
        """Tình huống 3 (Thành viên D) — sai chuỗi vị trí.
        Ghép mảnh tập tin JPEG theo nội dung và lưu tập tin mục tiêu."""
        from case3 import phuc_hoi_case3
        return phuc_hoi_case3(img, out, self.log)

    # --------------------------------------------------------------- cộng điểm (không đăng ký)
    def case_ext(self, img, out):
        """Tình huống mở rộng nhóm đã chọn (khai trong nhom.json)."""
        raise NotImplementedError("case_ext")

    def repair(self, img, case, anh_moi):
        """--repair: sửa trên BẢN SAO và ghi ra anh_moi."""
        raise NotImplementedError("repair")

    def corrupt(self, img, dac_ta, anh_hong):
        """--corrupt: từ ảnh sạch, tạo ảnh hỏng theo đặc tả JSON của nhóm."""
        raise NotImplementedError("corrupt")
