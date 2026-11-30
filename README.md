# Đồ án phục hồi dữ liệu trên FAT32 — Nhóm 12345

Chương trình phục hồi dữ liệu từ ba ảnh volume FAT32 bị hỏng logic, viết trên khung chương trình do giảng viên cấp. Khung đảm nhiệm giao diện dòng lệnh, đọc byte, ghi nhật ký, lưu kết quả và tự kiểm tra. Phần giải mã FAT32 và phục hồi do nhóm thực hiện.

## Yêu cầu

- Python 3.9 trở lên, chỉ dùng thư viện chuẩn; không cần cài thêm gói nào.
- Không dùng thư viện phân tích hệ thống tập tin (pytsk3, dfvfs, pyfatfs…) và không gọi công cụ ngoài (`subprocess`, `os.system`).
- Chương trình chỉ đọc ảnh đầu vào, không ghi lên ảnh.

## Cấu trúc mã nguồn và phân công

| Tệp | Nội dung | Người viết |
| --- | --- | --- |
| `fat32.py` | Lõi giải mã FAT32 dùng chung: BPB, bảng FAT, chuỗi cluster, thư mục (LFN/8.3), trích xuất | A — Cao Nguyễn Phúc Đạt (23120029) |
| `case1.py` | TH1: suy ra SC, SB, SF từ chữ ký FAT, so khớp hai bảng FAT, entry `.`/`..` và độ dài chuỗi | B — Trần Đăng Khoa (21120089) |
| `case2.py` | TH2: tìm chuỗi mồ côi, ghép tên với dữ liệu cho entry mất cluster đầu | C — Trần Hữu Tài (22120318) |
| `case3.py`, `jpeg.py` | TH3: ghép hai mảnh JPEG, kiểm chứng bằng giải mã entropy JPEG baseline | D — Phạm Tài Phúc (22120279) |
| `bai_lam.py` | Lớp `BaiLam`: `info()` (A), `case1()` (B), `case2()` (C), `case3()` (D) | Cả nhóm |
| `tests/` | Kiểm thử đơn vị: `test_case1.py` (B, 6 bài), `test_case2.py` (C, 11 bài), `test_case3.py` (D, 8 bài) | B, C, D |
| `nhom.json` | Mã nhóm, hệ thống tập tin, thành viên | Cả nhóm |
| `recover.py`, `binio.py`, `tienich.py`, `selftest.py` | Khung chương trình, giữ nguyên | Giảng viên |

Nhóm không đăng ký phần cộng điểm (`nhom.json`: `"repair": []`, `"mo_rong": null`); các hàm `case_ext`, `repair`, `corrupt` giữ nguyên như khung.

## Cách chạy

```
python recover.py --image <ảnh> --info [--json]
python recover.py --image <ảnh> --case {1,2,3} --out <thư mục> [--log <tệp .jsonl>]
python -m unittest discover -s tests -v
python selftest.py --mau <thư mục mau/fat32>
```

Trên Windows nên đặt `PYTHONUTF8=1` (PowerShell: `$env:PYTHONUTF8 = '1'`) để nhật ký tiếng Việt hiển thị đúng. Thư mục cho `selftest.py` cần chứa `clean.img`, `case1–3.img` và các tệp đáp án `clean.json`, `case1–3.json`.

Kết quả nộp kèm được tạo bằng chính chương trình trên ba ảnh nhóm:

```
python recover.py --image 12345/fat32/case1.img --case 1 --out recovered/case1 --log logs/case1.log.jsonl
python recover.py --image 12345/fat32/case2.img --case 2 --out recovered/case2 --log logs/case2.log.jsonl
python recover.py --image 12345/fat32/case3.img --case 3 --out recovered/case3 --log logs/case3.log.jsonl
```

Nhật ký được mở ở chế độ ghi nối; cần xóa tệp nhật ký cũ trước khi chạy lại để số dòng khớp với báo cáo.

## Kết quả

Bộ mẫu của giảng viên (`selftest.py`): `--info` đúng 5/5 tập tin; TH1 5/5, TH2 3/3, TH3 1/1, đúng cả nội dung (SHA-256) và đường dẫn.

| Tình huống | Ảnh nhóm 12345 | Thời gian |
| --- | --- | --- |
| TH1 | SC 16 → 8, SB 40 → 32, SF 1037 → 1024; trích xuất 5/5 tập tin | khoảng 1–7 giây |
| TH2 | Ghép lại cluster đầu cho `G81.JPG` (4), `U08.PNG` (19), `Z83.TXT` (114) | < 1 giây |
| TH3 | `DATA/T01.JPG`: runs `[[168, 65], [254, 35]]`, giải mã JPEG thành công | khoảng 75–160 giây |

Gói ảnh nhóm không kèm hash gốc, nên kết quả trên ảnh nhóm được kiểm chứng bằng định dạng tập tin, FSInfo (TH1) và giải mã entropy JPEG (TH3), chưa đối chiếu được SHA-256 với bản gốc. Chạy lại chương trình cho kết quả giống hệt từng byte với `recovered/`.

## Tài liệu

- Báo cáo theo chương (bản nguồn): `docs/BaoCao_ThanhVienA_CauTrucFAT32.md`, `docs/BaoCao_ThanhVienB_TH1.md`, `docs/BaoCao_ThanhVienC_TH2.md`, `docs/BaoCao_ThanhVienD_TH3.md`; hình và bản chữ của các hexdump TH3 trong `docs/hex_th3/`. Bản nộp (PDF) được biên tập trên Claude Docs từ các chương này.
- Nhật ký đối chiếu với báo cáo: `logs/info_clean.log.jsonl` (`--info` trên `mau/fat32/clean.img`) và `logs/case1–3.log.jsonl`.
