# Chương Cấu trúc Hệ thống Tập tin FAT32 và Cơ chế Giải mã Lõi (`--info`)

**Phụ trách:** Thành viên A — Cao Nguyễn Phúc Đạt (23120029).  
**Mã nguồn:** `fat32.py` (lõi giải mã dùng chung cho toàn nhóm) và `BaiLam.info()` trong `bai_lam.py`.  
**Nguồn minh chứng:** Do gói ảnh nhóm `12345.rar` chỉ gồm ba ảnh đã làm hỏng (`case1.img`, `case2.img`, `case3.img`) và không chứa ảnh sạch nguyên vẹn, các minh chứng giải mã cấu trúc chuẩn và nhật ký `--info` (`[L1]–[L21]`) dưới đây được thực hiện trên ảnh sạch chuẩn `mau/fat32/clean.img` do giảng viên cấp. Toàn bộ thông số nền của volume (`BytsPerSec = 512`, `SC = 8`, `SB = 32`, `NF = 2`, `SF = 1024`, `SV = 1048572`, `FAT0 = 0x4000`, `DataOffset = 0x104000`) trên `clean.img` trùng khớp hoàn toàn với thông số gốc của bộ ảnh nhóm `12345`.

---

## 1. Bố cục không gian Volume FAT32 và Hệ công thức ánh xạ địa chỉ

Một volume FAT32 (bắt đầu tại `base_offset = 0` đối với ảnh volume) gồm **3 vùng liên tiếp** theo chiều tăng địa chỉ:

```mermaid
flowchart LR
    subgraph V1["1. Vùng Dự trữ (Reserved Region)"]
        direction TB
        R0["Sector 0: Boot Sector (BPB)"]
        R1["Sector 1: FSInfo"]
        R6["Sector 6: Backup Boot Sector"]
    end
    subgraph V2["2. Vùng Bảng FAT (FAT Region)"]
        direction TB
        F0["FAT 0 (SF sector)"]
        F1["FAT 1 (SF sector - bản sao)"]
    end
    subgraph V3["3. Vùng Dữ liệu (Data Region)"]
        direction TB
        C2["Cluster 2: Thư mục gốc (RDET)"]
        C3["Cluster 3: Thư mục con DATA (SDET)"]
        CN["Cluster 4 .. MaxCluster: Dữ liệu tập tin"]
    end
    V1 -->|"SB sector"| V2 -->|"NF × SF sector"| V3
```

Từ các tham số đọc tại Boot Sector — gồm số byte mỗi sector ($\text{BytsPerSec}$), số sector mỗi cluster ($SC$), số sector vùng dự trữ ($SB$), số bảng FAT ($NF$), kích thước một bảng FAT ($SF$ sector) và tổng số sector của volume ($SV$) — mọi thao tác định vị trong `ThamSo` đều tính động theo hệ công thức:

$$\text{ClusterSize} = \text{BytsPerSec} \times SC \quad \text{(byte)}$$

$$\text{Offset}(\text{FAT}_k) = \text{base\_offset} + (SB + k \cdot SF) \times \text{BytsPerSec} \quad (0 \le k < NF)$$

$$\text{FirstDataSector} = SB + NF \cdot SF, \qquad \text{DataOffset} = \text{base\_offset} + \text{FirstDataSector} \times \text{BytsPerSec}$$

$$\text{Offset}(\text{Cluster } N) = \text{DataOffset} + (N - 2) \cdot \text{ClusterSize} \quad (N \ge 2)$$

$$\text{TotalClusters} = \left\lfloor \frac{SV - \text{FirstDataSector}}{SC} \right\rfloor, \qquad \text{MaxCluster} = \text{TotalClusters} + 1$$

> [!IMPORTANT]
> **Cơ sở lý thuyết đánh số từ Cluster 2 và ràng buộc kích thước bảng FAT:**
> Hai mục đầu bảng FAT (`FAT[0]` và `FAT[1]`) được dành riêng cho siêu dữ liệu hệ thống, nên cụm dữ liệu đầu tiên tại `DataOffset` luôn mang chỉ số **Cluster 2**. Miền chỉ số cluster hợp lệ là $[2, \text{MaxCluster}]$, kéo theo điều kiện bắt buộc để bảng FAT đủ chứa mọi cluster của volume:
> $$\frac{SF \times \text{BytsPerSec}}{4} \ge \text{TotalClusters} + 2$$

**Phép tính cụ thể trên `clean.img` (đối chiếu dòng nhật ký `[L11]`):**
- $\text{BytsPerSec} = 512$, $SC = 8 \implies \text{ClusterSize} = 512 \times 8 = 4\,096\text{ B}$ (`0x1000`).
- $SB = 32$, $NF = 2$, $SF = 1\,024$, $SV = 1\,048\,572$:
  - $\text{Offset}(\text{FAT}_0) = 32 \times 512 = 16\,384\text{ B}$ (`0x00004000`).
  - $\text{Offset}(\text{FAT}_1) = (32 + 1\,024) \times 512 = 540\,672\text{ B}$ (`0x00084000`).
  - $\text{FirstDataSector} = 32 + 2 \times 1\,024 = 2\,080 \implies \text{DataOffset} = 2\,080 \times 512 = 1\,064\,960\text{ B}$ (`0x00104000`).
  - $\text{TotalClusters} = \lfloor (1\,048\,572 - 2\,080) / 8 \rfloor = 130\,811 \implies \text{MaxCluster} = 130\,812$.

---

## 2. Cấu trúc Boot Sector (BPB) và FSInfo (Chỉ các trường thực sự sử dụng)

Chương trình chỉ giải mã đúng **12 trường trong Boot Sector** và **4 trường trong FSInfo** thực sự được đọc bởi lõi `fat32.py` và các module `case1..3`. Mọi trường số nguyên nhiều byte đều theo chuẩn **Little-Endian (LE)**.

### Bảng 1.1 — Các trường Boot Sector / BPB thực sự sử dụng (Sector 0, bản sao tại `BPB_BkBootSec`)

| Offset | Độ dài | Kiểu | Tên trường (Microsoft / Ký hiệu) | Cơ sở lý thuyết & thao tác sử dụng trong chương trình |
| :--- | :---: | :---: | :--- | :--- |
| `0x0B` | 2 B | `u16` | `BPB_BytsPerSec` | Số byte/sector; kiểm tra lũy thừa của 2 bằng `(bps & (bps - 1)) == 0`. Đơn vị quy đổi sector $\rightarrow$ byte `[L2]`. |
| `0x0D` | 1 B | `u8` | `BPB_SecPerClus` ($SC$) | Số sector/cluster; kiểm tra `(sc & (sc - 1)) == 0`. Dùng tính `ClusterSize`; **bị làm sai ở TH1** `[L3]`. |
| `0x0E` | 2 B | `u16` | `BPB_RsvdSecCnt` ($SB$) | Số sector vùng Reserved trước `FAT0`. Dùng tính `Offset(FAT0)`; **bị làm sai ở TH1** `[L4]`. |
| `0x10` | 1 B | `u8` | `BPB_NumFATs` ($NF$) | Số lượng bảng FAT (thường bằng 2, phải $>0$). Dùng tính `FirstDataSector` và đối chiếu dư thừa `[L5]`. |
| `0x13` | 2 B | `u16` | `BPB_TotSec16` ($SV_{16}$) | Tổng số sector 16-bit (bằng `0` trên FAT32; chỉ dùng làm dự phòng trong `doc_bpb()` khi `BPB_TotSec32 == 0`). |
| `0x15` | 1 B | `u8` | `BPB_Media` | Kiểu phương tiện lưu trữ (`0xF8` cho đĩa cố định). Dùng ở `case1.py` để khớp byte thấp của `FAT[0] = 0x0FFFFF00 \| media`. |
| `0x20` | 4 B | `u32` | `BPB_TotSec32` ($SV$) | Tổng số sector 32-bit của volume. Dùng tính `TotalClusters` và cắt biên mảng FAT `[L6]`. |
| `0x24` | 4 B | `u32` | `BPB_FATSz32` ($SF$) | Kích thước một bảng FAT (sector). Dùng tính `FirstDataSector`; **bị làm sai ở TH1** `[L7]`. |
| `0x2C` | 4 B | `u32` | `BPB_RootClus` | Cluster đầu của RDET; áp mặt nạ `u32(0x2C) & 0x0FFFFFFF` bỏ 4 bit cao dự trữ. Điểm bắt đầu `duyet_cay()` `[L8]`. |
| `0x30` | 2 B | `u16` | `BPB_FSInfo` | Chỉ số sector của cấu trúc FSInfo (thường bằng `1`). Dùng đọc `FSI_Free_Count` kiểm chứng chéo ở TH1 `[L9]`. |
| `0x32` | 2 B | `u16` | `BPB_BkBootSec` | Chỉ số sector chứa bản sao Boot Sector (thường bằng `6`). Dùng kiểm tra bản sao ở TH1 `[L10]`. |
| `0x1FE` | 2 B | `u16` | `Signature_word` | Chữ ký kết thúc sector khởi động, chuẩn `0xAA55` (trên đĩa lưu `55 AA`); cảnh báo nếu sai `[L1]`. |

### Bảng 1.2 — Các trường FSInfo dùng để kiểm chứng chéo (Sector `BPB_FSInfo`, offset cơ sở `1 × 512 = 0x00000200`)

| Offset tương đối | Offset tuyệt đối (`clean.img`) | Độ dài | Tên trường | Giá trị chuẩn / Vai trò lý thuyết |
| :--- | :--- | :---: | :--- | :--- |
| `+0x000` | `0x00000200` | 4 B | `FSI_LeadSig` | Chữ ký đầu `0x41615252` (`52 52 61 41` — `"RRaA"`), xác nhận đây là sector FSInfo thực sự. |
| `+0x1E4` | `0x000003E4` | 4 B | `FSI_StrucSig` | Chữ ký cấu trúc `0x61417272` (`72 72 41 61` — `"rrAa"`), xác nhận vùng thống kê hợp lệ. |
| `+0x1E8` | `0x000003E8` | 4 B | `FSI_Free_Count` | Số cluster trống $F$ trên vùng Data (`0xFFFFFFFF` nếu chưa biết). Thỏa phương trình bảo toàn $F + U = \text{TotalClusters}$ (dùng ở TH1). |
| `+0x1EC` | `0x000003EC` | 4 B | `FSI_Nxt_Free` | Gợi ý chỉ số cluster trống tiếp theo cho bộ cấp phát. |

### Minh chứng Hex trên `clean.img` — Boot Sector (`0x00000000`) và FSInfo (`0x00000200`)

```text
# Boot Sector (Sector 0: offset 0x00000000 .. 0x0000005F và 0x000001F0 .. 0x000001FF)
00000000  EB 58 90 6D 6B 66 73 2E 66 61 74 00 02 08 20 00  .X.mkfs.fat... .
00000010  02 00 00 00 00 F8 00 00 3F 00 20 00 00 00 00 00  ........?. .....
00000020  FC FF 0F 00 00 04 00 00 00 00 00 00 02 00 00 00  ................
00000030  01 00 06 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
...
000001F0  00 00 00 00 00 00 00 00 00 00 00 00 00 00 55 AA  ..............U.

# FSInfo (Sector 1 = 1 × 512 = 0x00000200)
00000200  52 52 61 41 00 00 00 00 00 00 00 00 00 00 00 00  RRaA............
...
000003E0  00 00 00 00 72 72 41 61 EE FD 01 00 0E 01 00 00  ....rrAa........
000003F0  00 00 00 00 00 00 00 00 00 00 00 00 00 00 55 AA  ..............U.
```

**Giải mã từng trường từ hexdump:**
- `0x0B..0x0C` = `00 02` $\rightarrow$ **512** B/sector; `0x0D` = `08` $\rightarrow$ $SC = \mathbf{8}$; `0x0E..0x0F` = `20 00` $\rightarrow$ $SB = \mathbf{32}$; `0x10` = `02` $\rightarrow$ $NF = \mathbf{2}$; `0x13..0x14` = `00 00` ($SV_{16}=0$); `0x15` = `F8` (`BPB_Media = 0xF8`).
- `0x20..0x23` = `FC FF 0F 00` $\rightarrow$ `0x000FFFFC` = **1,048,572** sector ($SV$). Công cụ `mkfs.fat` căn chỉnh theo hình học đĩa nên $SV$ nhỏ hơn $512\text{ MiB}/512 = 1\,048\,576$ đúng 4 sector; việc đọc động `BPB_TotSec32` thay vì lấy kích thước tệp chia `512` là bắt buộc để tính đúng `TotalClusters`.
- `0x24..0x27` = `00 04 00 00` $\rightarrow$ $SF = \mathbf{1,024}$ sector; `0x2C..0x2F` = `02 00 00 00` $\rightarrow$ `RootClus` = **2**; `0x30..0x31` = `01 00` (`FSInfo` = 1); `0x32..0x33` = `06 00` (`BkBootSec` = 6 tại `6 × 512 = 0x00000C00`); `0x1FE..0x1FF` = `55 AA` (`0xAA55`).
- Tại FSInfo `0x03E8..0x03EB` = `EE FD 01 00` $\rightarrow$ `0x0001FDEE` = **130,542** cluster trống ($F$). Cộng với $U = 269$ cluster đã cấp phát trên `clean.img` ($1 + 1 + 28 + 85 + 68 + 1 + 85$), ta có $F + U = 130\,542 + 269 = \mathbf{130\,811} = \text{TotalClusters}$.

---

## 3. Cấu trúc Bảng FAT (File Allocation Table), Cắt biên và Duyệt chuỗi Cluster

Bảng FAT là mảng các mục **4 byte Little-Endian** (`u32`), trong đó mục thứ $N$ nằm tại địa chỉ $\text{Offset}(\text{FAT}_k) + 4N$.

1. **Cơ sở lý thuyết mặt nạ 28-bit (`& 0x0FFFFFFF`):** Theo đặc tả Microsoft `fatgen103`, FAT32 thực chất chỉ dùng **28 bit thấp** để đánh địa chỉ cluster; **4 bit cao (bit 28–31)** được bảo lưu và hệ điều hành không xóa khi định dạng. Nếu không áp mặt nạ `v & 0x0FFFFFFF` ngay trong `doc_fat()`, một mục EOC dạng `0x0FFFFFFF` và `0xFFFFFFFF` hoặc một con trỏ có bit cao khác `0` sẽ bị so sánh sai.
2. **Cơ sở lý thuyết cắt biên kép trong `doc_fat()` (dẫn chứng offset `0x00083BF4`):**
   Một bảng FAT dài $SF = 1\,024$ sector chứa tổng cộng $1\,024 \times 512 / 4 = 131\,072$ slot 4-byte (`0..131071`). Tuy nhiên, volume chỉ có $\text{MaxCluster} = 130\,812$, tức mục hợp lệ cuối cùng là `FAT[130812]` tại địa chỉ:
   $$\text{Offset}(\text{FAT}_0[130812]) = \text{0x4000} + 130\,812 \times 4 = \text{0x00083BF0} \quad (\text{4 byte: 0x083BF0..0x083BF3})$$
   Toàn bộ **259 slot thừa** từ chỉ số `130813` đến `131071` (nằm từ offset **`0x00083BF4`** đến **`0x00083FFF`**, ngay trước đầu `FAT1` tại `0x00084000`) chỉ là phần đệm cho tròn sector của bảng FAT, không tương ứng với bất kỳ cluster nào trên vùng Data. Do đó, `doc_fat()` giới hạn độ dài mảng ở `min(n_slots, MaxCluster + 1, max_by_img + 1) = 130,813` mục `[L12]` — vừa ngăn truy cập vượt kích thước tệp ảnh đĩa, vừa đảm bảo đếm số cluster trống khớp tuyệt đối với `FSInfo`.
3. **Cơ sở lý thuyết duyệt chuỗi chống vòng lặp (`chuoi()`):** Trên ảnh đĩa bị hỏng logic, bảng FAT có thể chứa chu trình ($c_1 \to c_2 \to c_1$) hoặc trỏ vào cluster trống/hỏng. Hàm `chuoi(fat, dau)` duy trì tập `da_tham` lưu các cluster đã đi qua và dừng ngay khi gặp một trong 4 điều kiện: (i) `nxt == 0x00000000` (cluster trống), (ii) `nxt == 0x0FFFFFF7` (bad cluster), (iii) `nxt >= 0x0FFFFFF8` (EOC — sau khi đã nhận cluster hiện tại), hoặc (iv) `nxt` ngoài đoạn $[2, \min(\text{0x0FFFFFEF}, \text{len}(fat)-1)]$ hay đã thuộc `da_tham`, đảm bảo độ phức tạp tối đa $O(\text{TotalClusters})$ và không bao giờ lặp vô hạn.

### Bảng 1.3 — Phân loại giá trị mục FAT32 (sau khi áp mặt nạ `& 0x0FFFFFFF`)

| Giá trị (28-bit) | Ý nghĩa đặc tả | Thao tác xử lý tương ứng trong `fat32.py` |
| :--- | :--- | :--- |
| `0x00000000` | Cluster trống (Free) | Không đưa cluster đang xét vào chuỗi; dùng nhận diện vùng chưa cấp phát ở TH2, TH3. |
| `0x00000002` – `0x0FFFFFEF` | Cluster kế tiếp trong chuỗi | Ghi nhận cluster hiện tại, kiểm tra biên & `da_tham` rồi nhảy sang cluster kế tiếp. |
| `0x0FFFFFF7` | Cluster hỏng (Bad) | Dừng chuỗi, loại khỏi danh sách đầu chuỗi hợp lệ trong `tim_cac_dau_chuoi()`. |
| `0x0FFFFFF8` – `0x0FFFFFFF` | Kết thúc chuỗi (EOC) | Ghi nhận cluster cuối vào chuỗi rồi kết thúc bình thường (`la_eoc()`). |

### Minh chứng Hex trên `clean.img` — Bảng `FAT0` (`offset = 0x00004000`)

```text
# Đầu bảng FAT0: mục 0..7 (offset 0x00004000 .. 0x0000401F)
00004000  F8 FF FF 0F FF FF FF 0F F8 FF FF 0F FF FF FF 0F  ................
00004010  05 00 00 00 06 00 00 00 07 00 00 00 08 00 00 00  ................

# Cuối chuỗi D94.JPG và đầu chuỗi Q68.PNG: mục 28..35 (0x4000 + 28×4 = 0x00004070)
00004070  1D 00 00 00 1E 00 00 00 1F 00 00 00 FF FF FF 0F  ................
00004080  21 00 00 00 22 00 00 00 23 00 00 00 24 00 00 00  !..."...#...$...

# Cuối U58.PDF, toàn bộ Z66.TXT (1 cluster) và đầu F38.JPG: mục 184..187 (0x4000 + 184×4 = 0x000042E0)
000042E0  FF FF FF 0F FF FF FF 0F BB 00 00 00 BC 00 00 00  ................
```

- `0x4000..0x4007`: `FAT[0] = 0x0FFFFFF8` (byte thấp `0xF8` khớp `BPB_Media`), `FAT[1] = 0x0FFFFFFF` `[L12]`.
- `0x4008` (`FAT[2] = EOC`) và `0x400C` (`FAT[3] = EOC`): RDET và SDET `DATA` mỗi thư mục chiếm đúng 1 cluster (`[[2, 1]]`, `[[3, 1]]`).
- `0x4010..0x407F`: `FAT[4]=5` $\to \dots \to$ `FAT[30]=31`, `FAT[31]` tại `0x407C` bằng `0x0FFFFFFF` (EOC) $\implies$ `D94.JPG` gồm 28 cluster liên tiếp `[[4, 28]]`.
- `0x42E4` (`0x4000 + 185×4`): `FAT[185] = 0x0FFFFFFF` (EOC ngay tại đầu chuỗi) $\implies$ `Z66.TXT` dài đúng 1 cluster `[[185, 1]]`.

---

## 4. Cấu trúc Bảng Thư mục (RDET / SDET), LFN và Trích xuất Cắt Slack

Mỗi thư mục là dãy các slot **32 byte** nằm trong chuỗi cluster của nó. Để đạt 100% điểm tên và đường dẫn trên cả ảnh ẩn, `doc_thu_muc()` giải mã kết hợp **LFN Entry** và **Short Entry (8.3)**.

### Bảng 1.4 — Các trường Short Directory Entry (32 byte) thực sự sử dụng

| Offset | Độ dài | Kiểu | Tên trường | Cơ sở lý thuyết và thao tác trong `doc_thu_muc()` |
| :--- | :---: | :---: | :--- | :--- |
| `0x00` | 11 B | `bytes` | `DIR_Name` | 8B tên + 3B đuôi, đệm `0x20`. Byte đầu `0x00`: hết bảng thư mục (dừng quét ngay); `0xE5`: mục đã xóa (bỏ qua và **hủy bộ đệm LFN đang dở**); `0x05`: đổi lại thành ký tự hợp lệ `0xE5` (quy ước Kanji/DOS); `.` / `..`: bỏ qua khi liệt kê tập tin. |
| `0x0B` | 1 B | `u8` | `DIR_Attr` | Cờ thuộc tính: `0x08` (`VOLUME_ID` — bỏ qua), `0x10` (`DIRECTORY` — đệ quy), `0x20` (`ARCHIVE` — tập tin). Hai bit cao `0xC0` dự trữ luôn bằng `0` trên Short Entry chuẩn. |
| `0x0C` | 1 B | `u8` | `DIR_NTRes` | Cờ chữ thường chuẩn Windows NT/Linux: bit `0x08` hạ chữ thường phần tên chính (`base.lower()`), bit `0x10` hạ chữ thường phần đuôi (`ext.lower()`). |
| `0x14` | 2 B | `u16` | `DIR_FstClusHI` | 16 bit cao của cluster đầu; **bị làm sai ở TH2**. |
| `0x1A` | 2 B | `u16` | `DIR_FstClusLO` | 16 bit thấp của cluster đầu; **bị làm sai ở TH2**. Ghép `cluster_dau = (HI << 16) \| LO` (giữ nguyên giá trị thô chưa sửa để TH2 tự chẩn đoán). |
| `0x1C` | 4 B | `u32` | `DIR_FileSize` | Kích thước thật của tập tin (byte; thư mục bằng `0`). Quyết định số byte cắt lấy trong `doc_du_lieu()`. |

### Bảng 1.5 — Các trường LFN Entry (32 byte) thực sự sử dụng

| Offset | Độ dài | Kiểu | Tên trường | Cơ sở lý thuyết kiểm chứng và ghép mảnh LFN |
| :--- | :---: | :---: | :--- | :--- |
| `0x00` | 1 B | `u8` | `LDIR_Ord` | Thứ tự mảnh `seq = Ord & 0x3F` ($1..20$). Mảnh mang bit `0x40` (`LAST_LONG_ENTRY`) chứa đoạn cuối của tên nhưng nằm **đầu tiên trên đĩa**, giảm dần từng đơn vị về `1` sát trước Short Entry. |
| `0x01`, `0x0E`, `0x1C` | 10+12+4 B | UTF-16LE | `LDIR_Name1..3` | 13 code unit UTF-16LE (26 byte) mỗi mục; dừng trích ký tự ngay khi gặp `0x0000` (kết thúc chuỗi) hoặc `0xFFFF` (đệm). |
| `0x0B` | 1 B | `u8` | `LDIR_Attr` | Nhận diện LFN bằng mặt nạ `(attr & 0x3F) == 0x0F` (`ATTR_LONG_NAME_MASK` theo đặc tả `fatgen103`). |
| `0x0C` | 1 B | `u8` | `LDIR_Type` | Phải bằng `0x00` (sub-component tên dài); nếu khác `0` thì hủy chuỗi LFN. |
| `0x0D` | 1 B | `u8` | `LDIR_Chksum` | Checksum 8-bit tính trên 11 byte `DIR_Name` của Short Entry đi sau: $s_i = (((s_{i-1} \ \& \ 1) \ll 7) + (s_{i-1} \gg 1) + b_i) \bmod 256$. Mọi mảnh LFN phải có cùng `LDIR_Chksum` và khớp với Short Entry. |
| `0x1A` | 2 B | `u16` | `LDIR_FstClusLO` | Đặc tả bắt buộc bằng `0x0000` để tương thích ngược; nếu khác `0` thì loại bỏ. |

- **Hai quy tắc bảo toàn tính đúng đắn khi đọc LFN trong `doc_thu_muc()`:**
  1. *Giữ bộ đệm LFN xuyên qua ranh giới cluster:* Một tên dài có thể đặt mảnh `0x42` ở cuối cluster đầu của thư mục và mảnh `0x01` + Short Entry ở đầu cluster kế tiếp, nên biến trạng thái `lfn_parts` được duy trì liên tục trên toàn danh sách `cac_cluster` của thư mục.
  2. *Loại bỏ LFN mồ côi trước entry xóa `0xE5`:* Khi hệ điều hành xóa tập tin, byte đầu của các mục LFN và Short Entry đổi thành `0xE5`, hoặc một tập tin mới chỉ ghi đè Short Entry mà để sót mảnh LFN cũ phía trên. Việc xóa sạch `lfn_parts` ngay khi gặp `0xE5`, sai thứ tự `seq`, hoặc lệch `LDIR_Chksum` đảm bảo không bao giờ gán nhầm tên cũ cho tập tin khác.

### Minh chứng Hex trên `clean.img` — RDET (`0x00104000`), SDET `DATA` (`0x00105000`) và Ranh giới Cắt Slack (`0x00121990`)

```text
# Thư mục gốc RDET (Cluster 2: offset = 1064960 = 0x00104000)
00104000  4C 41 42 5F 46 41 54 33 32 20 20 08 00 00 22 4D  LAB_FAT32  ..."M
00104010  63 5D 63 5D 00 00 22 4D 63 5D 00 00 00 00 00 00  c]c].."Mc]......
00104020  44 41 54 41 20 20 20 20 20 20 20 10 00 00 22 85  DATA       ...".
00104030  63 5D 63 5D 00 00 22 85 63 5D 03 00 00 00 00 00  c]c]..".c]......

# Thư mục con DATA - SDET (Cluster 3: offset = 1064960 + (3-2)*4096 = 0x00105000)
00105000  2E 20 20 20 20 20 20 20 20 20 20 10 00 00 22 85  .          ...".
00105010  63 5D 63 5D 00 00 22 85 63 5D 03 00 00 00 00 00  c]c]..".c]......
00105020  2E 2E 20 20 20 20 20 20 20 20 20 10 00 00 22 85  ..         ...".
00105030  63 5D 63 5D 00 00 22 85 63 5D 00 00 00 00 00 00  c]c]..".c]......
00105040  44 39 34 20 20 20 20 20 4A 50 47 20 00 00 A4 8A  D94     JPG ....
00105050  5C 5D 5C 5D 00 00 A4 8A 5C 5D 04 00 92 B9 01 00  \]\]....\]......
00105060  51 36 38 20 20 20 20 20 50 4E 47 20 00 00 E5 8E  Q68     PNG ....
00105070  5C 5D 5C 5D 00 00 E5 8E 5C 5D 20 00 3C 45 05 00  \]\]....\] .<E..
00105080  55 35 38 20 20 20 20 20 50 44 46 20 00 00 8D 91  U58     PDF ....
00105090  5C 5D 5C 5D 00 00 8D 91 5C 5D 75 00 A9 32 04 00  \]\]....\]u..2..
001050A0  5A 36 36 20 20 20 20 20 54 58 54 20 00 00 B7 93  Z66     TXT ....
001050B0  5C 5D 5C 5D 00 00 B7 93 5C 5D B9 00 F0 00 00 00  \]\]....\]......
001050C0  46 33 38 20 20 20 20 20 4A 50 47 20 00 00 D5 8C  F38     JPG ....
001050D0  5C 5D 5C 5D 00 00 D5 8C 5C 5D BA 00 CE 45 05 00  \]\]....\]...E..

# Ranh giới kết thúc dữ liệu thật và vùng Slack của D94.JPG trong Cluster 31 (offset cơ sở 0x00121000)
00121980  AD 17 65 CE E1 A6 BA C6 E9 BB 5D 6F 6D EE DF 73  ..e.......]om..s
00121990  FF D9 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ................
```

- **Sự khác biệt bất biến giữa RDET và SDET:** Tại `0x00104000`, RDET mở đầu bằng Volume ID `"LAB_FAT32  "` (`Attr = 0x08`) và entry thư mục con `"DATA       "` tại `0x00104020` (`Attr = 0x10`, `LO = 0x0003`, `size = 0`). Ngược lại, tại `0x00105000`, SDET `DATA` bắt đầu bằng mục `.` (`cluster_dau = 3`) và mục `..` tại `0x00105020` có **`cluster_dau = 0`** (quy ước bắt buộc của FAT32 khi thư mục cha là RDET — dùng trực tiếp để định vị `DATA` và tìm $SC$ ở TH1).
- **Cơ sở lý thuyết đọc gộp đoạn (`chuoi_thanh_runs`) và cắt bỏ Slack Space (`doc_du_lieu`):**
  Đĩa cấp phát theo bội số của `ClusterSize = 4,096 B`, nên tập tin kích thước $S$ chiếm $\lceil S / 4096 \rceil$ cluster và để thừa $\text{Slack} = (\lceil S / 4096 \rceil \times 4096) - S$ byte ở cuối cluster cuối cùng. Ví dụ với `DATA/D94.JPG` (`entry = 0x00105040`, `cluster_dau = 4` tại `0x00106000`, $S = \text{0x0001B992} = 113\,042\text{ B}$, chiếm 28 cluster `4..31` = $114\,688\text{ B}$):
  - Địa chỉ byte cuối của tập tin: $\text{0x00106000} + 113\,042 - 1 = \text{0x00121991}$ — trên hexdump thấy rõ dấu kết thúc chuẩn JPEG `FF D9` nằm đúng tại **`0x00121990..0x00121991`**.
  - Vùng **`0x00121992..0x00121FFF`** dài $114\,688 - 113\,042 = 1\,646\text{ B}$ chứa toàn byte `0x00` là **slack space**. Hàm `doc_du_lieu()` gom chuỗi `[4..31]` thành đoạn liên tiếp `[[4, 28]]` để đọc một lần từ `mmap` với độ dài `min(28 × 4096, 113042) = 113,042` byte, vừa giảm số lời gọi I/O từ $O(N)$ xuống số phân mảnh thực tế, vừa cắt bỏ tuyệt đối vùng slack để khớp SHA-256 gốc.

---

## 5. Kiến trúc Lõi `fat32.py`, Giả mã đầy đủ và Đối chiếu Nhật ký `--info`

Toàn bộ các hàm trong `fat32.py` nhận đầu vào qua đối tượng `ThamSo` mà **không bao giờ đọc cứng lại Boot Sector bên trong** (mô hình "nan quạt"), cho phép `--info`, `TH1`, `TH2` và `TH3` dùng chung một bộ giải mã duy nhất; riêng `duyet_cay()` có thêm tập `da_tham_dir` chặn vòng lặp thư mục đệ quy.

```text
THUẬT TOÁN: Giải mã cấu trúc Volume FAT32 và trích xuất dữ liệu (fat32.py & --info)

1. DOC_BPB(img, base_offset = 0) -> ThamSo:
     Kiểm tra chữ ký u16(+0x1FE) == 0xAA55; đọc bps(+0x0B), sc(+0x0D), sb(+0x0E), nf(+0x10),
     tot_sec = u32(+0x20) hoặc u16(+0x13), sf(+0x24), root_clus = u32(+0x2C) & 0x0FFFFFFF,
     fsinfo_sec(+0x30), bkboot_sec(+0x32). Kiểm tra bps, sc là lũy thừa của 2 ((x & (x-1)) == 0).
     Trả về ThamSo(bps, sc, sb, nf, sf, root_clus, tot_sec, base_offset, fsinfo_sec, bkboot_sec).

2. DOC_FAT(img, ts, k = 0) -> list[int]:
     off = ts.off_fat(k); n_slots = (ts.sf * ts.bps) // 4
     Giải nén một lần <n_slots> số u32 LE; max_by_img = 1 + (img.kich_thuoc - ts.data_offset) // ts.cluster_size
     gioi_han = min(n_slots, ts.max_cluster + 1, max_by_img + 1)
     Trả về [v & 0x0FFFFFFF cho mọi v trong raw_vals[0 : gioi_han]]

3. CHUOI(fat, dau) -> list[int]:
     ket_qua = []; da_tham = ∅; c = dau
     Khi (2 <= c < len(fat)) và (c ∉ da_tham):
         nxt = fat[c] & 0x0FFFFFFF
         Nếu nxt ∈ {0, 0x0FFFFFF7}: dừng
         Thêm c vào ket_qua và da_tham
         Nếu nxt >= 0x0FFFFFF8 hoặc nxt < 2 hoặc nxt > 0x0FFFFFEF hoặc nxt >= len(fat): dừng
         c = nxt
     Trả về ket_qua

4. DUYET_CAY(img, ts, fat) -> list[(path, Entry)]:
     da_tham_dir = ∅; tap_tin = []
     Đệ quy DUYET(clus_dau, tien_to):
         c0 = clus_dau & 0x0FFFFFFF
         Nếu c0 < 2 hoặc c0 ∈ da_tham_dir hoặc không ts.cluster_hop_le(c0): quay lui
         Thêm c0 vào da_tham_dir; cac_clus = CHUOI(fat, c0)
         Quét từng slot 32B xuyên suốt cac_clus (giữ bộ đệm LFN qua ranh giới cluster):
             - b0 == 0x00: dừng thư mục  |  b0 == 0xE5: hủy bộ đệm LFN, bỏ qua
             - (attr & 0x3F) == 0x0F: kiểm tra LDIR_Type==0, FstClusLO==0, thứ tự seq & LDIR_Chksum; gom UTF-16LE
             - Short Entry: bỏ qua nếu (attr & 0x08) hoặc '.' / '..';
               ghép tên LFN nếu seq về 0 và khớp checksum 11B, ngược lại giải mã 8.3 + cờ chữ thường NTRes(0x0C);
               Nếu (attr & 0x10): DUYET(cluster_dau, path)  |  Ngược lại: thêm (path, Entry) vào tap_tin

5. DOC_DU_LIEU(img, ts, cac_cluster, kich_thuoc) -> bytes:
     Nếu kich_thuoc <= 0 hoặc cac_cluster rỗng: trả về b""
     con_lai = kich_thuoc; cac_manh = []
     Với mỗi đoạn liên tiếp [clus_bat_dau, so_luong] trong CHUOI_THANH_RUNS(cac_cluster):
         Khi con_lai == 0: dừng
         so_byte = min(so_luong * ts.cluster_size, con_lai)
         Đọc img.doc(ts.off_cluster(clus_bat_dau), so_byte) nối vào cac_manh; con_lai -= so_byte
     Trả về nối(cac_manh)   # đúng kich_thuoc byte, loại bỏ hoàn toàn slack space
```

### Bảng 1.6 — Đối chiếu toàn bộ Nhật ký thực thi `--info` (`[L1]–[L21]`) với Offset trên `clean.img`

| Dòng nhật ký | Offset ghi nhận | Giá trị trong nhật ký | Ý nghĩa đối chiếu báo cáo |
| :--- | :--- | :--- | :--- |
| `[L1]` | `0x1fe` | `"0xaa55"` | Chữ ký kết thúc Boot Sector hợp lệ (`55 AA`). |
| `[L2]–[L10]` | `0xb`, `0xd`, `0xe`, `0x10`, `0x20`, `0x24`, `0x2c`, `0x30`, `0x32` | `512`, `8`, `32`, `2`, `1048572`, `1024`, `2`, `1`, `6` | 9 trường tham số BPB đọc trực tiếp tại Sector 0 (Bảng 1.1). |
| `[L11]` | `0x104000` | `cluster_size=4096`, `fat0=0x4000`, `so_cluster=130811` | Bố cục tính từ `ThamSo` (khớp công thức mục 1). |
| `[L12]` | `0x4000` | `so_muc=130813`, `FAT0=0x0ffffff8`, `FAT1=0x0fffffff` | Đọc `FAT0` một lần và cắt biên ở `MaxCluster + 1 = 130,813` mục. |
| `[L13]–[L14]` | `0x104000`, `0x104020` | `/` (`runs=[[2,1]]`), phát hiện thư mục con `DATA` (`clus=3`) | Duyệt RDET tại Cluster 2, bỏ qua Volume ID tại `0x104000`. |
| `[L15]` | `0x105000` | Đọc thư mục `DATA` (`cluster_dau=3`, `runs=[[3,1]]`) | Duyệt SDET `DATA`, bỏ qua `.` (`0x105000`) và `..` (`0x105020`). |
| `[L16]–[L20]` | `0x105040`, `0x105060`, `0x105080`, `0x1050a0`, `0x1050c0` | `D94.JPG` (`113042`, `[[4,28]]`), `Q68.PNG` (`345404`, `[[32,85]]`), `U58.PDF` (`275113`, `[[117,68]]`), `Z66.TXT` (`240`, `[[185,1]]`), `F38.JPG` (`345550`, `[[186,85]]`) | Khớp 100% cả 5 tập tin, kích thước, offset entry và chuỗi `runs` với `clean.json`. |
| `[L21]` | Quyết định | `cluster_size=4096, so_tap_tin=5` | Kết thúc `--info` trong `~4–6 ms`; `selftest.py` đạt `5/5`. |
