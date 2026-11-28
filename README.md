# WheaDumpRec

WHEA / UEFI CPER 錯誤記錄解碼工具。以 Microsoft
[Windows-classic-samples DumpRec](https://github.com/microsoft/Windows-classic-samples/tree/main/Samples/Win7Samples/winbase/WHEA/DumpRec)
範例為基礎重寫，加入 raw data 解碼、完整 PCIe AER / MCA 解析與版本管理。

```
dumprec                       # 讀本機 WHEA event（System + Kernel-WHEA/Errors）
dumprec /b whea.bin           # 解碼 raw CPER（二進位、hex、XML…皆可）
dumprec /g bert.txt           # 解碼 BERT region / GHES 的 Generic Error Status Block，並檢查格式
dumprec /l                    # 一行摘要
dumprec /v                    # 版本資訊
```

## 與原始範例的差異

| 項目 | 原始 DumpRec | WheaDumpRec |
|---|---|---|
| 版本號 | 無 | SemVer，`/v`、執行 banner、檔案內容 VERSIONINFO、git commit |
| 事件來源 | 只有 `Kernel-WHEA/Errors` (Event 20) | 另加 `System` 的 `WHEA-Logger`，跨 channel 去重、依時間排序 |
| Raw data | 不支援 | `/b`、`/x`：binary、hex 字串、hexdump、UEFI Shell `dmem`、Format-Hex、Event Viewer XML / In Words、UTF-16 |
| BERT / GHES | 不支援 | `/g`：解碼 firmware 原始的 Generic Error Status Block，並做欄位一致性檢查 |
| PCIe | 只印 section 名稱 | Port/Device ID、Command/Status、PCIe Capability、**AER 每個 bit 的 Severity/Mask、First Error Pointer、TLP Header Log 解碼**、Root Error Status / Source ID |
| x86 MCA | 基本 MCi_STATUS | Intel/AMD 各自旗標、MCACOD 解碼、Intel SRAR/SRAO/UCNA 分類、**AMD SMCA IPID → bank type (UMC/L3/CS…)**、MCG_CAP、OS Recovery Info |
| 其他 section | Memory、Processor Generic | 再加 IA32/X64、ARM、Memory 2、PCI/PCI-X Bus/Component、FW Error Reference；未知 section 自動 hex dump |
| 解析方式 | 依賴 `wheadef.h` 結構 packing | 逐欄位 little-endian 讀取、全面邊界檢查（ASan/UBSan + fuzz 測過） |
| 平台 | Windows | Windows（x64/ARM64）；解碼核心也可在 Linux 建置離線分析 |

也修掉原範例的幾個 bug，見 [CHANGELOG.md](CHANGELOG.md)。原始碼完整保留在
[`upstream/DumpRec`](upstream/DumpRec)（tag `upstream-434f600`）方便比對。

## 使用方式

```
dumprec [options]                     本機 event log
dumprec [options] <file.evtx>         匯出的 event log（或 /f <file>）
dumprec [options] /m <computer> [/u <[domain\]user> <password>|*]
                                      遠端電腦的 event log
dumprec [options] /b <file|->         Raw CPER data，'-' 代表 stdin
dumprec [options] /x <hex> [hex...]   直接在命令列給 hex
dumprec [/l] [/d] /g <file|hex|->     ACPI Generic Error Status Block
                                      （BERT Boot Error Region / GHES status block）

Options:
  /l          一行摘要
  /d          每個 section 額外 hex dump
  /n <N>      只顯示最新 N 筆
  /r          最新的排最前面
  /o <dir>    每筆 record 存成 <dir>\rec_NNNN.bin（之後可用 /b 再解）
  /q          不印版本 banner
  /verbose    顯示每個 channel 查到幾筆
  /v          版本資訊
  /?          說明
```

選項可用 `/` 或 `-`，大小寫不拘。讀 `Kernel-WHEA/Errors` channel 通常需要系統管理員權限。

| 結束碼 | 意義 |
|---|---|
| 0 | 成功 |
| 1 | 錯誤，或沒有可解碼的資料（例如 `/b` 找不到 CPER、`/g` 給的是 BERT 表本身） |
| 2 | 命令列參數錯誤 |
| 3 | `/g` 解碼完成，但 status block 有一致性問題（可用在自動化測試腳本） |

### `/b` 和 `/g` 該用哪個？

兩者的資料格式不同，所以分成兩個選項：

| | `/b`（CPER record） | `/g`（Generic Error Status Block） |
|---|---|---|
| 是誰產生的 | Windows（或 firmware 寫進 ERST） | firmware（BIOS） |
| 出現在哪裡 | event log 的 `RawData`、`.evtx`、ERST | BERT 的 Boot Error Region、GHES 的 error status block |
| 開頭 | `"CPER"` 簽章，offset 6 是 `FFFFFFFF` | 沒有簽章，第一個欄位就是 Block Status |
| 資料位置 | 可以夾在任何資料中間，會自動搜尋 | **必須從第 0 個 byte 開始** |
| 一個輸入幾筆 | 多筆 | 一個 block |

簡單判斷：**從 Windows 拿到的用 `/b`，從 firmware / 記憶體直接 dump 的用 `/g`**。
用錯也沒關係：`/b` 遇到像 status block 的資料會提示改用 `/g`，`/g` 遇到 CPER 會提示改用 `/b`。

### 取得 raw data 的方法

```powershell
# 1) Event Viewer：事件 > 詳細資料 > XML 檢視，整段複製存檔即可
dumprec /b event.xml

# 2) PowerShell：一次匯出多筆（Out-File 預設 UTF-16 也可以）
Get-WinEvent -FilterHashtable @{LogName='System'; ProviderName='Microsoft-Windows-WHEA-Logger'} -MaxEvents 50 |
    ForEach-Object { $_.ToXml() } | Out-File whea.xml
dumprec /l /b whea.xml

# 3) wevtutil
wevtutil qe System /q:"*[System[Provider[@Name='Microsoft-Windows-WHEA-Logger']]]" /f:xml > whea.xml

# 4) 匯出 evtx 帶回分析
wevtutil epl System sut01.evtx
dumprec sut01.evtx

# 5) 從 BIOS log / 序列埠 / BMC / UEFI Shell dmem 抓到的 hex dump 也能直接貼
dumprec /b uart_dump.txt
dumprec /x 43 50 45 52 10 02 ff ff ff ff ...
```

`/b` 會在輸入中搜尋 `"CPER"` + `FFFFFFFF` 簽章，依 RecordLength 切出每一筆，
所以一個檔案裡有多筆、前後夾雜其他文字都沒關係。截斷的 record 會解出現有的部分並標示 `!!`。

### BERT / GHES：解碼 firmware 原始資料（`/g`）

BERT region 和 GHES 用的是 ACPI 定義的 *Generic Error Status Block*（ACPI 6.x 18.3.2.7.1）。
它外層和 CPER 不同，但裡面每個 section 的內容（Memory、PCIe、Processor…）都是 CPER section 格式。
Windows 開機時會把它轉成 CPER 再寫進 event log：

```
上次開機發生 fatal error
  → BIOS 寫入 Boot Error Region（Generic Error Status Block）   ← /g 解這裡
  → BERT 表記錄這塊 region 的位址與長度
  → 下次開機 Windows 讀取 → 轉成 CPER → event log              ← /b 解這裡
```

如果 BIOS 填錯欄位，Windows 可能直接丟掉這筆資料，event log 裡什麼都看不到。
這時把 region dump 出來用 `/g` 解，就能看到 firmware 實際寫了什麼、錯在哪裡。

**取得資料**

| 環境 | 方法 |
|---|---|
| UEFI Shell | `acpiview -s BERT` 查 Boot Error Region 位址/長度，再 `dmem <位址> <長度> > bert.txt` |
| Linux | `/sys/firmware/acpi/tables/data/BERT` 就是 region 內容 |
| Windows | 用 RW-Everything 等可讀實體記憶體的工具，dump BERT 指向的位址 |
| BIOS debug log | 把 code 印出的 status block hex 存成文字檔 |

```
dumprec /g bert.txt            # 完整解碼 + 一致性檢查
dumprec /l /g bert.txt         # 一行摘要
dumprec /g bert_table.bin      # 給的是 BERT 表本身：印出 region 位址與 dmem 指令
```

`dmem` 的輸出可以直接使用（表頭 `Memory Address ...`、每行的位址、中間的 `-`、
右側 ASCII 都會自動略過）。binary、純 hex 字串、hexdump 也都可以。

**一致性檢查**（有問題時標示 `!!`，照 firmware 寫的值繼續解，最後列出清單並回傳結束碼 3）：

- Block Status 的 Error Data Entry Count 與實際解出的 entry 數量
- Block Status 的 UE/CE Valid 與 entry 數量是否矛盾、保留位元是否被設定
- Data Length 是否超出資料、所有 entry 加總是否剛好等於 Data Length
- 每個 entry 的 Error Data Length 是否超出 Data Length
- Revision 是否為 2.x / 3.x；rev < 3.0 卻設了 Timestamp Valid（rev 2.x 的 header 沒有 Timestamp 欄位）
- Error Severity 是否為定義值
- Raw Data Offset/Length 是否超出資料、是否與 entry 區域重疊
- Section 內容長度不足（由各 section 解碼器檢查）

範例（故意填錯的 block）：

```
Generic Error Data Entry 0: Platform Memory Error Section  [PRIMARY]
  Entry Header (block offset 0x14, 64 bytes)
    Revision                        : 0x0201 (2.1)
    Validation Bits                 : 0x04 [Timestamp]
    Error Data Length               : 0x60 (96 bytes)
    !! Timestamp Valid is set but revision 0x0201 has no Timestamp field (needs >= 0x0300)
    !! Error Data Length runs past Data Length (entry ends at 0xb4, block data ends at 0xa4)
...
Consistency check: 4 problem(s)
  1. Timestamp Valid is set but revision 0x0201 has no Timestamp field (needs >= 0x0300)
  2. Error Data Length runs past Data Length (entry ends at 0xb4, block data ends at 0xa4)
  3. Block Status says 2 entries, 1 found in Data Length
  4. Raw Data (offset 0x64) overlaps the Generic Error Data Entries (which end at 0xa4)
```

### 輸出範例（PCIe AER）

```
    AER Extended Capability
      Uncorrectable Error Status    : 0x00104000
        [14] Completion Timeout                 Non-Fatal  <== First Error Pointer
        [20] Unsupported Request Error          Non-Fatal
      ...
      Header Log                    : 20000001 3a0900ff 00000080 f0001000
        TLP Type                    : MRd (Memory Read)  (Fmt 1 4DW, Type 0x00)
        Requester ID / Tag          : 3a:01.1 / 0x00
        Address (64-bit)            : 0x00000080f0001000
```

```
dumprec /l
    #  Time                 Severity      Notify    Primary section: details
    1  2026-11-22 13:45:00  Fatal         MCE       XPF-MCA(+2): CPU 64 Bank 17 (UMC) UC STATUS=0xbe20... Memory controller error: Read, ...
    2  2026-11-20 02:22:33  Recoverable   PCIe/AER  PCIe: 0000:3a:01.1 [1022:14ab] UE=0x104000(Completion Timeout)
```

更多完整輸出見 [`tests/expected`](tests/expected)。

## 建置

需求：Visual Studio 2019 以上（含 C++ 桌面開發）與 CMake 3.16+。

```bat
build.bat            :: x64 Release + 跑測試
build.bat ARM64      :: ARM64
```

或在 Visual Studio 用「開啟 > 資料夾」直接開專案根目錄（CMake 專案）。
輸出使用靜態 CRT（`/MT`），`dumprec.exe` 單檔丟到測試機即可執行，不需 VC++ redist。

Linux（只有 raw 解碼，用於離線分析與 CI）：

```sh
cmake -S . -B build && cmake --build build && ctest --test-dir build
```

## 版本管理

- **版號唯一來源**：`CMakeLists.txt` 的 `project(WheaDumpRec VERSION x.y.z)`。
  建置時產生 `dumprec_version.h`，並在每次 build 用 `git describe` 產生
  `dumprec_gitversion.h`（tag、commit、是否有未提交修改）。
- **版號會出現在**：`dumprec /v`、每次執行的第一行 banner、exe 的「內容 > 詳細資料」。
  所以使用者貼回來的 log 一定帶著版本與 commit。從有未 commit 修改的工作目錄建置時，
  版本字串會帶 `-dirty`，exe 也會標記為 Private Build。
- **規則（SemVer）**：
  - PATCH：bug 修正、解碼文字修正
  - MINOR：新增 section 解碼、新選項（向下相容）
  - MAJOR：命令列選項或輸出格式不相容的變更
- **發版流程（自動）**：
  1. 改 `CMakeLists.txt` 的 `VERSION`
  2. 把 `CHANGELOG.md` 的 `[Unreleased]` 內容移到新的 `## [x.y.z] - 日期`
  3. 兩者放在同一個 commit，push（或 merge PR）到 `main`
  4. GitHub Actions 發現 `vx.y.z` tag 還不存在，就會建置 x64/ARM64、跑測試，
     然後在該 commit 打上 tag 並建立 GitHub Release（附 zip 與 SHA256）。
     不需要在本機裝 git 或手動打 tag；版號沒變的 commit 只會建置與測試。
  - 也可以手動 push `vx.y.z` tag 觸發發版，CI 會檢查 tag 與 CMake 版號一致。
  - 網頁上直接編輯檔案也可以：在 GitHub 上改好 `CMakeLists.txt` 與 `CHANGELOG.md`，
    以同一個 commit 提交到 `main` 即可。
- CI 在每次 push 都會檢查目前版號在 CHANGELOG 有對應段落，避免忘記更新。

## 測試

`tests/gen_samples.py` 依規格逐欄位產生測試資料，並用各種輸入格式
（binary、hexdump、UEFI `dmem`、Format-Hex、Event Viewer XML/In Words、UTF-16）存放於
`tests/samples`。`ctest` 會逐一解碼並與 `tests/expected` 比對。

- CPER record（`/b`）：PCIe AER UE/CE、AMD UMC MCE、Intel SRAR、IA32/X64、ARM、Memory 2、
  PCI Bus、FW Ref、截斷 record…
- Generic Error Status Block（`/g`，檔名 `gesb_*` / `bert_*`）：BERT fatal PCIe、GHES memory CE
  （dmem 格式、含 raw data）、故意填錯的 block（`*_bad_*`，預期結束碼 3）、空的 region、BERT 表

修改解碼輸出後重新產生 golden file：

```sh
DUMPREC_UPDATE_EXPECTED=1 ctest --test-dir build      # 然後用 git diff 檢查差異
```

## 參考規格

- UEFI Specification, Appendix N — Common Platform Error Record
- ACPI Specification 6.x, 18.3.2.7 — Generic Hardware Error Source / Generic Error Status Block、18.3.1 BERT
- Microsoft Learn — [WHEA 錯誤記錄](https://learn.microsoft.com/zh-tw/windows-hardware/drivers/whea/error-records)
- EDK2 `MdePkg/Include/Guid/Cper.h`
- PCI Express Base Specification — 7.5.3 PCIe Capability、7.8.4 Advanced Error Reporting、2.2 TLP header
- Intel SDM Vol. 3B — Machine-Check Architecture（MCi_STATUS、MCACOD）
- AMD PPR（SMCA MCA_IPID / MCA_STATUS）；bank type 對照與 Linux `arch/x86/kernel/cpu/mce/amd.c` 一致

`WHEA_XPF_MCA_SECTION` 的 AMD 延伸暫存器與 OS Recovery Info 欄位配置依 Windows SDK `wheadef.h`，
若在新版 Windows 看到不一致，請用 `/d` 附上 hex dump 回報。

## 授權

MIT。原始 DumpRec 範例版權屬 Microsoft Corporation（MIT），見 [LICENSE](LICENSE) 與
[`upstream/DumpRec/LICENSE-Microsoft`](upstream/DumpRec/LICENSE-Microsoft)。
