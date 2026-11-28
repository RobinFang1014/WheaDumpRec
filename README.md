# WheaDumpRec

WHEA / UEFI CPER 錯誤記錄解碼工具。以 Microsoft
[Windows-classic-samples DumpRec](https://github.com/microsoft/Windows-classic-samples/tree/main/Samples/Win7Samples/winbase/WHEA/DumpRec)
範例為基礎重寫，加入 raw data 解碼、完整 PCIe AER / MCA 解析與版本管理。

```
dumprec                       # 讀本機 WHEA event（System + Kernel-WHEA/Errors）
dumprec /b whea.bin           # 解碼 raw CPER（二進位、hex、XML…皆可）
dumprec /l                    # 一行摘要
dumprec /v                    # 版本資訊
```

## 與原始範例的差異

| 項目 | 原始 DumpRec | WheaDumpRec |
|---|---|---|
| 版本號 | 無 | SemVer，`/v`、執行 banner、檔案內容 VERSIONINFO、git commit |
| 事件來源 | 只有 `Kernel-WHEA/Errors` (Event 20) | 另加 `System` 的 `WHEA-Logger`，跨 channel 去重、依時間排序 |
| Raw data | 不支援 | `/b`、`/x`：binary、hex 字串、hexdump、Format-Hex、Event Viewer XML / In Words、UTF-16 |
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

# 5) 從 BIOS log / 序列埠 / BMC 抓到的 hex dump 也能直接貼
dumprec /b uart_dump.txt
dumprec /x 43 50 45 52 10 02 ff ff ff ff ...
```

`/b` 會在輸入中搜尋 `"CPER"` + `FFFFFFFF` 簽章，依 RecordLength 切出每一筆，
所以一個檔案裡有多筆、前後夾雜其他文字都沒關係。截斷的 record 會解出現有的部分並標示 `!!`。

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

`tests/gen_samples.py` 依規格逐欄位產生測試用 CPER record（PCIe AER UE/CE、AMD UMC MCE、
Intel SRAR、IA32/X64、ARM、Memory 2、PCI Bus、FW Ref、截斷 record…），
並用各種輸入格式（binary、hexdump、Format-Hex、Event Viewer XML/In Words、UTF-16）存放於
`tests/samples`。`ctest` 會逐一解碼並與 `tests/expected` 比對。

修改解碼輸出後重新產生 golden file：

```sh
DUMPREC_UPDATE_EXPECTED=1 ctest --test-dir build      # 然後用 git diff 檢查差異
```

## 參考規格

- UEFI Specification, Appendix N — Common Platform Error Record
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
