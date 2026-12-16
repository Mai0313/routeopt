<div align="center" markdown="1">

# routeopt

[![Crates.io](https://img.shields.io/crates/v/routeopt?logo=rust&style=flat-square&color=E05D44)](https://crates.io/crates/routeopt) [![Crates.io Downloads](https://img.shields.io/crates/d/routeopt?logo=rust&style=flat-square)](https://crates.io/crates/routeopt) [![npm version](https://img.shields.io/npm/v/routeopt?logo=npm&style=flat-square&color=CB3837)](https://www.npmjs.com/package/routeopt) [![npm downloads](https://img.shields.io/npm/dt/routeopt?logo=npm&style=flat-square)](https://www.npmjs.com/package/routeopt) [![PyPI version](https://img.shields.io/pypi/v/routeopt?logo=python&style=flat-square&color=3776AB)](https://pypi.org/project/routeopt/) [![PyPI downloads](https://img.shields.io/pypi/dm/routeopt?logo=python&style=flat-square)](https://pypi.org/project/routeopt/) [![rust](https://img.shields.io/badge/Rust-stable-orange?logo=rust&logoColor=white&style=flat-square)](https://www.rust-lang.org/) [![tests](https://img.shields.io/github/actions/workflow/status/Mai0313/routeopt/test.yml?label=tests&logo=github&style=flat-square)](https://github.com/Mai0313/routeopt/actions/workflows/test.yml) [![code-quality](https://img.shields.io/github/actions/workflow/status/Mai0313/routeopt/code-quality-check.yml?label=code-quality&logo=github&style=flat-square)](https://github.com/Mai0313/routeopt/actions/workflows/code-quality-check.yml) [![license](https://img.shields.io/badge/License-MIT-green.svg?labelColor=gray&style=flat-square)](https://github.com/Mai0313/routeopt/tree/main?tab=License-1-ov-file) [![PRs](https://img.shields.io/badge/PRs-welcome-brightgreen.svg?style=flat-square)](https://github.com/Mai0313/routeopt/pulls)

</div>

Route Optimizer (`routeopt`) 是一款跨平台 CDN 路線優化工具，內建支援滑鼠操作的 TUI 與動態作業系統防火牆封鎖機制。

其他語言: [English](README.md) | [繁體中文](README.zh-TW.md) | [简体中文](README.zh-CN.md)

## 重點特色

- 支援同時監測多個目標程式與自訂連接埠的 TCP 連線，並探測各 CDN 節點的延遲、抖動與連通率。
- 透過原生作業系統防火牆動態封鎖高延遲或不穩定的 CDN 節點（Windows 使用 WFP 單一程式過濾規則，macOS 使用 `pf` anchor 規則，Linux 使用 `nftables` table）。
- 僅於前景執行且封鎖與冷卻皆限定於單次執行階段，不安裝背景常駐服務或開機自動啟動；結束或關閉終端機時會自動釋放本次建立的所有防火牆規則，下次啟動維持乾淨狀態。
- 無介面核心與平台層 (`src/core/`、`src/platform/`) 與 TUI (`src/tui/`)、CLI (`src/cli/`) 完全分離，方便未來擴充桌面 GUI。
- 支援 `--dry-run` 模式，在不修改系統防火牆規則的情況下觀察連線與探測結果。

## 安裝方式

預編譯執行檔與套件庫（GitHub Releases、crates.io、npm 與 PyPI）會在推送 `v*` 標籤時發佈。在首次發佈前，請先透過 Cargo 從原始碼建置：

```bash
git clone https://github.com/Mai0313/routeopt.git
cd routeopt
cargo build --release --locked
```

發佈後也可透過 Cargo、npm 或 PyPI 安裝 `routeopt` 指令：

```bash
cargo install routeopt
# 或
npm install -g routeopt
# 或
uv tool install routeopt
```

## 使用方式

```bash
# 啟動支援滑鼠操作的 Compact TUI（實際封鎖在 Windows 需要系統管理員權限，在 macOS、Linux 需要 root；啟動時會透過 UAC 或 sudo 要求）
routeopt --target douyin

# 僅監測連線與延遲探測，不寫入防火牆規則
routeopt --target douyin --dry-run

# 同時監測多個目標程式與自訂連接埠
routeopt --target douyin --target bilibili --port 443 --port 8443

# 以無介面模式執行，將引擎事件即時輸出至標準輸出
routeopt --target douyin --headless

# 單次探測指定 IP（預設 443）或 IP:PORT 的 TCP 延遲與抖動，不修改防火牆規則
routeopt --probe 1.1.1.1
routeopt --probe 1.1.1.1:8443

# 顯示版本與建置資訊
routeopt --version
```

### CLI 參數

| 參數                       | 說明                                                                                  |
| -------------------------- | ------------------------------------------------------------------------------------- |
| `-V`, `--version`          | 顯示建置版本資訊並結束。                                                              |
| `--dry-run`                | 監測連線與探測節點，但不修改作業系統防火牆規則。                                      |
| `--headless`               | 不啟動互動式 TUI，改為將引擎事件即時輸出至標準輸出。                                  |
| `-t`, `--target <NAME>`    | 要監測的目標程序名稱（可重複指定，覆寫 `config.json` 中的 `targets`）。               |
| `--app-path <TARGET=PATH>` | 為單一程式防火牆過濾明確指定目標執行檔路徑（可重複指定）。                            |
| `-p`, `--port <PORT>`      | 要監測的遠端 TCP 連接埠（可重複指定，預設為 `443`）。                                 |
| `--config-dir <DIR>`       | 覆寫存放 `config.json` 的設定目錄（僅保存偏好設定，不會沿用前次封鎖狀態）。           |
| `--max-latency <MS>`       | 覆寫最大延遲門檻（毫秒，預設為 `150`）。                                              |
| `--max-jitter <MS>`        | 覆寫最大抖動門檻（毫秒，預設為 `100`）。                                              |
| `--cooldown <MIN>`         | 覆寫本次執行階段的節點封鎖冷卻時間（分鐘，預設為 `30`）。                             |
| `--probe <IP[:PORT]>`      | 對 `IP`（預設埠 `443`）或 `IP:PORT` 執行單次 TCP 探測，不修改防火牆規則也不啟動 TUI。 |
| `--no-auto-block`          | 啟動時先暫停自動封鎖。                                                                |
| `--no-ipv6`                | 停用 IPv6 連線監測與封鎖。                                                            |
| `--no-elevate`             | 未以系統管理員或 root 權限啟動時，不要求提權。                                        |

### TUI 滑鼠與快捷鍵

Compact TUI 支援四大分頁（`Monitor`、`Subnets`、`Events`、`Settings`）完整滑鼠操作與鍵盤快捷鍵：

| 操作                          | 功能                                                                                   |
| ----------------------------- | -------------------------------------------------------------------------------------- |
| 滑鼠點擊                      | 切換分頁、選取節點列、點擊表頭排序、切換過濾條件、操作 Inspector／子網按鈕與設定開關。 |
| 滑鼠滾輪                      | 捲動目前分頁的節點清單、子網清單或事件日誌。                                           |
| `1`-`4` / `Tab` / `Shift+Tab` | 切換 `Monitor`、`Subnets`、`Events` 與 `Settings` 分頁。                               |
| `Up` / `k`, `Down` / `j`      | 在目前清單中上下移動選取項目或捲動。                                                   |
| `Space`                       | 切換自動封鎖開關（`ACTIVE` / `PAUSED`）。                                              |
| `u` / `b` / `r`               | 手動解除封鎖／手動封鎖／重新探測選取節點（於 `Subnets` 分頁則為解除／隔離子網）。      |
| `c`                           | 清除本次執行階段全部進行中的防火牆規則與冷卻計時。                                     |
| `6` / `s`                     | 切換 IPv6 監測／切換子網隔離（IPv4 `/24`、IPv6 `/48`）。                               |
| `+` / `=` / `-`               | 以 `25ms` 為單位調高或調低最大延遲門檻。                                               |
| `a` / `p`                     | 於 `Settings` 分頁新增自訂目標程序名稱或自訂 TCP 連接埠。                              |
| `?` / `Esc`                   | 開啟或關閉說明視窗；`Esc` 僅關閉視窗或輸入框，不會退出程式。                           |
| `q` / `Ctrl+C`                | 安全結束程式並立即釋放本次建立的所有防火牆規則。                                       |

## 版本資訊

執行檔會透過 `build.rs` 自動嵌入建置時期的 Git 標籤、提交數、短雜湊、工作目錄狀態，以及 Rust 與 Cargo 版本。

輸出範例：

```text
routeopt v0.1.0-2-gf4ae332-dirty
Built with Rust 1.99.1 and Cargo 1.99.1
```

## Docker

```bash
docker build -f docker/Dockerfile --target prod -t ghcr.io/mai0313/routeopt:latest .
docker run --rm ghcr.io/mai0313/routeopt:latest --version
```

## 開發

開發環境設定、常用指令、測試、程式碼規範、CI 與發佈流程請參閱 [CONTRIBUTING.md](./.github/CONTRIBUTING.md)，架構邊界與執行時期規範請參閱 [AGENTS.md](AGENTS.md)。

## 授權

MIT（詳見 [LICENSE](LICENSE)）。
