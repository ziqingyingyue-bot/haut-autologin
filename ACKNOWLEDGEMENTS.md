# 致謝與第三方引用

感謝所有讓這個小工具得以運作的語言、執行環境、作業系統與公共知識。本專案**沒有引入任何第三方 Python 套件、二進位函式庫或他專案的原始碼**；下列為執行環境、平台 API、可選工具與規範承認。

## 使用到的語言、平台與文件

| 名稱 | 連結 | 在本專案中的角色 | 授權／性質 |
|---|---|---|---|
| **Python**（≥ 3 標準函式庫） | [python.org](https://www.python.org/) · [GitHub](https://github.com/python/cpython) | 核心認證邏輯、Tkinter 桌面介面、HTTPS／HTTP、雜湊、HMAC、檔案與執行緒等；`haut_autologin.py` 與 `haut_desktop.py` 未匯入任何第三方 PyPI 套件 | [PSF License Agreement](https://docs.python.org/3/license.html) |
| **Tcl/Tk 與 Python Tkinter** | [Tcl/Tk](https://www.tcl.tk/) · [Python tkinter 文件](https://docs.python.org/3/library/tkinter.html) | Windows 桌面 GUI 的視窗、按鈕、狀態與滾動日誌 | Tcl/Tk 的 BSD 風格授權；Tkinter 隨 Python 提供 |
| **Microsoft Windows DPAPI**（`crypt32` 的 `CryptProtectData`／`CryptUnprotectData`） | [CryptProtectData 文件](https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) · [CryptUnprotectData 文件](https://learn.microsoft.com/windows/win32/api/dpapi/nf-dpapi-cryptunprotectdata) | 可選的「下次啟動自動登入」功能用使用者帳戶範圍的 DPAPI 加密本機 `credentials.bin` | Windows 作業系統 API，隨 Windows 提供 |
| **Windows API／Shell（ctypes）** | [ctypes 文件](https://docs.python.org/3/library/ctypes.html) | 呼叫 DPAPI、視窗與圖示等系統能力；不需要編譯原生擴充 | Python 標準庫與 Windows 平台 |
| **Srun Portal 認證流程** | 校園網 Portal 頁面與其前端通訊流程 | 本工具依公開頁面可觀察到的 Srun 認證流程完成個人帳號登入，未內嵌或分發供應商程式碼；Srun 等名稱與商標歸原權利人所有 | 互操作性目標，非本專案隨附元件 |

## 可選環境（不隨倉庫分發）

- **Termux／Termux:API**：[Termux](https://termux.dev/) · [Termux:API](https://wiki.termux.com/wiki/Termux:API)。若在 Android 上以 Termux 執行核心 CLI，可選擇安裝公開版 Termux 與 Termux:API 取得 Wi-Fi SSID／定位能力；本倉庫不分發其 App 或程式碼，相關授權與隱私政策歸各自專案。
- **Microsoft Edge／Google Chrome**：桌面版「登入成功後關閉認證頁」可選呼叫本機既有瀏覽器開啟 Portal；瀏覽器不隨本專案分發，名稱與權利歸各自公司。
- **PyInstaller 或同類打包工具**：若你自行建置 Windows 免安裝 EXE，可能會使用第三方打包器；本倉庫只提供 Python 原始碼，不包含這些工具或其產物，請依所選工具的授權使用。

## Windows 內建元件與頭像

- `haut.ico` 為本專案使用之圖示；若你另行打包，請保留原專案與第三方工具的必要聲明。
- 感謝 Python Software Foundation、Tcl/Tk 社群、Windows 平台開發者，以及所有投入 Srun／校園網認證互通性研究、分享 HTTP 認證流程知識的開發者。本專案未複製第三方滲透或繞過工具，只使用使用者自己的帳號完成認證。

## 獨立性與免責聲明

- 本專案不是河南工業大學、HAUT 資訊部門、Srun 或任何上游專案的官方產品，與其無隸屬、合作或背書關係。
- 專案不包含任何學號、密碼、門戶密碼或 API Key；請只在自己的帳號與已授權裝置上使用，並遵守校園網使用規範。
- 本專案原創源碼與文件以 [PolyForm Noncommercial License 1.0.0](LICENSE) 提供，**僅限非商業用途、禁止商用**。第三方名稱、平台 API 與工具仍依各自權利與條款。
