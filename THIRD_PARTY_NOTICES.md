# MyTerm 第三方授權與散布聲明

**繁體中文** | [English](THIRD_PARTY_NOTICES.en.md)

MyTerm 原創程式碼與文件採用 [MIT 授權](LICENSE)。第三方程式碼、字型及圖示各自適用原作者的條款。下表連到對應版本的授權原文與版權聲明。散布時請保留適用的原文。

## 主程式

Swift 套件版本見 [Package.resolved](Package.resolved)，內附的 libsodium 版本見[原生元件清單](Config/Security/native-components.json)。

| 元件與來源 | 用途 | 授權與聲明 |
|---|---|---|
| [SwiftTerm](Vendor/SwiftTerm/) | 終端機顯示與輸入 | [MIT](Vendor/SwiftTerm/LICENSE) |
| [Sparkle 2.11.2](https://github.com/sparkle-project/Sparkle/tree/2.11.2) | App 更新與驗簽 | [Sparkle 及其內附元件的授權](Licenses/Sparkle.txt) |
| [swift-sodium 0.12.0](https://github.com/jedisct1/swift-sodium/tree/0.12.0) | Swift 加密介面 | [ISC](Licenses/swift-sodium.txt) |
| [libsodium 1.0.22](https://github.com/jedisct1/libsodium/tree/1.0.22-RELEASE) | swift-sodium 隨附的加密函式庫 | [ISC](Licenses/libsodium.txt) |

## 選配的原生 RDP 桌面

一般原始碼建置將連線交給另行安裝的 Windows App。啟用原生桌面的版本會隨附下列元件。上游來源、版本和檔案摘要見[建置清單](Native/RDP/manifest.json)。

| 元件與來源 | 用途 | 授權與聲明 |
|---|---|---|
| [FreeRDP 3.35.1](https://github.com/FreeRDP/FreeRDP/tree/3.35.1) | RDP 用戶端與圖形解碼 | [Apache 2.0](Licenses/RDP/FreeRDP-WinPR.txt) |
| [WinPR 3.35.1](https://github.com/FreeRDP/FreeRDP/tree/3.35.1/winpr) | 平台相容與身分驗證 | [Apache 2.0](Licenses/RDP/FreeRDP-WinPR.txt) · [cpufeatures NOTICE](Licenses/RDP/WinPR-cpufeatures-NOTICE.txt) |
| [OpenSSL 3.5.10](https://github.com/openssl/openssl/tree/openssl-3.5.10) | TLS 與密碼學運算 | [Apache 2.0](Licenses/RDP/OpenSSL.txt) |
| [SDL 3.4.22](https://github.com/libsdl-org/SDL/tree/release-3.4.22) | 視窗、繪圖及鍵鼠輸入 | [zlib](Licenses/RDP/SDL3.txt) |
| [SDL_ttf 3.2.2](https://github.com/libsdl-org/SDL_ttf/tree/release-3.2.2) | 文字繪製 | [zlib](Licenses/RDP/SDL3_ttf.txt) |
| [FreeType 2.15.0](https://freetype.org/) | 字型處理 | 本專案採用 [FreeType License](Licenses/RDP/FreeType.txt) · [授權選項](Licenses/RDP/FreeType-options.txt) · [來源檔附加聲明](Licenses/RDP/FreeType-additional-notices.txt) |
| [Open Sans](https://github.com/FreeRDP/FreeRDP/tree/3.35.1/resources/font) | 隨 FreeRDP 3.35.1 提供的介面字型 | [SIL Open Font License 1.1](Licenses/RDP/Open-Sans.txt) |

MyTerm 修改了 FreeRDP 的 SDL3 用戶端，涵蓋連線狀態、登入及憑證視窗、沿用 OpenSSL 的本機憑證核對、鍵鼠輸入、開窗定位、垂直同步、拖曳期間的即時重繪、畫面縮放、動態解析度、純文字剪貼簿與CLIPRDR 雙向單檔複製貼上及視窗內進度。請參閱[逐檔修改聲明](Native/RDP/MyTerm-Changes.txt)、[補丁清單](Native/RDP/patches.json)及[差異檔](Native/RDP/patches/)。

This product includes software developed by the OpenSSL Project for use in the OpenSSL Toolkit.

This software is based in part on the work of the FreeType Team. Portions of this software are copyright © 2026 The FreeType Project (www.freetype.org). All rights reserved.

## 散布時應保留的資料

- **原始碼與補丁**　隨附適用的授權、版權、修改標記及 NOTICE。散布 FreeRDP 衍生檔案時，保留原作者聲明，並在修改過的檔案中清楚標示變更。詳見 [Apache 2.0 第 4 節](https://www.apache.org/licenses/LICENSE-2.0)。
- **App 與 ZIP**　依實際隨附元件提供適用的授權與署名。主程式的授權放在 `Contents/Resources/Licenses/`，SwiftTerm 授權與圖示聲明保留在 `Contents/Resources/SwiftTerm-LICENSE.txt` 及 `Contents/Resources/PlatformIcons/NOTICE.txt`。原生桌面的授權與變更資料位於 App 內的 `Contents/Helpers/MyTerm Desktop.app/Contents/Resources/Licenses/`。重新封裝時也請核對主程式的相依套件及素材。
- **上游原始封存檔與建置工具**　此儲存庫提供建置配方及補丁。若另行散布上游封存檔或 CMake 等建置工具，請一併核對各套件與所附相依的條款。
- **圖示與標誌**　請遵循[平台圖示來源聲明](Sources/MySSHClient/Resources/PlatformIcons/NOTICE.txt)及 [README 品牌素材使用條款](Resources/Readme/NOTICE.md)。各商標屬於其權利人。

散布或部署前，請依用途分別核對 [Microsoft RDP 技術授權](https://www.microsoft.com/en-us/legal/intellectualproperty/tech-licensing/programs)、[開源開發者專利承諾的適用條件](https://learn.microsoft.com/en-us/openspecs/dev_center/ms-devcentlp/d84cac00-b312-44ee-9156-23bde6477c3d)及 [Windows Server 遠端桌面服務存取條款](https://learn.microsoft.com/en-us/windows-server/remote/remote-desktop-services/rds-client-access-license)。本聲明不授予 Microsoft 的協定專利或伺服器存取權。

[回到專案介紹](README.md) · [建置與維護](DEVELOPMENT.md)
