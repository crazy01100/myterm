# MyTerm 開發與發布指南

**繁體中文** | [English](DEVELOPMENT.en.md)

本文件說明如何在不影響正式版 MyTerm 的前提下，測試原始碼、建立候選版並準備發布。所有建置腳本都保存在 GitHub，讓新的 checkout 不需要依賴特定 AI 工具或本機操作紀錄，也能重現相同流程。

## 環境與產物隔離

| 用途 | checkout 內固定輸出 | 說明 |
|---|---|---|
| 正式版 | `/Applications/MyTerm.app` | 日常使用的穩定版本；開發腳本不會修改或取代它。 |
| 本機測試版 | `build/dev/MyTerm Dev.app` | 日常功能開發與人工驗證；每次建置都更新這個固定位置，並使用獨立 Bundle ID、Application Support 與本機保管庫 Keychain service。 |
| 候選版 | `build/candidates/MyTerm-<version>-build-<build>/MyTerm.app` | RC／正式發布前的不可混用候選 App。 |
| 發布資產 | `build/releases/MyTerm-<version>-build-<build>/` | GitHub Draft Release 使用的五個版本化檔案。 |

不得建立或使用 `build/MyTerm.app`。這個無版本、無通道的路徑容易讓已執行的舊 App 與磁碟上的新 App 混淆，因此建置與驗證腳本都會拒絕它。

`build/` 內所有 App、ZIP、測試結果與發布資產都可由原始碼重建，已由 Git 排除。它是開發與發布進行期間的暫存工作區，不是正式成品的長期本機備份；正式版完成 GitHub Release、Cloudflare 部署、App 內更新及人工功能驗收後，以 GitHub Release 的五項資產為權威保存來源並清除整個 `build/`，下次開發再由腳本建立。

上述位置是原始碼 checkout 內的建置與自動驗證規則，不是 App 執行時的硬編碼依賴。將已驗證的 `MyTerm Dev.app` 交給另一台 Mac 人工測試時，可放在任一穩定、可寫入的本機資料夾；建議放在 `~/Applications/MyTerm Dev.app`，不必建立 `Documents/MySSHClient/build/dev/` 專案目錄。測試資料隔離來自 App 內的開發 Bundle ID、Application Support 目錄與 Keychain service，而不是 `.app` 所在位置。外部測試仍應記錄實際路徑並核對版本、Build、Bundle ID 與簽章，且不得覆蓋 `/Applications/MyTerm.app`。

Google 登入也必須按建置通道隔離。Dev／Update Lab 不得查詢或匯入正式版早期 Keychain session；第一次執行具隔離修正的版本時，只會清除該測試通道自身過去可能誤匯入的 refresh token，正式版 session 不受影響。完成這次一次性清理後，測試者在 Dev 主動登入的帳號會保留於 Dev 自己的保管庫，後續重建同通道 App 不會重複登出。

## 開發需求

- Apple Silicon Mac（arm64）
- macOS 27 或更新版本
- Xcode 27 或相容的 Command Line Tools
- 專案鎖定的 Swift Package 相依套件

### 原生 RDP 建置

`scripts/security-app-licenses.py` 在簽章前加入主程式的授權檔。`Config/Security/app-licenses.json` 固定原文摘要及對應的套件鎖檔。升版時先核對上游授權、署名與內容差異，再同步清單及政策證據。使用 `verify-app.sh`、`package-app.sh` 和簽署資產驗證流程分別檢查 App、解壓副本及已驗簽的 ZIP。測試涵蓋兩種桌面建置與 1.x 歷史簽章相容性。

使用 Apple Silicon、macOS 27 或更新版本及 macOS 27 SDK。SwiftUI 巨集有需要時，Swift 部分可改用 SDK 26.5，兩個執行檔的最低系統仍為 27.0。請先備妥專案 Python 及 Swift 相依，儲存 Dev 工作並退出正式 App。即使只建置不啟動，Dev 腳本也會先關閉原有 Dev。

```sh
./scripts/project-python.sh -I -B scripts/security-rdp.py check
./scripts/project-python.sh -I -B Native/RDP/build.py fetch
./scripts/project-python.sh -I -B Native/RDP/build.py verify
MYTERM_DEV_LOCAL_ONLY=1 MYTERM_NATIVE_RDP=1 ./scripts/run-dev-app.sh --build-only \
  --version 2.0.0-dev.1 --build "$(date '+%Y%m%d%H%M%S')"
```

`fetch` 將六份固定的上游封存檔存入 `.build/rdp-release/cache`。離線重建時可私下保存這六份原檔，在新目錄放到相同位置後重新執行 `verify`。桌面元件在斷網環境編譯。SwiftPM 與安全檢查另有準備條件。如只想重建桌面元件，可將 `verify` 換成未用過的目錄名稱，例如 `local-check`。每次使用空目錄。

一般原始碼建置保留 Windows App。標準簽章候選由 `prepare-release-build.sh` 啟用原生元件，Update Lab 維持隔離。封裝前與解壓後核對 Build、arm64、最低系統、函式庫、授權聲明、隔離設定、簽章與主程式內的摘要。核對失敗時停止交付。變更來源鎖或補丁時，需重新審閱、重建並完成[安全驗證](SECURITY_MAINTENANCE.md)。

升級 FreeRDP 時比對標籤、封存檔及 WinPR 來源，逐項核對補丁在兩版的原始內容，保留上游修正。封裝與 `RDPDesktopProcess.swift` 的元件版本須同步變更。先在同一工具鏈做兩次乾淨離線重建，才審閱功能判定證據。本機建置收據不授予發布權限。詳見[原生元件適用性](SECURITY_MAINTENANCE.md#原生元件適用性)。

完成離線原生建置後，在專案根目錄執行 `zsh SelfTests/run-rdp-text.sh <建置標籤>`。測試使用該次套用補丁後的原始碼、模擬通道和獨立剪貼簿。逐一核對雙向文字、多行和長文直接貼上、模擬密碼的單次交付與清除、逾時及錯誤回應。另需透過 Dev 實測選單、快捷鍵、前景切換及遠端政策。

執行 `zsh SelfTests/run-rdp-display.sh <建置標籤>` 驗證單一桌面的尺寸上限、拖曳合併、按鍵延後、逾時與座標。用本機回送端分別核對 Metal 與 CPU 的遠端尺寸與新畫面。僅有視窗縮放不能證明遠端已重新排版。

### Swift 建置工具檢查

[SwiftPM 6.4](https://docs.swift.org/latest/documentation/packagemanagerdocs/6.4/) 預設使用 Swift Build。App 建置和隔離測試共用 `scripts/swift-build-common.sh`，以 Swift 5 語言模式和 arm64 macOS 27.0 目標檢查 SwiftUI 的 `@State`。只有未指定 SDK，且預設 SDK 27.2 缺少 `SwiftUIMacros` 時，才會嘗試本機已有的 macOS 26.5 SDK。明確指定的 SDK、其他探測錯誤或建置失敗都直接停止。可為單次命令設定 `SDKROOT` 或 `DEVELOPER_DIR`，無須全域切換。只裝相容的 Command Line Tools 和 SDK 即可完成這條建置路徑。

標準腳本以同一組 SDK、架構、組態、鎖檔及工作目錄參數建置並查詢 `--show-bin-path`。Release 從 `.build-app` 內的查詢結果封裝，Debug 測試依當次模組與物件檔布局連結，兩者都不搜尋舊快取。輸出不明確、越界或資源不符時停止。SwiftTerm 將 `Shaders.metal` 原樣複製，使用 Metal 時可由裝置在執行期編譯。這條路徑無須離線 Metal 編譯器。

需要純本機 Dev 時，在既有 `scripts/run-dev-app.sh` 命令前加上 `MYTERM_DEV_LOCAL_ONLY=1`。這只會在 development 建置排除兩份 Firebase／同步設定與代管服務提示，不會更改本機設定檔或候選版。使用者仍須先關閉正式版。

只需診斷 Release 編譯時，若已安裝 macOS 26.5 SDK，且 `swift build --help` 仍列出 `native`，可在專案根目錄執行下列命令。這個建置引擎已標示棄用，僅供相容性檢查。正式封裝與簽章仍須另行驗證。

```sh
sdk="$(xcrun --sdk macosx26.5 --show-sdk-path)" &&
  SDKROOT="$sdk" swift build --build-system native --sdk "$sdk" -c release --arch arm64 \
    --scratch-path .build/arm64-check --disable-automatic-resolution
```

### 終端元件來源

SwiftTerm library runtime 隨原始碼保存於 `Vendor/SwiftTerm`，包含標籤分色、黑白文字對比與 macOS 拖選起點的局部修正；它不是建置快取。一般建置不需下載 fork 或手動修改 `.build/checkouts`。上游 revision、MIT 授權、顯示／選取及傳送診斷差異與更新程序見 [SwiftTerm 來源說明](Vendor/SwiftTerm/UPSTREAM.md)。`Package.resolved` 只鎖定其餘遠端依賴。

升級終端元件前，取得該說明指定 revision 的 upstream Git checkout，再執行 `bash scripts/verify-swiftterm-vendor.sh /path/to/upstream-checkout`；它會比對完整 runtime 清單、未修改檔案及授權，列出兩個 renderer 檔案與 LocalProcess 的差異供審查。更新後需執行完整測試、全新 scratch build、Dev 互動與封裝資源驗收。App 會附上 `SwiftTerm-LICENSE.txt`。

`SelfTests/TerminalMouseSelectionTests.swift` 由 `run-tests.sh` 納入既有隔離回歸入口，對離屏 SwiftTerm View 送入起始／拖曳／釋放事件，核對反白範圍與複製內容，包括跨格、反向、中文、折行、scrollback、焦點取消、連結及 TUI 回報；不啟動 process。合成事件不能代替觸控板三指拖曳與一般按住拖曳的 Dev 驗收，亦須檢查分割窗格、捲動、縮放與複製貼上。

Firebase、OAuth、Cloudflare、Sparkle 私鑰與 code-signing 私鑰都不是一般本機建置的必要原始碼，也不得提交至 Git。

## 雲端功能建置模式

| 目標 | Firebase／OAuth 設定 | 結果 |
|---|---|---|
| 一般本機開發 | 不需要 | SSH、Terminal、Serial、SFTP 與本機資料功能可完整使用；Google 登入與同步會顯示尚未設定 |
| 自行建置並啟用同步 | 使用開發者自己的 Firebase／Google Cloud 專案 | 可驗證 Google 登入、Firestore Rules 與跨裝置端對端加密同步 |
| 官方發布 | 僅由維護者在安全本機提供正式設定 | 不得從 repository、範例檔或 CI 推導／取得正式設定 |

自架雲端功能的 Firebase Console、Google Desktop OAuth、Firestore、設定產生、Rules 部署與驗收步驟見 [Firebase 自架同步設定](FIREBASE_SETUP.md)。實際設定固定放在被 Git 排除的 `Config/Local/`；公開 repository 只保存無真實值的範例、Rules、Indexes 與安全部署工具。

## 自行建置與發行界線

沒有 `Config/Local/` 的 checkout 不會帶入維護者雲端設定，也沒有預設更新 feed。修改或獨立發行 App 時應提供自己的服務、更新來源與簽章，不應讓自訂版本接回維護者的更新鏈。現有安裝包內的桌面 client 設定不能作為服務端秘密，界線見 [Firebase 設定](FIREBASE_SETUP.md)。

Git 歷史清理會改變 commit／tag 的識別，並可能影響 PR 差異與簽署 feed 的來源綁定；不得為了遮蔽路徑、公開公鑰或一般識別資訊直接重寫歷史或替換已簽署資產。需要清理真正敏感內容時，另行審查歷史引用與更新鏈。

## 介面文字原則

新增功能時，畫面預設只顯示必要標籤、操作、實際資料與狀態。將教學、設定原理與固定說明寫在使用文件，避免在控制項下方加入常駐說明或另開提示視窗。保留輸入提示、輔助使用標籤、錯誤與復原操作，以及使用者做決定時需要的確認和風險警告。驗收時檢查各種操作狀態，避免空列、孤立圖示與多餘分隔線。

## 主機表單與 RDP 開發驗證

以 `zsh scripts/run-rdp-profile-tests.sh` 及 `zsh scripts/run-sync-reliability-tests.sh` 測試本機啟動與帳號還原。覆蓋舊版首次連網、離線重開、帳號切換、撤銷、密碼與歷史隔離，以及回線後的加密合併。用 Dev 驗收時先讓帳號成功還原一次，再重新開啟，核對主機和快速操作的清單。不需連線正式主機。

執行 `scripts/run-rdp-profile-tests.sh` 及 `scripts/run-sync-reliability-tests.sh` 核對首次合併、帳號切換與同步排程。雙 Mac 以同一測試帳號驗收，建立不填遠端帳號的 RDP 主機，讓編輯端保持作用中，確認 `localChange` 同一輪的 RDP 和整輪完成。接收端回到前景核對後反向測試。若舊版留有未合併的本機主機，先保留，確認它們不會自行上傳或阻止成功時間更新。

主機草稿及搜尋回歸分別見 `SelfTests/HostEditorTests.swift` 與 `SelfTests/QuickActionTests.swift`，已納入既有隔離測試。Dev 驗收時來回切換 SSH、RDP，核對視窗與共用欄位的位置、各自預設及自訂埠號、帳號、切換後的密碼清除與已存卡片的協定鎖定。搜尋 Windows 時，僅實際可搜尋欄位包含該字的 RDP 卡片應出現。

日常本機驗證使用隔離 Dev。設定 MYTERM_DEV_LOCAL_ONLY=1 可省略雲端設定。外部 RDP 連線使用 Microsoft Windows App 的 macOS 版本，不依賴其檔名。用合成資料執行 scripts/run-rdp-handoff-tests.sh 及 scripts/run-rdp-profile-tests.sh。前者加 --inspect-client 可在已登入的桌面核對 Microsoft 簽章與所支援的檔案格式，不開啟連線。兩組離線測試均納入完整隔離回歸。

具備原生元件的 Dev 需另驗證桌面標題、開窗、憑證拒絕時零次取用、原生帳密欄位、直接登入與取消。用隔離的測試保管庫核對重開、換帳號、改目標、拒絕與移除。確認 Windows App 交接不含密碼。建置入口只在選用原生元件時核對本機封裝及摘要。

以合成憑證在深淺色下驗證鎖頭與 App 圖示、實際目的地、初始收合、展開與收合、完整指紋、當地時間以及變更警告。測試取消、Esc、Return、關閉和僅此次繼續，並確認更新桌面元件後重新驗簽及核對固定摘要。

在開發 Mac 執行 `zsh SelfTests/run-rdp-trust.sh`，使用臨時加密保管庫與獨立測試鑰匙圈項目。驗證記住、取消、換證、封鎖與忘記。另以本機回送確認更換自簽憑證或受信任鏈時，均在讀取密碼前停止。舊版無法執行本機指紋及封鎖判定，回退時停用原生連線路徑。

用 `zsh SelfTests/run-rdp-files.sh` 核對本機檔案及訊息，再用 `zsh SelfTests/run-rdp-file-channel.sh <build-label>` 對已驗證的桌面建置測試雙向 CLIPRDR。以兩個程序驗證雙向 ⌘C／⌘V、無額外確認、焦點不變、短傳輸不閃現、雙向進度與完成回執、暫存到期及 Finder 已貼上檔案保留。核對兩端摘要、更換剪貼簿、取消、斷線、撤銷及重啟清理。實機須確認拋棄式檔案與測試目的地。

原生 Logs 驗證使用 SelfTests/RDPLogSyncTests.swift。執行 scripts/run-rdp-profile-tests.sh 核對離線合併、舊資料、目標變更、來源與狀態。再依 Firebase 設定執行 --emulator，確認不可變密文及雙向排序。若本機模擬器缺少 HTTP Date，先驗證一般程式拒絕該次同步，再由限定本機測試的時鐘驗證傳輸。雙 Mac 實測需分別確認來源名稱、失敗不置頂、正常及中斷後同步、⌘K、搜尋和焦點。

實際登入只在本人指定的測試主機進行。驗收新增、編輯、分類、快速操作、外部開啟與取消、帳號、重啟、刪除，以及登入資訊與 SSH／SFTP 的原有行為。另依 [Firebase 設定](FIREBASE_SETUP.md) 操作本機雙端加密同步驗證。檢查後不要把測試主機、帳密或私人截圖放入問題追蹤。

## 日常開發流程

本機 Terminal 路徑拖放的限定回歸入口為 `zsh scripts/run-local-terminal-file-drop-tests.sh`，亦接入 `run-tests.sh`。使用私有 pasteboard、離屏 AppKit／SwiftTerm 與僅輸出引數的 zsh／bash 測試，涵蓋特殊檔名、整批拒絕、窗格身分／生命週期、提示與終端模式、bracketed paste；不讀正式資料、不啟動 MyTerm 或執行漏洞案例。實際 Finder 拖放及共享窗格／SFTP 互動仍須 Dev 驗收。

啟動MyTerm Dev前必須先確認正式版已退出。若`/Applications/MyTerm.app`仍在執行，立即停止Dev流程並提醒「退出所有工作並關閉正式版本」，由使用者自行關閉；工具不得代為終止正式版。使用者回覆後仍須重新查核程序，不靠等待或口頭確認推定已退出。

`run-dev-app.sh`在任何Dev關閉／建置動作前及建置後即將啟動前，均透過`check-dev-launch.py`唯讀核對程序；查詢失敗亦停止。不得用直接open、Finder或會自動啟動App的Computer Use繞過。外部測試Mac也應先由使用者關閉正式版；這是開發啟動順序，不是App路徑限制。可在等待期間執行不啟動App的隔離測試。

門檻回歸使用`./scripts/project-python.sh Tests/Security/test_dev_launch_gate.py`，包含暫存runner實測正式版阻擋及建置期間開啟正式版的情境，不啟動或終止真實正式App。

Dev 版本採「預計正式版本-dev.序號」，例如 `1.0.22-dev.1`、`1.0.22-dev.2`；不要以通用 `0.0.0-dev.*` 代替功能測試交付版本。`CFBundleVersion` 仍使用每次建置獨立且遞增的時間戳，版本名稱不取代 Build 或通道隔離。本文版本僅為命名範例，實際建置時須依當次目標版本調整。

同步可靠性回歸可獨立執行 `zsh scripts/run-sync-reliability-tests.sh`，完整 `scripts/run-tests.sh` 亦包含它。測試使用臨時目錄、獨立 UserDefaults、人工後端結果及縮短的排程時間，驗證真實協調層的單一週期、帳號世代與 JSON 保存失敗恢復，不連正式雲端。另以真實 `CloudAccountStore` 配合僅存在測試執行檔的合成登入／Keychain 依賴，驗證離線冷啟動、週期前不重試、下一輪登入及資料同步、single-flight、停用／登出／憑證失效與舊回應丟棄。加密測試另驗證既有保管庫可在未開啟 Settings 時初始化。

雙機人工自動同步驗收需使用獨立測試 Google 帳號、相同已驗證 Dev Build；不可按「立即同步」代替啟動、前景週期或離線恢復測試。先不開設定驗證啟動路徑，之後才從「帳號與同步 → 診斷資訊 → 複製同步執行記錄」取得遮蔽後的階段證據。記錄兩台實際 App 身分、觸發與耗時；持續前景至少覆蓋三個 5 分鐘週期。單機加速測試不代表雙機實傳驗收完成。

快速操作的搜尋、結果 ID、快捷鍵遷移、臨時 SSH 位址解析與密碼綁定政策案例位於 `SelfTests/QuickActionTests.swift`；`SelfTests/main.swift` 另驗證 SSH 參數及臨時連線的稽核紀錄模型，由下列隔離入口一併執行。面板外觀／焦點、中文組字、快捷鍵錄製、主視窗拖放，以及實際 SSH 驗證／取消／重新連線，仍須在 Dev 進行互動驗收。

主機頁 SFTP 入口的目標重用、切換確認、帳號輸入取消及 inventory／連線狀態變動測試位於 `SelfTests/SFTPHostOpeningTests.swift`，由相同隔離入口執行。測試使用真實協調器與合成連線狀態，不連遠端或讀取憑證；實際傳輸保護、目錄保留與共享工作區操作仍須在 Dev 驗收。

SFTP傳輸取消／暫存覆蓋／單一排程與時間模型的回歸可執行 `zsh scripts/run-sftp-transfer-tests.sh`，亦納入完整隔離入口。假伺服器只操作UUID暫存根目錄，測試涵蓋不支援extension、錯誤版本、取消後同連線可用、未取得暫存目錄所有權時不清理、commit回應遺失與process退出；可用時亦以本機原生 OpenSSH sftp-server 測試暫存資料的替換與遞迴傳輸，不建立遠端 SSH 連線。真正的大檔傳輸、取消、覆蓋提示及全寬傳輸區仍須在Dev人工驗收。
終端模式防護另由完整隔離入口執行SnippetTerminalModeTests，使用真正SwiftTerm renderer驗證普通buffer的游標隱藏／恢復、分段序列、替代buffer、滑鼠模式、shell誤擋與soft reset。真人須重測top／vim進入與退出；不得把布林值模型測試當成實際程式驗收。

常用指令庫隔離檢查：`zsh scripts/run-command-snippet-tests.sh`，亦納入完整隔離入口；以暫存資料驗證保存／重開／保存失敗、損壞檔保留、輸入限制、目標世代及快捷鍵。實際Dev須驗收右側面板開關、左右／上下分割目標自動跟隨、搜尋／預覽不改目標、關閉／重連失效與重新點選恢復、重排／合併／拆分、PTY resize、單行僅填入不執行、多行複製及文字欄位的原生複製貼上。

指令同步專項使用`zsh scripts/run-snippet-sync-tests.sh`，亦納入完整隔離入口，使用兩份獨立本機資料、合成金鑰、記憶體雲端及攔截的REST回應驗證衝突、CAS前置條件、斷線重試、帳號切換與遷移。Rules另以`./scripts/project-node.sh --npm run test:firestore-rules`驗證；若8080被使用，使用獨立暫存設定與可用本機埠，測試讀取FIRESTORE_EMULATOR_HOST，不停止他人的程序。先部署相容的新增Rules，再發布App；部署前須核對目標專案及差異。雙Mac驗收包含新增／修改／刪除、離線衝突、重開保存與舊版原同步共存，不能以記憶體測試取代。

假 SFTP 伺服器也必須使用專案驗證過的 Python：`run-sftp-security-tests.sh` 將 `project-python.sh` 選出的直譯器路徑傳給 Swift 測試，包含預先取消案例；缺少啟動 PID 會使測試失敗。不要在測試內另行寫死系統 Python。

SFTP外部編輯回存的專項測試為 `zsh scripts/run-sftp-edit-tests.sh`，亦納入下方完整隔離入口。它使用本機原生SFTP子程序、假伺服器及獨立草稿，驗證內容衝突、權限保留、連續儲存、斷線／重啟及未知結果恢復；不連線真實主機。預設App／自行選App開啟、真實編輯器儲存、退出提示及SFTP共享介面仍須在Dev以可拋棄檔案人工驗收。

快取生命週期測試涵蓋主動關閉／切換、最後磁碟核對、同大小／mtime及原子替換、其他連線與舊工作隔離、未完成彙整、取消結束、未知結果、無法保存紀錄及清理中途失敗／重啟／重試。清理測試僅使用測試程序建立的可拋棄草稿；不得直接刪除既有Dev或正式資料來驗證。

先執行自動測試：

回存準備測試另涵蓋慢速下載／核對進度、兩階段取消、跨視窗去重、忙碌訊息、取消後同連線重開與僅本機副本取消；以稀疏4GB合成檔及本機假伺服器驗證阻塞時可中斷，不需下載使用者大型日誌。

```sh
./scripts/project-python.sh scripts/run-isolated-tests.py
```

需要人工驗證 App 行為時，使用固定的測試版入口：

```sh
./scripts/run-dev-app.sh \
  --version 1.0.22-dev.1 \
  --build "$(date '+%Y%m%d%H%M%S')"
```

這個入口會：

1. 只關閉目前從 `build/dev/MyTerm Dev.app` 執行的測試版。
2. 在相同固定位置重新建置。
3. 驗證版本、Build、Bundle 與簽章。
4. 啟動測試版並核對實際執行路徑。

若只需要確認編譯與 App bundle，不需要啟動畫面：

```sh
./scripts/run-dev-app.sh \
  --version 1.0.22-dev.1 \
  --build "$(date '+%Y%m%d%H%M%S')" \
  --build-only
```

純文件、註解或操作說明修改不需要建立或啟動測試 App；確認連結、腳本語法與 Git diff 即可。

功能驗證完成後，再提交並推送原始碼。在主要開發 Mac 不要把 `build/dev/MyTerm Dev.app` 搬到系統的 `/Applications`，也不要用測試版覆蓋正式版；這不限制外部測試 Mac 使用前述建議的使用者目錄 `~/Applications/MyTerm Dev.app`。

SFTP 排序／搜尋回歸可執行 `zsh scripts/run-sftp-list-tests.sh`，並已納入標準隔離測試入口。使用獨立 UserDefaults、暫存檔案及假 SFTP 子程序，驗證四欄排序、缺值／同值、Unicode 搜尋、選取收斂、目錄切換及左右偏好保存；實際欄頭點擊、深淺色標示、窄窗與拖放仍需 Dev 驗收。

### Firebase 開發工具相容性

開發工具需 Node.js 24 LTS（本專案固定 24.24.0）及 Python 3.12 以上。每次乾淨安裝後，請在專案根目錄核對 Firebase 工具。執行模擬器前先依[隔離 Java 說明](#apple-silicon-的隔離基底與-java)準備 JDK 25。

```sh
./scripts/project-node.sh --npm ci --ignore-scripts
./scripts/project-node.sh scripts/verify-firebase-tools.cjs --apply-minimatch
```

目前固定 Firebase SDK 13.5.1、CLI 16.0.1 與 Rules 測試工具 6.0.0。更新 CLI 時，請核對限定版本的 minimatch 覆寫。CLI 與 superstatic 都須載入 minimatch 11.0.25，CLI 與 node-gyp 都須載入 tar 8.1.9。SDK 僅供 Rules 開發測試，未啟用 Crashlytics 或 OpenTelemetry，也未封裝至 App。CLI 回歸涵蓋父層與巢狀 .gitignore、忽略檔讀取失敗時停止、檔案封裝與篩選。

驗證器會唯讀核對原廠的 `firebase-tools/lib/fsAsync.js`、`superstatic/lib/utils/patterns.js` 及實際相依。保留 `--apply-minimatch` 以相容既有 CI，執行時不改寫任何相依。執行 `./scripts/project-node.sh --npm run test:development-tools` 測試安裝與消費端，再用 `./scripts/project-node.sh --npm run test:firestore-rules` 測試本機 demo Emulator。詳見[安全維護指南](SECURITY_MAINTENANCE.md)。

原庫另有維護者管理入口 `scripts/invite-sync-user.sh --help`，需本機 Google Cloud CLI 與管理員授權，不是 App 建置依賴或既有 Firebase CLI wrapper 的擴權。隔離安全測試為 `./scripts/project-node.sh --test Tests/Security/invite-sync-user.test.mjs`，也由既有 `Tests/Security` Python 測試探索納入。管理設定、憑證與私人操作紀錄不進 Git；此工具未納入獨立來源輸出。

### UpdateLab 測試金鑰

執行 `scripts/prepare-local-update-lab.sh` 會在 `build/update-lab/` 建立專用的臨時 Ed25519 金鑰及兩份測試 App。準備程序要求該目錄尚未存在，避免覆寫仍在驗收的 App 或簽章。私鑰檔權限為 0600，隨本次實驗產物管理。

`verify-app.sh` 與 `package-app.sh` 只有明確使用 `--update-lab-key` 時，才讀取這份測試公鑰；同時強制核對 UpdateLab 的 Bundle ID、獨立資料目錄、Keychain service、通道及雲端設定隔離。其他呼叫沿用 `Config/Release/SparklePublicKey.txt`。測試來源與解壓後 App 均需通過相同核對。封裝完成後可使用 `serve-local-update-lab.sh` 啟動本機站台，再用 `verify-local-update-lab-security.sh` 驗證正常及錯誤簽章。

### 開發與發布前來源複核

依安全維護指南核對政策契約、checkout 身分與實際用途的工具／監測結果。一般來源修改不再要求 revision 指紋核准；必要套件完整性與風險門檻保留。OS 更新不屬專案監測或開發前置。

### PR基準核准與合併前複核

涉及安全政策、信任、權限或 gate 的修改，完成實作與驗證後集中核准最終 PR；一般文件、測試及公告游標沒有逐次 revision 授權。其他作者沿用維護者 Approve，自建 PR 使用正式 Review Comment（`MYTERM-POLICY-REVIEW-V2`）。以下入口只讀取／產生文字，不提交 Review、重跑 CI 或合併：

```sh
./scripts/project-python.sh scripts/security-source-review.py \
  --pr-review template --pr <PR號碼> \
  --expected-head <完整head SHA> --expected-base <完整base SHA>
```

`Config/Security/source-review.json` 的 `decision.codeQL` 必須明列 `disabled` 或 `required`。前者會記錄 `not-run-by-policy`，不提供 CodeQL 靜態分析保障。後者要求 Swift、Python、JavaScript／TypeScript、Actions 四份有效且可讀的 SARIF。維護者產生核准原文、合併前及本機公開前須透過既有 GitHub CLI 讀取 Default Setup，設定不符或查詢失敗即停止。若要改變模式，須以政策 PR 審閱並同步 GitHub 設定。

本機政策檔須與已推送head完全相同。template為兩種作者產生相同的精確head／base／政策摘要正文：自建PR提交 `event=COMMENT`，其他作者的PR提交 `event=APPROVE`，均指定 `commit_id=<完整head SHA>`。取得維護者對具體內容的明確同意與代送委託後，才提交原樣正文；一般實作授權不代表未來提交已獲核准。撤銷時用相同template入口加 `--review-action revoke` 產生新Review正文；不要刪改舊紀錄。本人之後提交其他Review也會使舊自核准不能沿用，普通PR討論留言不受此限。

安全workflow分為技術驗證、政策核准及最終彙總。技術成功後，政策敏感PR在專用`policy-approval` environment等待，不因缺Review先失敗。此環境須先設定維護者required reviewer、禁止管理員繞過、允許本人核准、僅PR merge ref，且不放Secrets或variables；不借用production。普通PR及main不額外索取政策核准，但最終關卡仍檢查技術成功與可信的分類，不能靠skipped／neutral放行。

完成技術報告與受保護的 CodeQL 政策核對後，使用者只需一次確認最終提交；同一明確委託可涵蓋代送Review與放行相同run的政策等待工作。GitHub將此原生功能稱為`Review deployments`，本工作沒有部署動作。放行後僅驗證Review、精確head／base、技術receipt、GitHub artifact hash及獨立掃描日誌摘要，不重新安裝npm／Java、執行回歸或掃描。若只需補正Review，重跑失敗的政策／彙總job，不重跑整個workflow。技術證據限同一run／實際技術attempt與提交，保留報告不得超過既有監測證據的48小時上限；這不是風險例外。提交、base或必要證據變動／失效時重驗對應內容，main及發布仍各自執行原必要檢查。

核准撤銷不代表舊綠燈仍有效。合併前先檢查全部必要 CI、分析政策及未解決討論，並執行下列核對。

```sh
./scripts/project-python.sh scripts/security-source-review.py \
  --pr-review verify --pr <PR號碼> \
  --expected-head <已驗證head SHA> --expected-base <已驗證base SHA>
```

此命令重新讀取 PR、受保護來源樹及 Review，核對 GitHub Default Setup 與政策，依設定查驗分析後再讀 Review；成功只代表來源與精確核准當下符合，輸出 `mergeAuthorized=false`，不代表全部CI已通過。再核對遠端必要checks／討論無變，使用正常 `gh pr merge --match-head-commit <已驗證head SHA>` 路徑，禁止admin繞過；來源或base改變就停止並重核。首次導入新驗證器需另外審閱其實作及精確基準，不能用待審程式的成功回傳取代本人決策。已完成check不會因撤銷自動變紅，故不要跳過此標準合併前檢查。完整規則及限制見[安全維護指南](SECURITY_MAINTENANCE.md#通用政策來源審閱)。



### SSH 後量子政策驗證

後量子政策／本機能力的獨立驗證使用 `zsh scripts/run-ssh-pq-tests.sh`，亦納入核心測試入口。它以暫存AppPaths編譯真實政策、主機編解碼、參數及能力程序，使用合成主機與本機查詢／逾時／輸出上限案例，不執行SSH登入、Keychain、雲端、App或漏洞測試。此結果不代替真實握手、重連、SFTP與介面驗收；完整套件／CI仍須遵守當次允許的測試範圍。

`SelfTests/SSHPostQuantumLoopbackTests.swift` 用於另行準備的普通 localhost 握手／rekey／SFTP 協定驗證。這不等同 App 驗收：仍需從 Dev 操作成功／拒絕連線、原位重連、雙窗格及 SFTP 傳輸，並核對徽章的實際演算法。臨時服務使用獨立金鑰、授權檔與合成檔案，只綁定 loopback，不開啟系統遠端登入；完成後關閉測試連線、服務與清除金鑰。若 Dev 已啟用同步，先確認測試主機與 Logs 的保存範圍，不默默改同步開關。雙 Mac 政策同步與每台 Mac 的能力差異需另行記錄；本機協定結果不能代替。

### 登入資訊保護驗證

`zsh scripts/run-protected-credentials-tests.sh` 驗證本頁的授權期限、取消與晚到回覆、主機身分變更及剪貼簿所有權。另以記憶體內的 RDP 測試保管庫核對同名或相同 UUID 的 SSH 與 RDP 主機、分區切換、衝突、密碼輪替和讀取期間的狀態變更。使用合成資料與獨立命名剪貼簿，不讀取使用者的一般剪貼簿或 Keychain，不呼叫系統身分驗證、不連網、不啟動 App，也不執行其他測試套件；執行環境須允許 AppKit 存取測試剪貼簿。此入口已納入核心回歸，但完整回歸仍須依當次授權範圍執行。

頁面整合 `HostStore`、`KeychainStore` 和 `RDPProfileStore`。核對 SSH 和 RDP 的協定標示、搜尋、遮罩、複製、離頁鎖定與到期清除。讀取器可取消排隊工作，並以同步變更世代拒絕過期回覆；限定回歸包含中繼資料搜尋、即時身分核對及背景通知交錯。自動驗證一律使用合成資料，不以代理擷取真實密碼或讀取使用者剪貼簿來證明成功；系統認證、鎖屏／睡眠、真正密碼與雙 Mac 同步，以及共享工具列回歸須在隔離 Dev 由使用者驗收。

系統認證面板會讓 App 暫時失去前景，認證中不可單憑 resign 通知取消。頁面另外核對實際前景程式與系統認證代理的精確身分／路徑、其他視窗與系統中斷；成功回覆最多等待原視窗恢復 2 秒，等待期間不提供密碼取用。無法辨識或逾時即保持鎖定，不把認證中的所有失焦一律忽略。

Sparkle 更新用途判定的聚焦回歸可執行 `./scripts/security-python.sh -m unittest discover -s Tests/Security -p test_sparkle_applicability.py -v`。這組使用合成 metadata、正常簽署的惰性 ZIP fixture 與記憶體 Issue API，不執行 Sparkle、套件安裝或降級。完整 CI 仍保留既有固定回歸及當次授權要求；發布前不能以來源條件或舊正式版的證據代替當次簽署成品。

### 文件語系與同步維護

GitHub 的預設首頁是繁體中文 [README.md](README.md)，英文入口為 [README.en.md](README.en.md)。專案自有的文件配對如下；現行指南在頁首提供雙向語言切換，英文文件優先連到英文版，中文文件優先連到中文版。

| 文件 | 繁體中文 | English |
|---|---|---|
| 專案介紹 | [README.md](README.md) | [README.en.md](README.en.md) |
| 第三方授權與散布聲明 | [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) | [THIRD_PARTY_NOTICES.en.md](THIRD_PARTY_NOTICES.en.md) |
| 架構 | [ARCHITECTURE.md](ARCHITECTURE.md) | [ARCHITECTURE.en.md](ARCHITECTURE.en.md) |
| 開發與發布 | [DEVELOPMENT.md](DEVELOPMENT.md) | [DEVELOPMENT.en.md](DEVELOPMENT.en.md) |
| 安全設計 | [SECURITY.md](SECURITY.md) | [SECURITY.en.md](SECURITY.en.md) |
| Firebase 設定 | [FIREBASE_SETUP.md](FIREBASE_SETUP.md) | [FIREBASE_SETUP.en.md](FIREBASE_SETUP.en.md) |
| Termius 遷移 | [TERMIUS_MIGRATION.md](TERMIUS_MIGRATION.md) | [TERMIUS_MIGRATION.en.md](TERMIUS_MIGRATION.en.md) |
| 更新站 | [update-site/README.md](update-site/README.md) | [update-site/README.en.md](update-site/README.en.md) |
| UpdateLab beta.2 測試說明 | [中文原始 fixture](Resources/UpdateLab/1.0.0-beta.2.md) | [英文閱讀對照](Resources/UpdateLab/1.0.0-beta.2.en.md) |
| 安全維護 | [SECURITY_MAINTENANCE.md](SECURITY_MAINTENANCE.md) | [SECURITY_MAINTENANCE.en.md](SECURITY_MAINTENANCE.en.md) |

修改專案介紹、功能、架構、安全、安裝、建置、部署或遷移說明時，同步更新受影響文件的中英文版；內容、命令、設定鍵、資料流與限制應一致。語言翻譯不代表 App 或更新網站已提供英文介面。新增英文版採同目錄的 `<原檔名>.en.md`，並更新此表與語言連結；不要放進被 Git 排除的本機 `docs/`。

UpdateLab 中文原檔是本機更新腳本使用的歷史 fixture，英文檔只供 GitHub 閱讀。兩版由本表連結，不在原 fixture 加入切換列，也不修改腳本選用語言；日後若因測試需求改動原文，才同步更新英文對照。已是英文的上游文件與原始 LICENSE／NOTICE 保留原文，不為雙語整理改寫第三方內容。

開發前先提出計劃與驗收案例並取得維護者確認。計劃末尾逐份盤點 README、ARCHITECTURE、DEVELOPMENT、SECURITY、FIREBASE_SETUP、TERMIUS_MIGRATION、更新站及 UpdateLab 的中英文文件，以及依影響加入 LICENSE 與素材聲明；每份記錄是否需要更新、理由與實際結果。必要更新及內容、連結與語言切換驗證完成後再結案；未受影響的文件可明確記錄不需更新。中英文開發來源署名與圖片標示也須保持語意一致。

MyTerm 原創程式碼與文件的 MIT 授權位於根目錄 [LICENSE](LICENSE)。第三方元件及素材保留原有 LICENSE／NOTICE；更新專案授權說明時不得覆寫第三方聲明。

相依套件換版時，依鎖定提交或已核對的上游封存檔更新 [Licenses](Licenses/) 內的原文，逐一核對版權、授權選項與附加聲明，同步更新兩版[第三方授權與散布聲明](THIRD_PARTY_NOTICES.md)。原生 RDP 的公開副本放在 [Licenses/RDP](Licenses/RDP/)，修改檔清單沿用 [MyTerm-Changes.txt](Native/RDP/MyTerm-Changes.txt)。散布前另核對最終 ZIP 的實際元件及署名。

README 專用品牌素材位於 `Resources/Readme/`，來源及使用條款見 [NOTICE.md](Resources/Readme/NOTICE.md)。OpenAI 標誌只用於開發工具署名，使用官方原始黑白版本及明暗模式切換；不裁切、改色或併入 MyTerm 自有標誌，且不屬於專案 MIT 授權。調整頁首時同步核對兩版 README 的呈現與聲明。

## 建置與發布腳本

每個主要腳本都支援 `--help`。不確定參數時，先查看說明，例如：

```sh
./scripts/build-app.sh --help
./scripts/release.sh --help
```

| 腳本 | 用途 | 是否會發布 |
|---|---|---|
| `scripts/run-tests.sh` | 執行主要回歸測試與加密／同步測試。 | 否 |
| `scripts/run-crypto-tests.sh` | 單獨執行加密、Vault 與同步測試。 | 否 |
| `scripts/configure-cloud.sh` | 從本機 Firebase／Desktop OAuth 輸入檔產生 MyTerm 執行期雲端設定。 | 否 |
| `scripts/deploy-firestore.sh` | 要求明確指定 Firebase Project ID，再部署 Firestore Rules 與 Indexes。 | 是，僅部署指定專案的 Firestore 設定 |
| `scripts/run-dev-app.sh` | 安全建置、驗證及選擇性啟動固定測試 App。 | 否 |
| `scripts/build-app.sh` | 底層 App 建置工具；依通道限制輸出位置。 | 否 |
| `scripts/verify-app.sh` | 驗證指定 App 的版本、Build、架構、簽章與更新設定。 | 否 |
| `scripts/verify-packaged-resources.sh` | 比對 App／ZIP 內的平台圖示，並拒絕會依賴建置機路徑的 MyTerm SwiftPM resource accessor。 | 否 |
| `scripts/check-release-safety.sh` | 掃描發布設定、機密與不安全產物。 | 否 |
| `scripts/prepare-release-build.sh` | 執行測試、建立版本化候選 App 並封裝 ZIP。 | 否 |
| `scripts/package-app.sh` | 把明確指定的候選 App 封裝成版本化 ZIP。 | 否 |
| `scripts/prepare-release-assets.sh` | 建立 appcast、更新說明、checksum 與 manifest。 | 否 |
| `scripts/verify-release-assets.sh` | 驗證 GitHub／Cloudflare 使用的五個發布資產。 | 否 |
| `scripts/release.sh` | 執行完整發布準備，最多只建立 GitHub Draft Release。 | 僅建立草稿 |
| `scripts/cleanup-build-artifacts.sh` | 正式版完整驗收後，重新下載並驗證 GitHub 五項資產、確認沒有 App 從 `build/` 執行，再清除本機建置暫存。預設只預覽，必須加 `--apply`。 | 否 |
| `scripts/prepare-pages-deployment.sh` | 從已發布資產準備 Cloudflare Pages 靜態內容。 | 否 |
| `scripts/verify-public-update-site.sh` | 從外部驗證正式 appcast、下載檔與安全標頭。 | 否 |

較底層的腳本保留給上述入口組合使用。一般開發優先使用 `run-dev-app.sh`，正式發布優先使用 `release.sh`，不要手動拼接一組看似相同的發布步驟。

## App 版號與發布前判斷

MyTerm 採 `Major.Minor.Patch`，依使用者影響與相容性分級：

- **Patch**：相容的錯誤／安全修正、效能或小幅呈現改善。
- **Minor**：相容的功能新增／擴充，或仍可使用的功能棄用預告。
- **Major**：破壞既有功能、資料格式、同步或平台相容性；提高最低 macOS 版本亦屬此級。

混合變更取最高等級；不以工作量、漏洞嚴重度或第三方套件版號決定 App 等級。UI 大改或資料遷移依實際相容性判斷，不單憑名稱升 Major。純 CI、工具或文件維護可不發 App；隨 App 封裝的必要修補仍須以新版交付。

升 Minor 時 Patch 歸零，升 Major 時其餘兩位歸零；沒有累積次數門檻。Dev／RC 使用目標版號加後綴（如 `1.1.0-dev.1`、`1.1.0-rc.1`），Build 獨立遞增。規則自後續發布採用，已發布版號與簽署資產不重編、不覆寫。

每份發布計劃固定列出：**目前版本 → 建議版本｜等級與理由｜相容性影響及必要操作｜是否需要發布 App**。維護者確認後沿既有流程執行；自動化只驗證一致性，不自行決定等級或公開發布。

## 更新說明內容與呈現

更新視窗只呈現使用者可見的功能／修正摘要、必要相容性、重要已知限制，以及更新後需要採取的動作。測試數量、驗證過程、CI、部署、監測與開發工具例外保留在功能計劃、CI 或安全 Issue，不放入一般更新說明；直接影響 App 使用者的安全資訊仍須說明。

撰寫更新說明時不要加入「驗證與維護」區塊。版本標題可省略，或以第一行 `# MyTerm X.Y.Z` 提供；必須符合目標版本。私人／公開的資產腳本共用 `scripts/render-release-notes.py` 產生已簽署 HTML，版本標題只顯示一次，沒有返回網站導覽。App 與網站使用同一份精簡內容及 `update-site/assets/release-notes.css`；網站首頁樣式不套用到更新說明。

渲染器保留作者輸入的章節，不偷偷刪除內容；維護者應在撰寫與審閱時確認範圍。簽章與發布前驗證門檻保持原樣。每次發布前檢查窄幅、深淺色與捲動預覽，並在實際 Sparkle 更新驗收核對畫面；瀏覽器預覽不代替 App 內驗收。已發布的簽署說明與 appcast 不直接覆寫，模板調整隨下一次核准發布採用。

## 候選版與發布流程

建立候選版但不建立 GitHub Release；先把下列 `X.Y.Z` 換成預計發布的版本：

```sh
./scripts/prepare-release-build.sh \
  --version X.Y.Z-rc.1 \
  --build "$(date '+%Y%m%d%H%M%S')"
```

完整發布入口需要一份本機 release notes：

```sh
./scripts/release.sh \
  --version X.Y.Z-rc.1 \
  --build "$(date '+%Y%m%d%H%M%S')" \
  --notes build/release-notes/X.Y.Z-rc.1.md
```

`release.sh` 的界線如下：

1. 要求工作目錄乾淨、位於 `main`，且本機 `HEAD` 等於 `origin/main`。
2. 執行安全掃描、全部測試、arm64 Release 建置與固定簽章驗證。
3. 建立並重新驗證五個發布資產。
4. 建立 GitHub Draft Release 後停止。

五個正式資產必須是：

- `MyTerm-<version>-build-<build>-arm64.zip`
- `appcast.xml`
- `release-notes.html`
- `CHECKSUMS.txt`
- `release-manifest.json`

Draft 必須經人工確認後才能發布。候選 App、封裝後 ZIP 與 GitHub 回下載資產都會執行相同的 App 資源檢查；公開 GitHub Release 觸發 `.github/workflows/deploy-update-site.yml` 後，Cloudflare 部署前還會再次檢查下載 ZIP。正式更新仍需由既有 App 經 Sparkle 安裝並完成人工驗收，不能以直接覆蓋 `/Applications/MyTerm.app` 代替。

公開前使用統一入口重新下載 Draft、驗簽、核對當次掃描、CI、CodeQL 政策、監測收據及獨立日誌摘要；預設只驗證，取得明確發布授權後才加`--publish`：

```sh
./scripts/publish-release.sh --version X.Y.Z --build <build>
./scripts/publish-release.sh --version X.Y.Z --build <build> --publish
```

入口以官方CLI依tag取得Draft的數字ID，再讀取該ID的Release資料；不使用只回傳已發布版本的REST by-tag介面。公開前會重新解析，並比對檢查開始及結束時的身分與資產；查詢失敗或資料變更仍停止。

已審工具風險符合相同條件時可跨版本沿用，不逐版接受或每31天展延；未修補告警保留。實際檢查失敗與來源／資產不符仍停止，完整規則見[安全維護指南](SECURITY_MAINTENANCE.md#發布風險分類與交付完成)。功能、測試或維護子項完成不代表版本交付；正式更新驗收與清理完成前，版本計劃保持未結案。

人工驗收全部完成、對應功能／發布計劃準備結案後，執行：

```sh
./scripts/cleanup-build-artifacts.sh \
  --version X.Y.Z \
  --build <build> \
  --apply
```

清理工具只接受正式版本，並要求該版本是 GitHub 最新的非 Draft、非 prerelease Release；它會把五項資產下載到系統暫存目錄重新執行完整驗證，且在無法列舉程序或仍有 App 從專案 `build/` 執行時拒絕刪除。清理目標只有整個 `build/`，不包含 `/Applications/MyTerm.app`、Application Support、Keychain、`Config/Local/`、簽章／復原材料或 SwiftPM 相依快取。

### 正式部署保護

更新站 workflow 僅在 `crazy01100/myterm` 執行；手動重新部署須選擇 `main` 並指定既有的 `release_tag`，Release 發布事件仍可從正式 tag 觸發。部署 job 宣告 `environment: production`，固定使用與 `Config/Security/node-tools.json` 一致的 Node 24 LTS 版本，下載並驗證原有簽署資產後才部署。

管理員必須另外在 GitHub 的 `production` 設定必要 reviewer、只允許 `main` branch 與 `v*` tags，並禁止略過保護。單人維護可允許本人核准自己觸發的部署；這仍是一次明確的部署確認，不是第二人審查。宣告 environment 不會自動建立核准規則，也不會限制其他未綁定該環境的 workflow。

將 `CLOUDFLARE_API_TOKEN` 與 `CLOUDFLARE_ACCOUNT_ID` 設為 production environment Secrets；由管理員安全填入既有值，不把值放進來源、指令紀錄或 Issue。確認該環境可部署後移除 repository 層級的同名 Secrets，才能避免未綁 production 的工作繼續取得原本的憑證。舊 tag 的 workflow 可能尚未綁 environment，重新部署時應使用目前 main 的入口，不改舊 tag 或簽署資產。

這些 GitHub 設定須在遠端逐項啟用並驗收，來源檔不能證明已生效。公開前及日後改回私人前，核對當時方案是否支援所需的規則與環境 Secrets；GitHub Free 改回私人時，既有 environment 保護及 Secrets 會被忽略。見 [GitHub environment 說明](https://docs.github.com/en/actions/how-tos/deploy/configure-and-manage-deployments/manage-environments)。

## 簽章與機密

可以提交：

- 簽章與部署流程的腳本
- Sparkle 公鑰與公開的 designated requirement 基線
- 不含憑證值的設定範例

不得提交：

- code-signing 私鑰、`.p12`、Keychain 匯出或加密備份密碼
- Sparkle Ed25519 私鑰
- Google OAuth client secret、Firebase token、Cloudflare token
- 寫死於範例、`.firebaserc` 或共用 npm script 的正式 Firebase Project ID
- 同步密語、復原金鑰、主機密碼或真實主機 inventory
- 本機 `.env`、Firebase 實際設定檔及 `build/` 產物

公開腳本只能描述如何取得或使用本機憑證，不得內嵌憑證內容。若腳本需要個人路徑，應由專案根目錄推導或透過參數傳入。

## Codex skill 與原始碼的關係

本機的 `release-myterm` skill 是操作 MyTerm 發布流程時給 Codex 使用的安全手冊，不是專案的建置依賴，也不在此 repository 內。

本文件與 `--help` 是 GitHub 上對人類開發者公開的權威說明；即使沒有安裝 Codex skill，仍應能只依這些文件與腳本完成測試、候選版準備和 Draft 建立。

## 常見問題

### 畫面仍是舊版本

不要只看 Dock 圖示或磁碟上的 App。先確認實際執行檔路徑、版本與 Build。主要開發 checkout 日常測試的正確執行檔是：

```text
build/dev/MyTerm Dev.app/Contents/MacOS/MySSHClient
```

### 正式版會被測試建置覆蓋嗎？

不會。開發腳本只允許輸出到 `build/dev/`、`build/candidates/` 或 `build/update-lab/`。正式版只有使用者執行 Sparkle 更新或明確進行正式安裝時才會變更。

### 為什麼不能使用 `build/MyTerm.app`？

因為它沒有標示 development、candidate 或 production，容易把不同版本的磁碟檔案和執行中程序混在一起。相關腳本會直接拒絕這個路徑。

### 發布腳本會直接公開版本嗎？

不會。`release.sh` 最多只建立 Draft。公開 Release、部署正式更新站及 App 端更新驗收都有獨立的人工確認門檻。

相依漏洞警示、隔離測試與公開金鑰部署驗證：[安全維護指南](SECURITY_MAINTENANCE.md)。

日常公告監測每12小時執行，不以完整回歸作為公告查詢前置；完整固定回歸仍由PR／main CI及發布流程執行。無需安裝臨時Go分析工具才能開發或監測；供應商證據限制與未解除風險分開呈現。

手動執行安全監測時，可啟用 `refresh_issue_format` 整理既有 Bot Issue。自動相依路徑與逐案影響評估、原始時間及留言保留方式見安全維護指南；此選項不變更漏洞解除或發布門檻。

<a id="python-runtime"></a>
## Python 工具環境

CI 的安全檢查、監測與部署準備固定使用 Python 3.15.3，兩個受管 venv 必須記錄實際基底與 OpenSSL；升級 Python 不等於更新它動態連結的 OpenSSL。本機 Mac 使用另外核對的 Astral 20261215／Python 3.15.3 封裝；本機與 CI 各自驗證，不互相代證。

Apple Silicon 首次設定時先準備下方說明的隔離 Python 基底，再用該解譯器建立兩個環境。一般入口最低要求仍為穩定版 Python 3.12。受管 Mac 與三份指定版本的 CI 工作流程使用 CPython 3.15.3。健康檢查維持獨立，只用標準函式庫。

專案管理、測試與發布腳本使用仍受上游支援的 Python 3.12 或更新穩定版，統一入口為 `./scripts/project-python.sh`。它依序使用明確指定的 `MYTERM_PYTHON`、專案 `.build/python-runtime/bin/python3`、專案 `.build/python-base/bin/python3`，或 PATH 中可用的受支援版本；不接受低於 3.12 的版本，也不修改系統 Python。

先準備受管工具，再執行需要網路的開發／安全作業：

```sh
./scripts/setup-security-tools.sh
./scripts/project-python.sh scripts/python-toolchain.py inventory
```

需要指定初始解譯器時，只在 setup 命令設定 `MYTERM_SECURITY_PYTHON_BOOTSTRAP=/path/to/python3.15`。setup 先驗證固定官方 wheels，再以離線安裝更新兩個專案 venv 的 pip／certifi，最後安裝固定驗簽相依；不更換全域／共用 Python。ensurepip 種子即使仍舊，每次新建後也須先完成可信 bootstrap。日常 setup 原地更新；明確清空重建可先執行 `./scripts/project-python.sh scripts/python-toolchain.py setup --rebuild`，再執行 setup-security-tools.sh 安裝驗簽需求，且應確保環境未被其他程序使用。

離線管理命令仍可用一般 launcher。安全網路入口要求兩個受管工具環境，檢查實際 pip、內附／獨立 certifi 與 CA 摘要，失敗須修復而非跳過。SSL 信任只在專案安全入口使用已核對 CA，不修改系統信任；自訂企業 CA 需另評估。最低 Python 版本不代替官方支援期限查核。詳細範圍見[安全維護指南](SECURITY_MAINTENANCE.md#python-安裝工具與憑證信任)，App 使用者不需 Python。

用 `./scripts/project-node.sh` 執行 Node 24 LTS。若明確指定 `MYTERM_NODE`，驗證失敗就停止。未指定時，先檢查 `.build/node-runtime/bin/node`，再逐一檢查 `PATH` 中的 `node`。Apple Silicon 只接受具有 arm64 架構、實際以 arm64 執行的 Node 24。Intel 專用檔和無法確認架構的啟動腳本會被略過。使用版本管理器時，請讓 `MYTERM_NODE` 指向實際執行檔。也可以將完整官方 ARM64 發行包解壓到專案的 `.build/node-runtime`。

選定路徑僅作用於該命令和子程序，不需要調整全域 PATH 或 Homebrew。用 `./scripts/project-node.sh -p '[process.execPath, process.version, process.arch]'` 核對。使用 `./scripts/project-node.sh --npm` 時，還會依 `Config/Security/node-tools.json` 核對確切 Node 版本並驗證專案 npm。

## 建置時的同步服務說明

開發者代管的同步服務暫不開放新使用者。既有使用者可繼續同步，原始碼建置仍支援自行架設。含雲端設定且非 Update Lab 的建置可將本機 `Config/Local/CloudSyncServiceNotice.txt` 嵌入 `MyTermCloudSyncServiceNotice`。此檔不加入 Git。設定頁只顯示實際登入與同步狀態，不顯示這段說明。後端權限仍由 Firebase 判斷。操作與驗收見 [Firebase 設定](FIREBASE_SETUP.md)。

登入回應測試位於 `SelfTests/GoogleFirebaseAuthResponseTests.swift`，由 `scripts/run-tests.sh` 納入完整隔離回歸。測試以不落盤的 URLSession 與 URLProtocol 攔截所有請求，驗證 HTTP 成功內的登入失敗、缺失欄位、隱私邊界及正常登入，不連正式雲端或使用真實憑證。

30 分鐘重試的期限／時鐘案例在 `SelfTests/GoogleSignInRetryTests.swift`；`CloudAccountRecoveryTests.swift` 使用真實 store 驗證免重新 OAuth、單一請求、取消、切換、過期與保存界線；`GoogleFirebaseAuthResponseTests.swift` 以合成傳輸驗證同一 Google 憑證重試 Firebase，不需等待真實半小時或操作正式帳號。完整入口仍為 `scripts/run-isolated-tests.py`。

發布工具依 `Package.resolved` 核對 Sparkle 版本，優先使用 `.build-app`，只有版本符合才退回 `.build`。若無相符工具，重新建置目前版本並保留原簽章基線。`verify-app.sh` 要求新 App 的 `SUAllowsPackageUpdates` 為布林值 `false`。驗收升級時以隔離 UpdateLab 分別核對舊版更新到新版，以及由新版發起後續更新。

### SFTP 書籤驗證

`zsh scripts/run-sftp-bookmark-tests.sh`使用暫存Store、合成key／帳號、記憶體後端及URLProtocol驗證書籤加密與合併；已接入完整隔離入口。`run-sftp-list-tests.sh`包含失敗導覽原地保留／主機身分核對，`run-sync-reliability-tests.sh`檢查第四分項失敗時不更新整輪成功時間。Rules新增集合採本機demo Emulator測試，不以正式資料做刪除／衝突測試。

完成本機驗證後先核對、部署並讀回向後相容的Rules，再交同一Dev版本給兩台Mac驗收同步。外部Mac可在穩定可寫位置執行，無須完整checkout；核對development身分。App內新增／管理／跳轉、工作中停用、帳號切換、離線及衝突仍需實際操作驗收。

純政策變更的CI使用 `scripts/security-test-profile.py` 依精確Git差異選擇 `scripts/run-policy-tests.py`，不執行npm漏洞案例，並明列未執行範圍；相依／Rules／App等變更仍走原完整驗證。詳見[安全維護指南](SECURITY_MAINTENANCE.md)。

### Apple Silicon 的隔離基底與 Java

受管Python環境使用`Config/Security/python-runtime.json`固定的Astral CPython基底；首次建立前執行`./scripts/project-python.sh scripts/setup-project-python.py`，再以`MYTERM_SECURITY_PYTHON_BOOTSTRAP="$PWD/.build/python-base/bin/python3.15" ./scripts/setup-security-tools.sh`建立兩個venv。既有環境重建前先確認沒有使用中程序並保存回復資料，不能原地覆蓋共用或系統Python。驗簽相依由固定官方wheel下載、核對hash後離線安裝，pip不自行連線解析套件。

Firestore Rules測試的Java另由`Config/Security/java-runtime.json`固定官方Temurin封裝。執行`./scripts/project-python.sh scripts/project-java-runtime.py setup`準備`.build/temurin-<version>/`；這不改Homebrew或全域Java。`scripts/project-java.sh`及Firebase入口核對完整檔案清單／hash與信任資料後才使用，內容漂移會停止，不自行修復或換版。直接版本檢查為`./scripts/project-java.sh -version`。setup僅可把完全符合官方來源的既有runtime移轉成`java-trust.json`指定的信任清單；未知修改仍拒絕覆蓋。

原始封裝、官方檔案manifest及原始truststore雜湊保留；另固定移除四類指定根憑證後的`cacerts`雜湊。這是專案套用官方建議的信任措施，不是上游新版或任意刪除憑證。衍生過程核對憑證指紋，且其餘憑證完全相同；只有預設`cacerts`可變，`blocked.certs`及其他JDK檔案不變。移轉前先結束既有專案Emulator，移轉後重新啟動；一般verify不寫入。回退前須確認替代官方封裝已含完整措施，不能直接恢復有風險的信任清單。

每個固定版本的 JDK 與完整檔案清單一起安裝在獨立目錄，舊版可繼續供原 checkout 使用。Linux x64 的完整 CI 會使用同一個官方模擬器執行本機回環 Firestore Rules 測試。

一般 App 使用者不需 Java。Linux x86_64 CI 以 `Config/Security/java-runtime-linux.json` 固定獨立的官方 Temurin 25.0.5.1+2 封裝，使用相同 setup／verify 入口，在工作目錄內準備後才掃描。Mac 與 Linux 的封裝、檔案 manifest 與 home 路徑各自驗證；Linux 僅允許固定 manifest 中的內部授權文件連結。CI 不繼承 runner 預裝 Java，也不修改全域 JAVA_HOME。本機通過不代替 CI 證據；此固定版本仍保留已知風險告警。供應商版號不同，不能只比較patch數字或`blocked.certs`檔名就宣稱信任問題已修補。


GitHub CLI 使用專案隔離入口：先執行 `./scripts/project-python.sh -I -B scripts/project-gh-runtime.py setup`，再以 `./scripts/project-gh.sh` 取代本專案操作中的全域 `gh`。官方封裝與全部安裝檔案由 `Config/Security/github-cli.json` 固定；入口每次檢查內容與權限，缺少或漂移不回退至 PATH。macOS arm64 與 CI Linux 的封裝各自驗證。監測、來源審閱、資產下載及發布／清理腳本共用此入口；沿用既有認證，不重寫 Homebrew、全域 CLI 或登入設定。獨立健康檢查只準備這個固定工具，不安裝專案 pip/npm 相依或執行回歸。

`scripts/project-gh.sh public-advisory-status` 僅查詢 GitHub 儲存庫與全域安全公告的公開狀態。入口先驗證專案 CLI，再透過專案 Python 的受控 HTTPS 讀取固定的官方網址，不帶操作者或工作流程的權杖。其他 GitHub 操作維持原有 CLI 與權限。


GitHub CLI 與 Java 的官方封裝下載只對 curl 原有暫時錯誤額外重試最多兩次，通常間隔兩秒，重試啟動視窗為 60 秒；既有外層硬期限分別維持 125／185 秒，單次傳輸限制為 120／180 秒。60 秒不是整段下載的硬期限。固定網址、HTTPS、大小、hash、manifest 與安裝後驗證不變；下載失敗或驗證不符仍停止，不改鏡像、不換版本，也不因完整性失敗再重試。

安全適用性回歸另含`Tests/Security/test_pip_applicability.py`的合成封裝／公告案例，驗證來源漂移、跨環境誤用、偽造判定與Issue保留；不需要安裝新套件或執行漏洞payload。新增適用性判定屬政策變更，納入最終 PR 集中審閱，不另設來源 revision 核准。

`Tests/Security/test_runtime_advisories.py`以合成官方公告／封裝與commit回應驗證執行環境核心查詢，不安裝執行環境或執行漏洞輸入；Node資料庫index落後、逐檔缺失、未知範圍及CPython錯誤對應都不得產生成功證據。

監測新增範圍的修補另列待辦，合併 workflow 明確使用 `security-audit.py --merge-gate`，保留既有 collector 的風險門檻與全部必要查詢／覆蓋檢查。未指定用途的安全掃描保留原完整門檻；正式發布與部署使用長期用途分類及當次證據，不能以合併成功或Issue數量代替發布就緒。用途、證據與限制見[安全維護指南](SECURITY_MAINTENANCE.md)。

安全報告的 `toolUsePreview` 供核對當輪受管工具。候選、公開與部署各自從已核對的原始碼、公告及實際安裝檔重算 `reviewedToolUses`。若出現 unverified，請先核對所列原因及每條來源。不可沿用另一台機器的結果或手動改寫報告。

OpenSSL 供應商修補證據保存在 `.build/openssl-supplier/`，僅供唯讀封裝核對；不從此目錄安裝或載入函式庫。Linux 驗證使用 runner 既有 `dpkg-query`／`dpkg-deb`／`dpkg`；若缺少工具或精確來源不符，保持待審，不能臨時安裝或以版本字串放行。更新官方封裝指紋時須先核對官方 checksum、內含兩份函式庫與逐 CVE 修補紀錄；資料更新走一般 PR，真正判定／信任變更仍在最終精確 PR 審閱。macOS 沿既有隔離封裝核對，CI 結果不代證本機。

完整安全CI／監測／部署準備以 `MYTERM_CI_OPENSSL=required` 選用專案隔離的官方 OpenSSL。`project-openssl-runtime.py setup` 在兩個venv準備前驗證固定deb並只將兩份受審函式庫寫入 `.build/openssl-runtime/lib`；不執行deb維護腳本。`project-python.sh`／`security-python.sh` 共用 `python-openssl-env.sh`，先核對固定checksum、拒絕符號連結／額外檔案／自訂loader或provider，再設定此Python子程序樹的載入路徑。bootstrap的初次封裝下載使用既有curl；啟動後的CA／工具核對會再次確認實際映射。隔離來源不符時停止，不回退系統函式庫。獨立健康檢查維持原stdlib流程，沒有隔離工具準備前置；不修改runner全域環境、Mac或正式App。

平台／子集不適用驗證只讀取現有受管工具及受審來源證據，不安裝 Go 或執行被分析 bundle。維護 `project-applicability.json`／`Config/Security/applicability/` 時，先核對實際官方資產與公告，不能以套件名稱、版本或缺少字串代證受影響程式不存在。`Tests/Security/test_project_applicability.py` 使用合成 metadata、inert archive 及記憶體 Issue API，驗證平台／來源漂移拒絕、歷史 origin、部分失敗、結案去重與確認影響後同筆重新開啟。真正適用性／結案政策修改依最終精確 PR 審閱；普通公告游標仍不另設 revision。

受管 macOS Python 基底已固定為 Astral 20261215／CPython 3.15.3；官方 asset digest、SHA256SUMS、下載內容與 OpenSSL 門檻均須核對。升級基底時先確認兩個環境未被程序使用，保留可復原副本，再由新基底重新建立 venv；pip、獨立及內附 certifi 的固定版本／驗證維持各自政策。

基底安裝器會核對精確封裝、原生 arm64 架構、標準 CPython 組態和實際安裝路徑。下載快取以版本及 SHA-256 區分。切換前先停止使用這些環境的程序，將基底、兩個環境、下載快取、wheel、安裝清單及相符設定一併備份至本機私有位置。使用選定基底，在最終路徑重建兩個環境，核對盤點、CA、OpenSSL 及驗簽結果。回復時將相符程式碼與整組備份還原至原絕對路徑，禁止移地執行或混用不同版本。回到受影響版本時重新評估風險。

`Config/Security/usage-applicability.json` 與 `applicability/project-usage.json` 保存限定專案入口的適用性證據。變更 workflow、消費腳本、官方工具或公告後須重新核對，不能只更新雜湊讓檢查通過；新增／未知入口不沿用原結論。`test_usage_applicability.py` 使用惰性封裝、合成 metadata 與記憶體 Issue API 驗證漂移拒絕、跨來源版本、結案去重及確認影響後重開；不執行新增漏洞輸入。真正判定變更集中最終精確 PR 審閱，不增加逐筆 revision。

安全報告的工具版本候選由既有彙總待審清單保存，與獨立修補Issue及發布阻擋分開。原始命中不刪除；具體交付風險與必要來源／簽章／CI／收據失敗仍阻擋。已核對的預告只在來源與內容未變時保留待細節通知。轉候選不是套件已修補或期限例外，詳見[安全維護指南](SECURITY_MAINTENANCE.md)。

picomatch 的用途與生命週期回歸使用 `./scripts/security-python.sh -m unittest discover -s Tests/Security -p test_picomatch_applicability.py -v`，只處理惰性封裝、合成 metadata 與記憶體 Issue API，不執行 glob 或漏洞輸入。實際核對唯讀使用專案 npm 快取中符合鎖檔完整性的官方封裝與已安裝來源；缺少快取或來源漂移須先恢復標準固定安裝／核對，不能將缺證據改成略過。完整固定回歸與 CI 仍依當次授權。

官方撤回生命週期同樣以合成資料驗證：已審撤回只保存明確審閱，不在健康驗證之前自動關閉 #220；重新公告／撤回取消／證據失效時警示並恢復安全檢查，確認影響才重開原單。其他公告、原始風險及必要門檻不受此單筆處理影響。
