# MyTerm 系統架構

**繁體中文** | [English](ARCHITECTURE.en.md)

本文說明 MyTerm 目前的公開系統架構、資料流及安全邊界。實作與部署細節以儲存庫中的程式碼及設定為準。

## 架構總覽

```text
┌──────────────────────────── MyTerm.app ────────────────────────────┐
│ SwiftUI / AppKit                                                   │
│  ├─ 主機與多階層群組管理       ├─ 設定、匯入／匯出與快捷鍵          │
│  ├─ SSH / Terminal / Serial    ├─ 雙欄 SFTP                        │
│  └─ SSH 連線稽核 Logs（本機優先、可選加密同步）                   │
│                                                                    │
│ 系統服務                                                           │
│  ├─ /usr/bin/ssh + PTY          ├─ macOS Keychain                  │
│  ├─ App 專用 known_hosts        ├─ Application Support 本機資料    │
│  └─ Sparkle 更新器              └─ 選用的端對端加密同步             │
└────────────────────────────────────────────────────────────────────┘
             ├─ Google 登入（選用） ── HTTPS ──▶ Google OAuth
             │                                  │
             │                                  ▼
             │                         Firebase Authentication
             │                                  │ Firebase ID token
             │                                  ▼（僅啟用同步後讀寫）
             │                         Cloud Firestore（只保存密文）
             │
             └─ App 更新 ──────────── HTTPS ──▶ mtus.lieniapp.work
                                                │ Sparkle appcast
                                                ▼
                                      GitHub Release 安裝包
```

MyTerm 的核心功能不依賴雲端。登入 Google 時會經過 Google OAuth 與 Firebase Authentication 建立雲端帳號身分；只有使用者另外啟用同步後，MyTerm 才會使用 Firebase ID token 存取 Cloud Firestore，並初始化主機資料與已結束 Logs 的跨裝置同步流程。

官方 App、純本機原始碼建置與自行建置同步後端的設定邊界，以及 Firebase／Google Cloud 前置作業，見 [Firebase 自架同步設定](FIREBASE_SETUP.md)。

## App 元件

### 使用者介面

- `Sources/MySSHClient/Views`：主機庫、平台徽章、編輯器、終端機、Serial、SFTP、連線稽核 Logs 與設定畫面。
- `Sources/MySSHClient/Views/AppVisualTheme.swift`：主視窗 chrome、側欄、內容底、卡片、選取、滑過與邊界的集中式語意色彩來源；每個角色都有成對的淺色／深色值，需要跨 SwiftUI／AppKit 邊界時由同一來源提供 `Color` 與 `NSColor`，避免不同畫面各自硬編碼而漂移。
- `Sources/MySSHClient/Views/TerminalOutputTheme.swift`：終端專用背景、一般文字、caret、selection 與明暗 16 色 ANSI 預設色盤。`TerminalContainerView` 只在建立畫面或外觀改變時安裝色盤並清除 SwiftTerm 顏色快取，不重建 Session／PTY 或改寫輸出。既有 ANSI 索引文字同步換色，保留粗體及黑／白端點語意；明確選用 `.xterm` 策略，將擴展索引 16～255 固定為標準色塊／灰階，不使用 SwiftTerm 預設的 `base16Lab` 隨主題衍生擴展色；true-color RGB 保留原值。OSC 可暫時覆寫色盤，OSC 104／soft reset 還原已安裝主題；下次外觀切換重新套用該模式的預設色盤。任意應用自訂前景／背景配對不保證符合預設背景上的對比目標。
- `TerminalMessageHighlight.swift` 提供兩項顯示政策：`TerminalNeutralContrast` 在 attributes 快取前對低於 4.5:1 的 neutral ANSI 前景（0／7／8／15）依實際背景補償；`TerminalMessageHighlight` 在既有 renderer 建立行內容時只查看前 48 個 cell，回傳一個行首標籤範圍及明暗專用字色。標籤分色可覆蓋該標籤原本 ANSI／RGB 字色，後方內容不變；selection 優先。wrapped continuation、alternate buffer、明確底色、conceal／inverse／dim 標籤不匹配；黑白補償也排除 conceal／inverse／dim，RGB 與擴展色不補償。不儲存輸出、不改 parser／buffer／PTY，沒有額外 stream buffer 或全 scrollback 掃描。開關以通道各自的 UserDefaults 保存，既有分頁同步更新。
- `Vendor/SwiftTerm` 保存固定 upstream revision 的 library runtime、MIT 授權與 library-only manifest；macOS renderer 只有兩個預設 nil 的可選 hook：前景配對轉換與行範圍高亮。MyTerm 的套用入口會使現有顏色／行繪製快取失效；沒有更換繪圖後端或修改輸入／選取幾何。上游來源、局部差異及升級核對流程見 `Vendor/SwiftTerm/UPSTREAM.md`。 傳送端除錯日誌只保留事件序號與位元組數，不記錄終端輸入內容。
- macOS 終端字元拖選保存起始事件的 buffer 格位，第一次拖曳便從該位置延伸，避免事件跨格時漏掉起始字元；一般單擊不啟用文字選取。釋放、重新起拖、焦點／視窗切換或遠端接管滑鼠會清除待用起點，buffer／行身分失效時拒絕沿用；拖選經過連結不在放開時開啟連結。座標換算、雙擊選字、三擊選行、Shift 延伸與遠端回報編碼沿用既有流程。三指拖曳及一般按住拖曳由 AppKit 事件入口處理，實際手勢仍須在 Dev 驗收。
- `Sources/MySSHClient/MySSHClientApp.swift`：App 進入點、設定視窗、選單與整體生命週期。
- App 外觀以深海軍藍框架、霧藍內容層與抬升卡片建立一致層級，沿用既有「自動、淺色、深色」偏好，不新增每台主機的獨立主題。Terminal canvas／ANSI、平台 Logo，以及成功、警告、錯誤與取消狀態保留各自的專用色彩與文字／圖示語意，不由通用色票覆蓋。
- SwiftUI 負責狀態、macOS 原生 toolbar 中的單一工作區列與主要 App 外殼；隱藏原生文字標題及 toolbar 的共享膠囊背景，但保留系統視窗拖動、縮放與全螢幕行為。工作區分頁與內容畫布分屬 toolbar／content view hierarchy，因此以輕量 AppKit frame reader 將兩者矩形及滑鼠事件統一成視窗左上座標；同一套座標供分頁重排、四向合併預覽及窗格拖回拆分使用，不依賴固定 toolbar 高度。Terminal 工作區以 AppKit 原生分割容器作為界線清楚的 native island，處理穩定 pane hosting、live divider tracking、macOS 游標與終端機尺寸調整。主視窗提供較大的預設尺寸並保留可縮放能力。
- 主機庫不使用側邊欄；Known Hosts 與 Logs 由主機頁面的操作區開啟，子頁透過返回動作回到所有主機。HostLibraryView 管理此範圍內的內容切換，ContentView 保留主機／SFTP／連線的共用工具列與穩定工作區，不因子頁導覽重建連線。所有主機、分類與未分類主機都在主內容區瀏覽，分類 breadcrumb 固定以可返回根頁面的「所有主機」開頭。主機庫、SFTP 主機選擇器及兩側檔案列表共用一致的互動原則：滑鼠移入提供視覺回饋、單擊立即選取、雙擊才進入分類／資料夾或建立連線。「所有主機」內容區另允許把主機拖到分類卡片；放手只建立確認請求，確認後才由 `HostStore` 寫入，群組內頁、Known Hosts 與 Logs 不接收主機分類投放。

### 受保護登入資訊

`ContentView` 在頂部主機前提供固定「登入資訊」入口及獨立內容選取，不將它加入 Terminal 分頁排序。`ProtectedCredentialsView` 依真實可見性切換鎖定畫面與主機搜尋／詳細資料；清單以協定與主機 UUID 識別項目。`ProtectedCredentialRow` 只取用 `HostStore` 與 `RDPProfileStore` 目前分區的中繼資料，排除已刪除及衝突的遠端桌面。`ProtectedCredentialsPolicy` 保存每頁獨立的單調期限及認證世代，`LocalUserAuthentication` 封裝新的 LAContext；`ProtectedCredentialsWindowObserver` 區分系統認證代理的焦點交接與真實 App／視窗切換、鎖屏及睡眠。成功回覆與授權生效分離，晚到或過期結果不使頁面重新解鎖。

`ProtectedCredentialsLiveSource` 綁定兩個主機來源。SSH 透過 `KeychainStore.passwordData(for:)` 讀取。RDP 透過 `RDPProfileStore.savedPasswordReader` 在主執行緒核對卡片，背景讀取保管庫後只回傳對應的密碼。分區切換或寫入完成後，頁面與剪貼簿分別核對分區、世代、卡片、目標、帳號及密碼版本。`ProtectedCredentialReadRequest` 在背景讀取，只取消尚未開始的作業並丟棄已取消的結果，不強制中斷系統 Keychain 呼叫。`CredentialChangeTracker` 在密碼變更通知的發送執行緒同步更新非機密世代；`ProtectedCredentialsStore` 在取用及回覆時再次核對目前主機、密碼世代、選取與頁面授權。實際畫面變更通知另外在主執行緒清除舊顯示；搜尋不讀密碼，顯示及複製資料不進 inventory、同步或診斷。

`SensitiveClipboardStore` 為 App 生命週期共用的密碼剪貼簿所有權管理器，使用 `currentHostOnly`、隨機標記與變更計數，原始密碼不另存於清理收據。離頁後仍完成到期清理，主機／密碼變更觀察也獨立於頁面。這個頁面不改 Vault schema、根金鑰 ACL 或快取、同步格式及 SSH／SFTP 自動登入；完整安全界線見 [安全設計](SECURITY.md#受保護的登入資訊頁)。

### 主機與本機資料

- `HostStore` 保存主機及多階層群組，負責以交易式操作驗證並移動主機分類，並使用獨立的 `HostConnectionRecencyIndex` 排列主機庫卡片；本機資料檔權限都限制為目前使用者。分類移動保留主機 UUID，只更新 `groupID` 與 `updatedAt`，所以密碼、平台及最近連線關聯不變。「所有主機」內容區只在目前可見、未進入分類且沒有待確認搬移時啟用 `HostLibraryDragMonitor`；主機頁被 Terminal 等功能遮住、切入分類或開啟確認時會停止追蹤，避免不可見卡片攔截其他畫面的拖曳。啟用時 monitor 在目前視窗追蹤由主機卡片開始的拖曳，並把游標位置直接和 SwiftUI 回報的完整分類卡矩形比對；一般單擊、雙擊與右鍵仍由卡片本身處理。Monitor 的 AppKit 資源生命週期與 SwiftUI 拖曳狀態分離：視窗拆除、Coordinator 釋放或重新安裝 monitor 時只移除事件 token 與內部追蹤，不回寫已進入銷毀流程的 SwiftUI state；只有畫面存活期間的使用者取消才通知 SwiftUI 清除拖曳狀態。
- `HostConnectionRecencyIndex` 按主機 UUID 合併本機與已取得 Logs 的 `connectedAt`，只取較新時間，忽略未成功驗證與不存在的主機；成功後中斷仍保留成功時間。SessionManager 為本機排序與稽核傳入同一個成功時間。AppRootView 在啟動／前景、Logs records 或主機清單變更時補入（遠端合併不增加 synchronizationRevision），不修改主機 updatedAt 或觸發新的同步迴圈；寫入成功後才發布排序，失敗可在後續資料／前景事件重試。索引保留已得知時間，不因 Logs 到期倒退；只靠既有30天Logs無法還原從未收到的更早跨裝置歷史。主機頁、群組、搜尋與快速操作共用此排序，SFTP選擇器不變。
- `LocalSecretVaultStore` 將登入狀態、同步 Master Key 與主機密碼保存於同一個 AES-GCM 本機保管庫；只有一把隨機根金鑰留在 macOS Keychain。正式、development 與 update-lab 通道使用不同保管庫根金鑰；只有 production 可執行早期正式 session 的相容遷移，隔離通道不讀取 production 的舊 refresh token。
- `KeychainStore` 仍以主機 UUID 定位密碼，但只操作統一保管庫，主機資料本身不含密碼。
- `KnownHostsStore` 管理 MyTerm 專用 SSH 信任檔；使用者另可手動載入本機 `~/.ssh/known_hosts` 快照。
- `AppShortcutStore` 保存只在 MyTerm 內生效的快捷鍵設定。
- `QuickActionSearch` 將記憶體中的主機、Session 與固定操作轉為可搜尋結果；`QuickActionPanelController` 使用附屬於主視窗的原生面板隔離輸入，既有主視窗監聽在面板開啟時暫停背景快捷鍵及拖放處理，不重建終端。滑鼠移動與方向鍵共用同一選取 ID；鍵盤操作後，靜止指標不因結果重排／捲動接管選取。僅鍵盤及搜尋更新要求捲動，hover 不捲動列表。執行前重新核對穩定 ID，由 `ContentView` 路由至既有連線／導覽入口。結果中的平台圖示直接取自 HostStore 的 detectedPlatform，並共用 HostPlatformBadge；已儲存主機的開啟 Session 亦讀取 Store 最新結果。未知主機與無已存平台資料的臨時端點保持通用圖示，不依名稱或 IP 推測，也不觸發額外探測。查詢不保存、不同步，不索引終端輸出、備註或機密。快速操作的 ⌘K 預設透過獨立一次性遷移加入，遇衝突保留舊指派，停用後不再次補回。
- 字體縮放快捷鍵整合於相同 store；預設放大的 equals／plus 及數字鍵盤別名使用同一事件匹配與衝突規則，停用或自訂後釋放預設別名。新增縮放動作透過一次性遷移補入未占用的預設組合，保留既有自訂與停用；單項恢復預設也會檢查衝突。
- `TerminalWorkspaceCollection` 保存執行期間的視覺分頁順序、作用中窗格、分割方向與比例；每個工作區的不變條件限制為一或兩個 Terminal session，並負責把雙窗格中的任一 session 拆回獨立分頁及收斂原工作區。
- `TerminalSessionPresentation` 保存不依賴 SwiftUI 或 SwiftTerm 的執行期顯示規則：把 Session 狀態映射為分頁連線燈、依基礎名稱配置不受排序／合併影響的同名 Session 編號，並以 Session UUID 集合聚合背景 Workspace 的未讀輸出。編號與未讀狀態只存在程序記憶體，不改寫主機名稱、Logs、同步或匯出資料。
- `ConnectionAuditStore` 以獨立 versioned 文件保存互動式 SSH 的主機快照、帳號端點、來源裝置快照、開始／驗證／結束時間與結構化結果。連線開始時已知的平台直接進入快照；若尚未知，該 Terminal Session 後續辨識出的第一個平台可補寫同一筆紀錄，之後不再覆寫，也不會由目前 `HostStore` 動態回填其他歷史紀錄。保存工作在背景序列佇列執行，最多保留 30 天與 5,000 筆；損壞檔案會先隔離備份，App 仍可從空紀錄啟動。這份資料不併入 `HostStore` 或主機匯出。
- `AutomaticConnectionAuditSyncStore` 在啟用既有同步且 Master Key 可用時，獨立協調 Logs 的下載、去重、加密上傳與到期整理。進行中的連線只留在來源裝置；完成、失敗、取消或啟動恢復為未完整結束後，才將不可變的最終紀錄交給 `ConnectionAuditSyncCodec` 加密並透過 `FirestoreConnectionAuditBackend` 寫入專用集合。網路工作不位於 PTY、鍵盤或終端輸出路徑。

- `QuickSSHRequest` 將帳號／DNS、IPv4 或括號 IPv6／埠解析為有型別的臨時連線結果，不執行 shell 原文；精確端點匹配優先提供現有 Session／主機。`SSHSessionOrigin.temporary` 在初次登入、密碼變更與重連均禁止 MyTerm 密碼綁定；不新增 HostStore 資料或 recency，也不進行額外平台 probe。SSH 狀態與 Logs 沿用原流程；被動平台辨識只補當次 Logs，不寫入主機庫。

### 連線與終端機

- SSH 使用 macOS 內建 `/usr/bin/ssh`，MyTerm 建立 pseudo-terminal 並顯示互動畫面。
- `SSHPostQuantumPolicy` 從既有自訂 KEX 精確清單推導要求，不新增主機或同步欄位。啟用時拒絕覆蓋衝突設定；停用只清空 PQ KEX，保留其他有效演算法。
- `SSHCapabilityService` 在私有序列佇列執行固定本機 `ssh -V`／`-Q kex`，每個程序限 2 秒、合計輸出 32 KiB；快取依執行檔身分失效，亦可手動重新查詢。`SSHArgumentBuilder` 將能力交集寫入單一 KEX 參數並停用通道共用。SSH 建立／重連非同步等待；SFTP 與平台探測使用背景入口。一般模式不要求能力查詢。
- `SSHProtectionParser` 從專用 OpenSSH 管道解析 KEX、雙向 NEWKEYS、登入成功及重新交換；`SSHNegotiatedProtection` 按連線保存狀態，`SSHProtectionBadge` 提供窗格與 SFTP 各自的資訊。來源失效、超量、共用通道或未知演算法不標示 PQ 成功。
- 連線進度僅在雙向 NEWKEYS 完成後顯示安全通道已建立；提早出現的登入身分準備訊息仍屬協商階段。要求 PQ 的連線若無相容 KEX，SSH 與 SFTP 明確說明已依設定停止連線，保留既有錯誤分類。重連保留端點／帳號、採最新已儲存的演算法規則；驗證成功後清除重連進行提示，保留其他登入通知。
- 互動式 SSH Session 以 OpenSSH 的私人 verbose log 建立結構化連線階段；`SSHConnectionLogParser` 支援 CR／LF／CRLF，verbose debug 只供內部分類，使用者可見與可複製內容僅保留 allow-list 的繁體中文摘要及非 debug OpenSSH 原始錯誤，並遮蔽本機路徑／代理程式資訊。只有 OpenSSH 回報實際驗證成功後，Session 才進入 connected，並更新已儲存主機在本機的最近成功連線時間；失敗、取消或只建立分頁不更新。已停止的 SSH 可由失敗畫面按鈕或作用中終端的 Enter 走同一個原位重試入口：保留 `TerminalSession`、SwiftTerm view、工作區與正常 scrollback，重建 PTY、OpenSSH 參數、診斷管道、parser 及密碼提示狀態；遠端 shell 狀態不在本機恢復範圍。SSHDiagnosticStream以0600 FIFO和有界記憶體取代原始日誌檔；成功後釋放驗證緩衝但持續觀測rekey，結束或失敗清理FIFO，異常退出殘留於下次App啟動清理。
- `SessionManager` 保有 Terminal process 生命週期，並把 Session 組成可拖曳重排的工作區；它同時管理執行期同名編號及背景輸出未讀集合。`LoginAwareTerminalView` 只在真正送入 renderer 的程序輸出邊界回報活動；目前可見 Workspace 的輸出不建立提示，背景 Workspace 只在第一次由已讀轉為未讀時發布狀態，避免大量輸出反覆重繪 toolbar，切回後清除該 Workspace 的 child 狀態。它也把每次 process attempt 的開始、OpenSSH 真實驗證成功、失敗、取消與結束事件送入 `ConnectionAuditStore`。同一窗格原位重連會沿用 pane session ID，但 `ConnectionAuditIndex` 只把進行中的同 ID attempt 視為冪等；上一筆已最終化後的重連會建立新的 record UUID，因此 Logs 與加密同步仍是逐次連線紀錄。把分頁拖入內容區時，一般優先以前一個工作區為合併目標，第一個分頁則使用後一個工作區，可合併為左右或上下雙窗格。把窗格標題列拖回頂部分頁列則可拆開；合併、拆分、切換方向與調整比例都不重建底層 process，也不新增稽核紀錄。
- `TerminalWorkspaceSplitContainer` 為每個執行中 Session 保留穩定的 pane host；原生 `NSSplitView` 在拖曳期間直接更新 child view frame，完成拖曳後才把最終比例同步回 `TerminalWorkspaceCollection`，避免每個滑鼠事件都發布整個 SwiftUI 工作區狀態。分隔線的 25%～75% 邊界由 split view 強持有的獨立 `NSSplitViewDelegate` proxy 提供；delegate 不指回 split view 自身，避免 AppKit 在驗證側邊欄選單 action 時形成 responder 查詢遞迴。
- `TerminalContainerView`／`LoginAwareTerminalView` 保留 SwiftTerm 的原生 terminal buffer 與 TUI mouse reporting：遠端滑鼠模式關閉時，一般及持續輸出不會清除使用者已建立的本機 selection；Vim、tmux 等程式啟用 mouse reporting 後，普通點擊、拖曳與滾輪仍完整送往遠端，Shift＋拖曳沿用 SwiftTerm 的本機選取。終端內容區使用 I-beam，滾動期間暫時隱藏系統指標以避免箭頭／I-beam 交替；文字 caret 以 steady 形狀顯示，遠端同一批 hide/show 只套用最後可見狀態。預設 Vim 未啟用 mouse reporting 時的 alternate-buffer 滾輪 fallback 以 display link 逐幀傳送方向步驟並合併中間回應；實體鍵盤、一般 shell scrollback 與已啟用的遠端滑鼠回報不經此路徑。
- 系統預設模式沿用 OpenSSH 的現代演算法政策；RSA 相容與自訂選項只套用至指定主機。
- `LocalTerminalFileDrop` 將本機 file URL 轉為 zsh／bash 相容的單引號引數；不解析符號連結或讀取內容，拒絕控制字元／換行、非本機 URL、超過256項或編碼後16KiB的整批輸入。`FileDropTerminalView` 在原生終端上接收拖放，只有本機 session 註冊 file URL；`TerminalContainerView` 綁定該窗格的回呼，`TerminalSession` 在送出前重新核對 session／attempt、附加的終端實例、連線及既有提示／TUI護欄。啟用 bracketed paste 時加上對應框定序列，不加 Enter，不改剪貼簿。拖放不透過全域作用中窗格路由，隱藏／關閉／modal狀態拒絕，卸載時清除註冊與待處理目標；SSH／Serial與SFTP傳輸分離。既有護欄無法辨識所有互動程式，使用者仍須確認輸入位置。
- 本機 Terminal 執行 `/bin/zsh` login shell，起始目錄為目前使用者家目錄。
- `TerminalSession.terminalFontSize` 只在該 Session 執行期間保存 10～32 點的字體大小，預設 14 點；縮放入口確認該 terminal 確實擁有鍵盤焦點且沒有 modal／sheet，再交由 `TerminalFontSizePolicy` 計算。`TerminalContainerView` 只在大小改變時透過 `TerminalFontZoom.swift` 更新字體：同步暫用零尺寸以略過 SwiftTerm font setter 附帶的 soft reset，再恢復原 frame，沿一般視窗 resize 路徑通知 PTY 行列數，保留 process、游標模式與 scrollback。字體更新會清除當下 selection，後續選取依新字體座標建立；大小不寫入主機、Logs、同步或匯出，也不跨 App 重啟保存。 終端建立時會在零尺寸、process 尚未啟動前，套用 `TerminalTypography.lineSpacing` 的 1.15 倍行距。此設定只增加 cell height，不改橫向 cell width 或輸出文字；可見列數由實際行高計算，後續字級／視窗縮放沿用同一倍率，不在 SwiftUI 更新時反覆設定。
- Serial 驗證並連接 `/dev/cu.*` 或 `/dev/tty.*`，參數直接傳給固定系統程式，不經 Shell 字串插值。
- SFTP 實作檔案瀏覽、傳輸、覆蓋確認與基本檔案管理；本機 FileManager attributes 與遠端 SFTP v3 attributes 已取得的 POSIX permissions 會交由共用 `SFTPPermissionMode` 格式化成 symbolic／八進位權限，列表不會為每個項目增加額外 `stat` 或 SFTP request。視覺化權限矩陣與八進位輸入使用同一狀態，最後仍透過既有本機／遠端 chmod 流程套用，成功後重新載入實際 attributes，未知權限不套用預設值。本機與遠端檔案拖放使用 App bundle 明確宣告、符合 `public.data` 的私有資料型別，候選與發布驗證會拒絕缺少宣告的封裝。主機庫分類移動則完全在目前 MyTerm 視窗內依滑鼠事件與卡片矩形處理，不建立可供其他 App 傳入的拖放 payload。認證設定沿用相同主機資料與本機加密保管庫邊界。本機瀏覽器會解析可導覽的符號連結，因此 OneDrive 等 File Provider 目錄可留在 MyTerm 內操作。
- 主視窗的 WorkspaceToolbarConfiguration 固定原生工具列承載模式並停用系統圖像／文字模式切換；分頁本身的圖示與標題由自訂 view 保留。配置僅套用所在主視窗，不改工具列身分、分頁排序、拖曳或其他視窗。
- 主機卡片的「開啟 SFTP」由 ContentView 路由到 SFTPHostOpeningController；ContentView 持有穩定的遠端 browser store，SFTPWorkspaceView 觀察該實例，本機 browser store 仍留在原工作區。SFTPHostOpeningPresentation 負責帳號輸入及切換提示。重用依保存主機 ID、實際／預設帳號與連線設定判斷；相同活躍目標只切換畫面，保留目錄與傳輸。換目標前檢查傳輸／檔案操作／覆蓋狀態，確認後再核對最新 inventory、連線 generation 與忙碌狀態，避免過期請求中斷工作或連錯主機。取消不斷線；不新增臨時 SSH 的 SFTP，也不追蹤 shell 目錄。
- SFTPRemoteBrowserStore 以單一佇列依序執行上／下載，工作保存連線generation、原始主機與來源／目的目錄；加入上傳時使用目前目錄快照提示衝突，client在實際執行／發布前重新檢查，不把阻塞的遠端preflight藏在活動傳輸後面。SFTPTransferCancellation只在完整協定要求的邊界檢查，commit開始後拒絕晚到取消；強制斷線使用原連線取消入口。等待中直接移除；正在取消仍算busy，結束狀態不再阻擋主機切換。
- 上傳以成功建立的獨立0700暫存目錄建立清理所有權；不刪原目標，完成後對新目標用標準rename，覆蓋一般檔案則要求伺服器公告posix-rename@openssh.com版本1。同名遠端資料夾或不支援的覆蓋拒絕。下載在同一本機目錄的獨立暫存容器準備，成功後才搬移／替換；取消不發布半成品。commit送出後失去回應與cleanup失敗分別保留待確認資訊，不猜測回滾或自動重試。
- SFTPWorkspaceView在雙欄下方持有全寬傳輸清單，遠端pane不再擁有傳輸列。傳輸列以明確定量樣式繪製實際比例，SFTPTransferItem提供百分比及收尾狀態，未知總量不冒充定量進度。SFTPTransferTiming以單調時鐘及短時間bytes樣本估算速率／ETA，wall clock僅供顯示結束時間，進度更新合併約每0.2秒、UI每0.5秒更新。未知總量不先掃描目錄；最多200筆已結束紀錄留於記憶體，活動工作不受清除／淘汰影響，不持久化或同步。
- SFTP 路徑使用響應式 breadcrumb：空間足夠時顯示完整層級，空間不足時保留前後關鍵目錄並以 `…` 選單收合中段，不使用會遮住文字的水平捲軸。
- 平台辨識先被動解析終端機輸出；已儲存主機中仍未知的平台可在不執行遠端修改的前提下，以背景 SSH probe 讀取作業系統資訊。辨識結果保存於主機資料，供主機庫、SFTP 選擇器、連線分頁與終端機窗格共用 SVG 平台徽章；同一 Terminal Session 對應的 Logs 快照若仍未知，也會只補寫第一次可信結果。

- SFTP 清單的排序與搜尋政策位於 `SFTPModels.swift`：使用已載入的名稱、原始時間／bytes 及既有類型；資料夾優先、缺值置後，同值以自然名稱及穩定身分排序。`SFTPBrowserStores` 快取排序結果，僅於目錄內容／排序變更時重排；搜尋與隱藏檔過濾不重新排序，並收斂可見選取。兩側偏好分別寫入目前通道 UserDefaults 的 `sftp.list.sort.local`／`sftp.list.sort.remote`，不保存搜尋字詞或同步偏好。UI 共用搜尋比對範圍標示符合文字；目錄切換清空搜尋，不增加遠端查詢。

### SFTP 外部編輯回存

開啟前的準備與一般傳輸共用同一序列，不以不可取消的隱藏檔案操作處理。FilePreparation固定原generation／目標／路徑，下載及核對回報合計bytes與階段；僅本機副本只回報下載。跨視窗準備預約在成功、失敗、取消或斷線時釋放，重複入口只定位原工作。取消在完整協定回應邊界檢查，中斷SFTP使用既有transport取消；交付前再檢查取消與目標，拒絕晚到回呼啟動編輯器。清理限於本次未交付副本，不清除既有草稿。互斥操作的忙碌訊息與檔案異常分開。

`SFTPExternalEditStore`跨視窗共用編輯工作，綁定原主機UUID、端點、帳號、連線設定、對應known_hosts公鑰摘要及絕對路徑。每份工作有獨立`SFTP Edits/<UUID>/content/`草稿與`work.json`，不保存密碼／私鑰。`SFTPEditFileMonitor`同時監看檔案和父目錄，合併事件並以兩次穩定內容摘要確認變更；快照串流讀寫、與編輯中的檔案分離。一般上下載及回存共用`SFTPRemoteBrowserStore`的序列，每份工作同時只有一個回存；新儲存保留至舊快照完成後處理。

`SFTPClient`下載時建立內容及基本屬性基準；回存前及替換前核對完整內容摘要，暫存檔的UID／GID／一般權限設定並核對成功後，才以posix-rename替換。ACL／xattr無法透過目前協定完整取得或保留，啟用時須明確確認；特殊權限與非一般檔案拒絕回存。SFTP v3沒有原子比較並交換，最後核對與替換之間仍有競態，不提供多人協作保證。

主動關閉／確認切換經`SFTPRemoteBrowserStore.requestEnd`凍結原generation工作，`SFTPExternalEditStore`核對兩次穩定磁碟摘要；待送、失敗、衝突與未知結果彙整提示，返回會恢復監看，保留後關閉先持久化恢復資料。可清理工作在最後重新核對後，由`SFTPEditCacheCleanup`以不跟隨symlink的檔案描述符限制刪除範圍；先保存cleanupStarted紀錄，最後移除manifest。中途故障保留清理狀態供明確重試，不在啟動時掃除草稿。內部重連、強制／異常斷線仍走保留路徑；舊版無本次連線綁定的工作不自動接管。重啟讀回工作但不自動連線，恢復時重新核對原目標與內容。送出前持久化預期發布摘要，rename回應遺失後可比對遠端內容解決未知結果，不盲目重傳。`SFTPEditQuitGuard`於正常退出時提示仍開啟或未確認回存的工作，允許保留副本退出；不操控外部編輯器。一般傳輸歷史仍只留在記憶體，編輯工作的恢復資料另外保存在本機，不同步。

### 常用指令庫

`CommandSnippetStore`為App共用的本機資料來源，透過`AppPaths.commandSnippetsFile`保存獨立schema；目錄0700、替換檔0600，完整寫入與同步後原子rename，保存成功才更新記憶體狀態。上限500筆、每筆指令16KB、文件16MiB；損壞、重複ID或不支援schema保留原檔並停止編輯，修復後可重新讀取。schema 2把各專案／UID範圍的內容、baseline、待送變更及內部帳號遷移標記一起原子保存；schema 1在首次寫入時保留UUID及內容遷移。指令不納入HostStore或主機匯出。

`CommandSnippetLibraryView`位於`ContentView`工作區右側，只縮小既有終端畫布，不重新建立Session或AppKit pane host。標題按鈕經`TerminalWorkspaceSplitContainer`回呼指定目標；選單／Quick Actions／快捷鍵共用入口。SessionManager的SnippetTargetSelection只在明確點選或鍵盤導覽時擷取Session UUID與attempt UUID；指令庫自動跟隨該選取，搜尋／預覽不改目標。關閉或重連使舊目標失效，版面收斂不自動改投剩餘窗格；主機／SFTP頁不可填入隱藏終端。填入動作攜帶畫面顯示的目標快照，要求仍與目前選取及連線attempt一致。`TerminalSession`與`LoginAwareTerminalView`在送出邊界再次檢查process、可見性、密碼提示及終端模式。SnippetGuardedTerminalView沿用原本游標顯示批次更新，但同步記錄協定的游標隱藏／恢復；替代buffer、隱藏游標或滑鼠回報模式時禁止填入，按鈕与送出邊界共用。一般application-cursor／bracketed-paste模式不單獨阻擋，避免誤擋shell。這些訊號是保守防護，無法辨識所有互動程式；自行隱藏游標的shell也會暫停填入，直到恢復游標。單行拒絕換行／控制字元，走既有send且不寫剪貼簿、不附Enter；多行只有明確複製。提示辨識不能保證涵蓋所有互動程式，使用者仍須確認輸入位置。

`SnippetSyncEngine`執行逐筆三方合併；`CommandSnippetSyncCodec`沿用Master Key與AEAD，以專案／UID、record ID、類型及revision綁定密文。`FirestoreSnippetBackend`只讀寫`users/<UID>/commandSnippets/<UUID>`，保留精確updateTime前置條件，新增限不存在的UUID。舊`vault`及`connectionLogs`格式不變。

`AutomaticSnippetSync`接入既有`AutomaticSyncCoordinator`，共用手動、回前景、喚醒、本機變更與五分鐘前景排程。唯一同步總開關開啟後，指令自動初始化帳號範圍並參與同步；內部遷移標記不是另一個開關，指令失敗時整輪不報全部成功。停用保留本機內容；登出不收送，換帳號不帶入前帳號內容。遠端套用與網路回應均檢查帳號及世代。

自動同步呼叫HostStore.applyVerifiedCloudMerge時使用notifyOnSuccess=false，省略一般成功notice；既有備份、保存與回讀驗證照常執行。有Keychain清理問題仍發出警告，沒有新警告的成功不清掉既有notice。手動進階合併維持預設成功回饋，失敗狀態／重試與衝突確認不變。

衝突採保留副本並等待使用者確認；副本ID依內容與baseline穩定產生，避免重試重複。刪除保留tombstone，不復活原UUID。每範圍最多500筆可見指令及6,000筆含tombstone紀錄，最多32個本機範圍，整份檔案仍限16MiB；滿額時停止操作並保留資料。每筆密文128KiB，網路頁50筆／10MiB、最多120頁／累計32MiB。這些是App處理界線，Rules只強制逐筆owner、欄位、revision及大小，並非帳號總量或費用上限。

同步不操作終端；編輯或填入時重新比對原內容，遠端修改不能靜默覆蓋草稿或送入未預覽的內容。

## 資料保存位置

| 資料 | 保存位置 | 是否跨裝置 |
|---|---|---|
| 常用指令與同步狀態 | `Command Snippets/snippets.json`（本機明文、依帳號範圍隔離） | 總開關啟用後端對端加密同步；不含執行狀態 |
| 主機與群組 | Application Support 內的權限限制檔案 | 啟用同步時，以密文同步 |
| 主機最近成功連線時間 | Application Support 內權限 `0600` 的獨立檔案；只含主機 UUID 與時間 | 索引檔不直接同步或匯出；從已同步 Logs 的成功連線時間補入 |
| SSH 連線稽核 Logs | Application Support 內權限 `0600` 的 `connection-audit-log.json`；包含連線當下的主機、帳號端點、來源裝置、時間及結果，最多 30 天與 5,000 筆 | 啟用同步時，只把已結束紀錄以密文同步；不匯出 |
| 主機密碼 | AES-GCM 本機保管庫；根金鑰為 `WhenUnlockedThisDeviceOnly` Keychain 項目 | 啟用同步時再端對端加密；目的 Mac 解密後寫入其本機保管庫 |
| Master Key、登入狀態 | 與主機密碼共用本機保管庫及單一 Keychain 根金鑰 | 不直接同步 |
| 私鑰檔案與路徑 | 使用者指定的本機位置／本機設定 | 不同步 |
| MyTerm `known_hosts` | 各台 Mac 的 Application Support | 不同步 |
| SSH／SFTP 即時診斷 | Application Support 內權限 `0600` 的連線專用FIFO及有界記憶體；失敗或關閉後移除管道，異常退出殘留於下次啟動清理 | 不同步 |
| 匯出檔 | 使用者選擇的位置 | 不由 MyTerm 自動同步 |

正式 App 顯示名稱已改為 MyTerm，但正式 Bundle ID、Keychain service 與既有 Application Support 識別字保留舊名稱，以維持早期版本升級後的資料與密碼關聯。`MyTerm Dev.app` 則使用獨立 Bundle ID、Application Support 目錄與本機保管庫 Keychain service，開發驗收不得讀寫正式資料或繼承正式 Google session；若舊版 Dev 曾誤匯入正式 session，新版會在隔離通道內執行一次清理，之後 Dev 自行建立的登入可正常保留。

## 端對端加密同步

`AutomaticSyncCoordinator` 是日常同步排程入口，先由 `VaultSetupStore.prepareForAutomaticSync` 在帳號還原後初始化既有本機保管庫，不依賴 Settings scene 出現。協調層並行同步主機與密碼、Logs、常用指令、遠端書籤及 RDP 設定，等待各分項結果。包含原生桌面的版本額外等待 RDP 紀錄。衝突等待確認不阻止 Logs，但不能算整輪成功。主機／密碼及 Logs 仍保留原有加密與資料集合。

AppKit 作用中／非作用中事件控制唯一的前景 5 分鐘同步週期，另接受啟動、喚醒、本機變動及過期 Logs 頁面的要求。本機變動合併約 1.2 秒；執行中合併下一輪要求，不反覆延後目前工作。暫時失敗等待既有週期或明確的回前景／喚醒／手動入口，不設短間隔退避計時器；失敗後的一般資料／狀態變更不會形成緊密重試。整輪 120 秒逾時只取消並等待各同步分項釋放，不另排重試。停用／帳號變更取消舊世代；worker 在網路回應與本機套用邊界檢查取消，舊世代不能發布新帳號的成功結果。

`CloudAccountStore` 的登入還原使用 single-flight 任務與 initial／retryableFailure／blocked／restored 狀態；只有暫時網路或服務錯誤可在後續同步週期再試。`SyncSettingsStore.sessionRecoveryEnabled` 記住最後已知帳號的同步啟用選擇，即使登入暫時不可用也能決定是否允許恢復；它不會在未登入時啟用資料同步。協調層於五分鐘、回前景、喚醒或手動要求時先執行符合條件的登入恢復，成功後接續同步；availability 回呼不會遞迴發出登入請求。主動登出、停用、無憑證或永久失效不進行週期性登入恢復；啟動時原有的單次 session 還原不依賴同步啟用。Google ID Token 更新沿用共用單一更新任務；登入世代檢查拒絕登出後才到達的舊回應。

`ConnectionAuditStore` 保留尚未保存的修訂，即使下載紀錄已在記憶體去重也能重試磁碟寫入；Logs worker 等待 `persistForSync` 成功才標記完成。整輪成功時間按帳號摘要保存於通道專用 UserDefaults；設定的日常同步區只顯示整體狀態與單一整輪成功時間，指令庫另顯示待處理狀態。取消、部分失敗與尚未成功不能當作全部完成。`SyncDiagnosticsJournal` 只在本機保存 allow-list 的有界同步執行事件，不加入同步資料或既有連線稽核；設定內的診斷工具預設收合。

同步是選用功能，資料流如下：

1. 使用者以 Google Desktop OAuth 登入；PKCE、state、nonce 與只監聽 `127.0.0.1` 的暫時回呼降低授權碼攔截風險。
2. 使用者輸入同步密語。MyTerm 以 Argon2id 派生保護金鑰，用來解開或建立 Master Key 封套。
3. 每筆主機、群組、密碼與已結束 Logs 資料使用 AES-256-GCM 加密；Logs 的主機、帳號、位址、來源裝置、時間與結果都位於密文內。
4. Firebase Authentication 限制帳號身分；Firestore Security Rules 只允許目前 UID 存取符合格式的密文路徑。
5. 另一台 Mac 使用相同帳號與同步密語解開 Master Key，再將密碼寫入該台 Mac 的本機加密保管庫。
6. 主機、群組及分類關聯以加密 metadata revision 同步；「立即同步」只觸發目前裝置的上傳與拉取。其他 Mac 於自行同步、回到前景或前景定期事件時拉取，不使用跨裝置 UI 即時推播。

Firestore 不保存明文主機內容、Logs 內容、來源裝置名稱、同步密語、Master Key 或解密後密碼。復原金鑰是使用者遺失同步密語時的獨立復原途徑，MyTerm 不代為保存其明文。

主機與群組刪除會以帶有 revision、裝置識別與 AES-256-GCM 驗證的 tombstone 傳播；遠端刪除套用前會先建立本機還原備份。

SSH Logs 使用 `users/<UID>/connectionLogs/<record UUID>` 的獨立不可變文件，不沿用主機 metadata snapshot 或 tombstone。每次同步先取 Firestore HTTP 回應的伺服器時間，排除超過 30 天的本機資料，再上傳尚未存在的最終紀錄並整理過期密文；因此離線裝置重新上線也不能復活到期紀錄。介面不提供單筆刪除或清除全部，雲端刪除權限只供這項固定期限整理使用。

包含原生桌面的版本另由 RDPLogSync 同步帳號分區的終態紀錄，使用獨立的 rdpConnectionLogs 集合與 rdpConnectionAudit 類型。共用 FirestoreConnectionAuditBackend 及既有保管庫加密，傳輸內容綁定專案、帳號、類型和紀錄 UUID。紀錄不可覆寫。相同識別碼必須核對解密內容。RDPDesktopHistoryStore 先完成私有檔案寫入，協調器才採認該分項成功。SSH 和 RDP 兩項在同一輪均成功才更新帳號的 Logs 時間。主機資料及其他分項另計整輪結果。

ConnectionLogSource 擷取發起端的裝置名稱、識別碼與類型。RDP 紀錄另含卡片名稱快照、時間、狀態、原因代碼及目標比對值。主機變更目的地或遠端帳號時換發目標版本。只有相同卡片與目標的已確認登入時間能更新本機排序，取較新值。主機或紀錄先抵達都可重新比對。排序索引不另外上傳，過期清理保留已建立的排序。新裝置只能從仍可取得的紀錄重建。

## RDP 主機與外部桌面

`CloudSessionKeychainStore` 在本機加密保管庫中，將登入更新憑證與 RDP 分區識別、憑證摘要一併保存並讀回驗證。`CloudAccountStore` 在啟動時從同一份保管庫資料核對專案與工作階段，`RDPProfileStore` 在建立時直接選取已存在的分區和對應的連線紀錄。清單不依賴 Firestore 下載。主機檔的 `lastScope` 不具備選取帳號的權限。

登入還原期間或暫時離線時，只有本機資料可用。`signedInAccount`、同步資格和伺服器驗證仍依線上登入結果判定。相同帳號恢復時保留原有選取與連線操作。登出、切換或已知失效會撤銷舊分區的存取，舊請求無法恢復權限。

首次啟用時，UnifiedSyncSetupStore 在同一個視窗顯示 Google 帳號、SSH 主機與待合併的本機 RDP 主機。保管庫、SSH 資料與密碼驗證完成後，重新核對登入工作階段、目標專案與 UID、RDP 分區世代及清單。RDPProfileStore 將已確認的設定一次寫入帳號分區，之後才開啟同步。採用雲端 SSH 資料也沿用此流程。RDP 首次上傳與讀回由正常同步排程執行。未移入的舊卡片留在本機，僅當前帳號分區的衝突、待傳變更或失敗會影響 RDP 分項結果。

新增主機使用同一個 HostEditorView。HostEditorDraft 共用名稱、位址、群組與備註，按協定區分帳號、連接埠與設定。變更目的地、帳號、驗證方式或切換協定 時清除待存的密碼。儲存只呼叫所選協定的資料庫，既有卡片不能直接互轉。

主機庫共用分類與搜尋，識別時區分協定及 UUID。SSH 沿用平台辨識，RDP 在列表和快速操作使用通用桌面圖示，不從用戶端名稱推測主機系統。RDPProfileStore 在各通道的 `Remote Desktops/profiles.json` 以私有限權檔案保存非機密主機資料、同步基準、衝突與群組移除意圖。主機刪除不影響 SSH 密碼或外部工作階段。雲端只有獨立的 `users/{uid}/rdpProfiles/{uuid}` 集合。沿用保管庫金鑰及依專案、帳號、紀錄類型與修訂綁定的加密。建立時要求文件不存在，後續只接受對應的 updateTime。寫入後讀回比對，衝突保留雙方，已刪除 UUID 不復活。

RDPConnectionFlow 在啟動前重新核對卡片與帳號世代。WindowsAppLauncher 驗證 Microsoft 簽章後，將暫存連線文件交給指定用戶端。外部桌面的登入、連線狀態、憑證及輸入由 Windows App 管理。交接成功不代表驗證成功，也不影響 SSH 排序。

`Native/RDP` 固定來源封存檔、補丁與建置配方。獨立桌面元件內附五個動態函式庫，OpenSSL 與 FreeType 採靜態連結。主程式將 `Desktop.json` 摘要寫入已簽章的 `__TEXT,__rdp_seal` 區段。傳遞連線要求前核對元件簽章、檔案、隔離設定及實際程序。缺件或不符即停止，使用者可另選 Windows App。

包含原生桌面的版本由 RDPDesktopSessions 綁定視窗與卡片。桌面元件直接查詢螢幕尺寸，標題使用啟動時的名稱或位址。元件接受遠端 TLS 憑證後才透過獨立的本機通道提出單次認證要求。主程式複核程序、目的地與版本後，取用對應密碼或以 RDPDesktopLogin 顯示原生面板。一般事件、啟動參數及暫存連線檔不傳遞密碼。

每個原生桌面有獨立的剪貼簿授權通道（fd 11），只交換方向與准駁。RDPDesktopSessions 和 RDPDesktopProcess 核對前景程序、已確認的登入、目前的主機及帳號分區。每次連線都協商文字與檔案能力。每次傳輸都要取得對應操作的授權，密碼標記留在本機。MyTermText 使用 FreeRDP CLIPRDR 回呼，取代 SDL 自動轉送，文字操作僅提供 CF_UNICODETEXT。AppKit 在前景操作時讀寫剪貼簿。每次操作綁定剪貼簿版本與單次請求，純文字等待上限五秒。因協定回應不帶傳輸編號，逾時的回應須丟棄後才能再次請求。若對端不回覆，需重連。內容不進入登入通道、紀錄或雲端同步。

每個原生桌面均繼承獨立 fd 12，對端支援串流及長格式名稱時，MyTermText 以 FreeRDP CLIPRDR 的 FileGroupDescriptorW、FileContents 處理單檔。文字與檔案共用剪貼簿，分開授權。主動貼上綁定當下剪貼簿版本，反向只接受前景複製動作後的新清單。

RDPFileBridge 核對前景操作、剪貼簿版本與工作階段，管理本機檔案 URL。MyTermText 在原 SDL 視窗內顯示不接收點擊或焦點的進度。失焦後只允許進度仍可見的原傳輸繼續，顯示回報不延長資料逾時。主程式確認傳送來源或成功寫入本機剪貼簿後才回報完成。RDPFileStorage 檢查檔案識別和 32 KiB 本機分段。接收完成並核對下載標記後，才在本機限定的剪貼簿提供暫存檔 URL。原子改名前後的暫存身分均有加密收據。清理核對擁有者、檔案識別及隨機標記。使用者貼上的目的檔案由 Finder 管理。未啟用磁碟轉送或上游 Apple 自動檔案橋接。

建立原生桌面時，主程式以父視窗所在螢幕的中心點作為本機子程序的定位參考。子程序依 SDL 可用桌面區域的邏輯寬高各取 75% 置中。定位點無效時回到主螢幕，無法查詢可用區域時沿用 960 × 600。定位參考不寫入卡片或傳入 RDP 協商。喚回既有工作階段不重設視窗。

RDPDesktopSessions 在新工作階段開始時讀取本機解析度偏好。RDPDesktopProcess 以 1920 × 1080 起始，固定版使用 SmartSizing，自動版使用 DynamicResolutionUpdate。sdlDispContext 取得 DRDYNVC 的 DISP 能力後，由 SDL 事件迴圈取樣單一視窗內容區的邏輯尺寸，約 300 毫秒內的變更合併，初次協商及兩次要求之間至少相隔 500 毫秒。要求限偶數寬、伺服器上限和 2560 × 1440 的總像素預算，繪圖另用 Retina 實際像素。

Metal 繪圖器在首次呈現前啟用垂直同步並核對間隔。軟體繪圖透過視窗表面同步。macOS 拖曳視窗時，SDL 主執行緒在系統要求重畫時，會按實際繪圖尺寸等比重畫現有紋理。這個預覽不讀取解碼緩衝，也不提交遠端尺寸或新的滑鼠座標。視窗像素與繪圖尺寸不一致時，事件迴圈依目標尺寸安排短暫重繪，之後只在閒置時確認是否已對齊。單純的尺寸落差不會觸發斷線。正常呈現階段真正的繪圖失敗仍走既有的回復流程。固定與動態模式都從已呈現的畫面計算游標圖內熱點，排除黑邊位移。相同游標圖在同一螢幕、密度及換算結果下可重用。

DynamicDisplay 同時只允許一筆未完成的版面要求。GDI 換緩衝時保留前一張紋理，呈現新畫面後才切換游標換算。按住鍵或拖曳時延後協商，等待期間保留放開事件。若沒有能力、傳送失敗、回覆尺寸不符或五秒未完成，使用本機等比縮放。晚到的有效遠端畫面仍依實際尺寸顯示，不為此再要求版面。調整不建立新連線或登入紀錄。

RDPDesktopProcess 以有序事件配對登入專用通道的 82 位元組憑證訊息。獨立簽章元件透過 FreeRDP 與 OpenSSL 取得葉憑證 SHA-256、有效期間、自簽與伺服器用途檢查結果。只有 FreeRDP 要求決定時才進入 AppKit 核對流程。取用帳密前取得實際 TLS 工作階段的葉憑證，包含受信任鏈。回給 FreeRDP 的接受結果最多只對本次有效。

RDPPeerCheck 將每次連線綁定標準化端點、帳號分區與加密快照。RDPKnownHosts 使用 LocalSecretVaultStore 保存指紋、待核對與退役指紋、封鎖狀態和版本。本人驗證後及送出帳密前都重查版本。RDPKnownHostsList 與 SSH 分開管理。封鎖會撤銷等待中的存取及分享，既有桌面由使用者決定是否關閉。

RDPLocalPasswordVault 將 RDPPasswordVault 接到 LocalSecretVaultStore。密碼綁定帳號分區、卡片、目的地、遠端帳號與隨機版本。先寫入並驗證新密碼，再切換主機檔的版本參照，最後清理失效版本。RDPSync 在同一份受驗證密文中保存卡片與可選密碼。密碼變更參與衝突比對，裝置上的憑證指紋與拒絕狀態不會上傳。

## SSH 密碼流程

- 已保存的 SSH 登入密碼只在設定帳號一致且第一次登入 `password:` 提示時自動送入 PTY。
- 未保存密碼時，MyTerm 暫存該次輸入；只有 OpenSSH 診斷資料確認以 `password` 成功驗證後，才詢問是否保存。若已保存的第一次自動嘗試失敗，後續登入提示改為擷取使用者手動輸入，仍須通過相同 OpenSSH 證據才可詢問取代舊值。
- 強制改密碼使用獨立狀態機：只有先辨識目前密碼提示，才私下擷取新密碼與確認值；兩次輸入必須以固定時間比較一致，且遠端明確回報更新成功後，才詢問是否覆寫本機保管庫。候選值在失敗、取消、不一致、拒絕保存或工作階段清理時覆寫並釋放。
- `keyboard-interactive` 不會被當成可保存密碼，避免誤存 OTP 或一次性挑戰。
- `sudo`／`su` 等後續提示與 SSH 登入回呼分離；MyTerm 只允許使用者在已辨識提示中手動一鍵填入。

## 更新與發布

建置時由 `security-app-licenses.py` 依[授權清單](Config/Security/app-licenses.json)核對來源與相依版本，在簽署主程式前放入授權。原生桌面保有自己的簽章與聲明。App 及解壓後的副本都核對原文。第 2 版起，`verify-signed-release.py` 另從已驗簽的 ZIP 直接核對授權。未公開公告的原始觀測與交付判定分開保存，詳見[原生元件適用性](SECURITY_MAINTENANCE.md#原生元件適用性)。

```text
開發 Mac
  └─ 測試、arm64 Release 建置、固定本機發行憑證簽署、Sparkle Ed25519 簽署
       └─ 私人 GitHub Draft Release
            └─ 人工核對並發布
                 └─ GitHub Actions
                      ├─ 下載並驗證五個 Release Assets
                      ├─ Direct Upload 至 Cloudflare Pages
                      └─ 從外部重新驗證網站、appcast、ZIP 與安全標頭
```

- 更新站部署 job 只允許原庫，手動觸發限 main，並綁定 `production`。實際 reviewer／可部署 refs／environment Secrets 由 GitHub 管理設定控制；沒有遠端設定與 repository Secrets 移轉時，不能宣稱已建立部署核准及憑證隔離。配置與改回私人前的方案限制見 [開發指南](DEVELOPMENT.md#正式部署保護)。
- GitHub Releases 保存正式 ZIP、`appcast.xml`、更新說明、校驗碼與 manifest。
- Cloudflare Pages 提供安裝頁、更新說明與 Sparkle feed；不需要 Cloudflare Worker。

- UpdateLab 更新實驗使用本機 feed、獨立 Bundle ID／資料／Keychain 與臨時 Sparkle 金鑰。準備與封裝驗證透過明確的 `--update-lab-key` 選項核對測試公鑰，且要求隔離身分完整、未內附雲端設定；一般發布與候選版仍使用正式公鑰。
- Sparkle 以 App 內嵌的 Ed25519 公鑰驗證更新。新建置明確禁止安裝套件，只接受應用程式更新。驗證器會拒絕修改過、簽章錯誤或下載不完整的封裝。
- App 建置與測試共用 SDK 和 SwiftPM 產物查詢。SwiftTerm 的 `Shaders.metal` 隨 `SwiftTerm_SwiftTerm.bundle` 封裝，供 Metal 執行期編譯。App 與 ZIP 驗證接受平面或 `Contents/Resources` 布局，要求唯一的原檔與受管來源一致，並拒絕會優先載入的預編譯函式庫。
- MyTerm 自有的 SVG 平台圖示由建置腳本放入標準 `Contents/Resources/PlatformIcons`，執行期只從 `Bundle.main` 載入，不使用會嵌入建置機 fallback 路徑的 executable-target `Bundle.module`。候選 App、封裝 ZIP、GitHub 回下載資產與 Cloudflare 部署前會共同驗證圖示內容並拒絕不安全的 MyTerm SwiftPM resource accessor。
- Sparkle 不要求 App 路徑名稱必須是 `/Applications`，但會拒絕從 App Translocation、唯讀映像、暫時位置或無法替換 App 的位置更新。正式安裝一律先將 `MyTerm.app` 移到「應用程式」資料夾；專案 `build/` 內的 App 只供開發測試。
- 目前未使用 Apple Developer ID，因此第一次手動下載可能需要 macOS 使用者確認。零費用自簽憑證無法取得 Apple Team ID，Keychain 仍可能把每次建置視為新的程式身分；本機機密集中於單一加密保管庫與單一 Keychain 根金鑰，使更新後的驗證不會隨主機數量增加。這不會取代 Sparkle 的更新簽章驗證。

## 儲存庫結構

| 路徑 | 用途 |
|---|---|
| `Sources/MySSHClient` | App 原始碼 |
| `Sources/MySSHClient/Resources/PlatformIcons` | 內建作業系統與設備平台 SVG 徽章 |
| `SelfTests`、`Tests` | 核心、加密、OAuth 與 Firestore Rules 測試 |
| `Resources` | App 圖示、Info.plist 與測試資源 |
| `Config` | 可公開的設定範例與 Sparkle 公鑰 |
| `scripts` | 建置、測試、封裝、發布與驗證工具 |
| `.github/workflows` | GitHub Release 發布後的 Cloudflare 自動部署 |
| `update-site` | Cloudflare Pages 靜態網站來源 |
| `firebase.json`、`firestore.rules` | Firebase Emulator 與正式安全規則 |

`build/`、SwiftPM 快取、`node_modules/`、本機 Firebase 設定、OAuth secret、使用者匯出資料及內部計劃紀錄均不屬於公開原始碼。

## 目前限制

- 需要 Apple Silicon arm64 與 macOS 27 或更新版本。
- 私鑰、私鑰路徑及 `known_hosts` 不跨裝置同步。
- `sudo`／`su` 需要按鈕或快捷鍵，不會自動送出密碼。
- Logs 只記錄由主機庫或快速操作的臨時連線建立的互動式 SSH 連線中繼資料；不包含本機 Terminal、SFTP、Serial、輸入命令或終端機輸出，也無法補回功能啟用前的歷史紀錄。跨裝置只同步已結束紀錄，不顯示其他裝置的連線中狀態或即時計時。
- 跨裝置同步由 App 啟動、回到前景、喚醒、本機可同步資料變動、過期 Logs 頁面及前景定期事件觸發，不使用常駐推播；另一台 Mac 的變更會在下一次同步觸發時套用。App 關閉、睡眠或不在作用中時沒有常駐輪詢保證。
- 目前未使用 Apple Developer ID 與公證，第一次安裝可能出現 macOS 無法驗證開發者的提示。

## 安全控制元件

`SFTPCancellation` 在協定初始化之前保存由 lock 保護的取消動作。Transport 以非阻塞 pipe 與單調時鐘期限進行 poll；取消不等待序列操作鎖，也不在進行中的操作仍持有 descriptor 時關閉／重用它。Browser 的 generation 核對避免舊連線覆寫目前狀態。

`dependency-inventory.py` 讀取 Swift 鎖定檔、Vendor revision 與已審閱的 native binary 資訊；`bind-release-metadata.py` 在簽署前把相依清單與來源 commit 綁入 feed。`verify-signed-release.py` 使用可信公鑰驗證原始 feed bytes 後才信任 URL 或解壓 ZIP，並核對更新說明及五項發布資產。`security-audit.py` 另行檢查目前來源與已發布相依；簽章證明來源，不保證沒有漏洞。操作需求見 [安全維護指南](SECURITY_MAINTENANCE.md)。

安全監測以 `sync-security-issues.py` 將完整成功掃描映射至 bot 所建立的 Issue，依公告／元件／範圍去重；只在原庫預設分支排程／手動工作授予 issues:write。公開庫需明確 `--allow-public`，fork 不會自動執行監測；輸出僅含公開公告與選定的相依／接受狀態欄位。監測成功與風險是否存在分離；PR／發布的安全門檻獨立保留阻擋條件。

安全報告的 npm 修補版與相依路徑由 `security-risk-context.py` 補齊；`Config/Security/impact-assessments.json` 保存綁定來源雜湊與版本的逐案評估，失效後回到待確認且不豁免安全 gate。`security-issue-format.py` 統一精簡格式、台灣時間、公開欄位快照與歷史遷移；Issue 同步先驗證完整報告及準備所有變更，再以原有權限邊界寫入。

開發相依掃描同時查詢 npm audit 與 GitHub Advisory Database 的全鎖檔版本範圍，按公告／元件合併；任一資料源或批次失敗都保留失敗狀態，不以部分結果解除風險。

`render-release-notes.py` 是私人／公開發布共用的更新說明 HTML 產生器，保留文字 escaping 與原段落內容，統一版本標題。專用 release-notes.css 只負責窄幅深淺色呈現；HTML 仍在既有流程中簽署並驗證，不包含網站導覽。

Firebase 開發工具使用鎖檔與 npm 封裝完整性驗證。安裝時會核對 firebase-tools 與 superstatic 的檔案雜湊。Firebase CLI 直接使用原廠的 `Minimatch` 類別呼叫，只有 superstatic 需要改用具名匯入，改寫前後均核對雜湊。CLI 啟動時唯讀核對這兩份檔案及實際相依。命令限制、深度驗證與公告監測仍各自執行。詳見[安全維護指南](SECURITY_MAINTENANCE.md)。

`scripts/project-python.sh` 是管理／測試／發布腳本的 Python 選擇入口，接受明確指定的受支援執行檔、專案隔離環境或 PATH；拒絕低於3.12，不覆蓋系統Python。`setup-security-tools.sh` 使用相同選擇建立獨立驗簽venv；此工具環境不隨App封裝。

安全監測會核對兩個實測 CPython 來源與受管版本。`security-python-maintenance.py` 使用掃描時間換算的台北日期及 `Config/Security/python-runtime.json` 內已核對的官方時程，產生獨立於漏洞分流的工具維護提醒。既有彙總寫入程式會讀回狀態，`maintenanceDigest` 將提醒連結至通知結果及監測收據。導入提醒前的舊證據仍可讀取。健康檢查獨立核對已保存的結果，不依賴受管 Python 環境。

`scripts/project-node.sh` 選擇Node 24 LTS並提供npm入口，Firebase子程序及npm稽核使用同一環境；不更動全域Node或App執行期。

## 同步服務可用性說明

`scripts/invite-sync-user.sh` 是維護者本機的獨立管理入口，透過 Google Cloud CLI 的使用者授權呼叫官方管理 API，只查詢指定 email 並按需預先建立身分。專案綁定與管理憑證保存在 Git 排除的 `Config/Local/SyncAdmin/`，不屬於 App 或獨立來源輸出。當 Firebase 回傳數字專案編號時，工具只讀取本機綁定專案的 Resource Manager 中繼資料，核對文字 ID、數字編號與啟用狀態。它不讀寫 Firestore、不修改既有帳號或服務設定；Google 登入與 UID 隔離仍由原有流程負責。

帳號加入代管服務的限制由 Firebase 控制；成功登入後的 UID 所有權、同步排程、加密及資料格式保持不變。`GoogleFirebaseAuthClient` 在建立 session 前先辨識 HTTP 錯誤與 HTTP 成功內的登入錯誤、帳號確認及額外驗證；只有明確的 `ADMIN_ONLY_OPERATION` 才顯示未開放提示。UID、兩種 token 及有效期限完整有效時才傳回 session；未知或缺欄位回應顯示固定錯誤，不顯示原始回應或 Google 錯誤描述。Google 錯誤只保留白名單代碼。Loopback 頁面只確認收到 Google 回應，最終登入結果以 App 為準。建置時可將 `Config/Local/CloudSyncServiceNotice.txt` 嵌入 App。這段文字只屬於建置資訊，設定頁不顯示，登入與權限判斷也不使用它。

`GoogleSignInRetryCredential` 保存 process-local 的已驗證 Google token、原始 callback URI、client／project 綁定及固定到期界線。`CloudAccountStore` 只在明確未開放時保留它，使用單一請求與帳號世代防止重複／過時登入；`GoogleFirebaseAuthClient.prepareSignIn` 完成 Google 驗證，`completeSignIn` 可重試 Firebase 交換。 Google 驗證成功但服務明確拒絕新帳號加入時，已驗證的 Google ID token 只在目前程序記憶體保留最多 30 分鐘，且受 Google 到期時間及 30 秒安全餘裕限制。單調時鐘避免系統時間回撥延長期限；重試不續期，不保存至磁碟／Keychain 或診斷紀錄。到期、登入成功、登出、取消、切換帳號及程序結束時釋放；原 Firebase 登入狀態的保存方式不變。

### SFTP 書籤與同步

SFTPDirectoryBookmark 定義不同的本機／遠端型別，遠端包含主機UUID、位址、port及有效SSH帳號，不複製憑證設定。App共用SFTPBookmarkStore以通道隔離的 `SFTP Bookmarks/bookmarks.json` 原子保存本機清單及分帳號遠端內容／基準／revision／tombstone。書籤選單位於路徑列；管理頁以原內容與帳號scope核對修改，防止過期表單覆寫。

SFTPBookmarkSyncCodec只接受遠端型別，以既有Vault Master Key及專案／UID綁定的AEAD封套上傳到獨立 `users/{uid}/sftpBookmarks/{UUID}`；FirestoreBookmarkBackend使用精確updateTime CAS，SFTPBookmarkSyncEngine三方合併並持久保存刪除，語意重複依完整目標／路徑合併。衝突候選本機保留，確認後才送出；刪除對修改不復活原UUID。AutomaticBookmarkSync是AutomaticSyncCoordinator的第四個分項，沿既有開關、排程及整輪成功判斷，不另建計時器。

本機目錄讀取成功後才提交路徑／歷史；遠端书籤跳轉核對當前主機與帳號、忙碌狀態，目錄要求另有識別，回覆須同時符合連線generation。跳轉讀取時傳輸佇列等待，編輯回存仍綁定原路徑。同步不觸發目錄存取、SFTP連線或變更畫面位置。

## 開發工具風險決策

Sparkle 的單一 package-update 公告由 `security-sparkle-applicability.py` 限定判定：目前來源綁定標準建置／封裝／簽署入口，已發布 App 則重新驗證官方五項資產、ZIP 內的產品／框架身分與 signed-feed 設定。兩個範圍不共用結論，原始命中仍保留；正式交付另核對當次簽署成品。判定條件或證據失效時，只能保守重開本機制結案的原 Issue，不能因監測失敗留下成功的不適用結論或關閉其他風險。此機制不執行安裝器，也不授予漏洞例外。

PR安全流程分離技術驗證、政策等待與最終彙總。`security-ci-gate.py`以已審base規則判斷政策差異，保存技術run／attempt／head／base／測試commit及報告摘要；政策敏感PR透過無機密的`policy-approval` environment等待維護者決定。核准後只核對精確Review及仍有效的技術證據，另以GitHub artifact摘要和獨立掃描日誌交叉驗證，不重跑整套技術工作。最終彙總保留原必要檢查，證據未知、失敗、非預期略過或變動時阻擋。受保護的 `decision.codeQL` 決定分析要求。啟用時政策 PR 彙總與所有 PR 合併前都核對四語言 SARIF，普通 PR 的分析可與技術工作並行。停用時保留政策與提交核對，明列未執行。維護者另核對 GitHub Default Setup，CI 不取得管理權限。

已結案的條件式接受保留為歷史，不再做個案專屬查詢。日常入口使用通用來源政策審閱，與工具清冊、公告查詢及風險gate分開；新公告另案處理，不授予永久豁免。供應商證據有限及未驗證環境明列限制，詳見[安全維護指南](SECURITY_MAINTENANCE.md)。

Python 安全工具須先執行 `scripts/setup-security-tools.sh`：以固定官方 wheel／雜湊準備 pip 與獨立 certifi，分別核對獨立與 pip 內附 CA 後再進行網路驗證。兩份官方 CA 可為不同版本，各自必須符合固定版本與摘要；不修改 pip 內附檔案。監測同時盤點來源與當次受管環境；既有 App 不含這些工具，不需更新 App。只對專案安全入口使用已核對 CA，不修改系統信任；詳見[安全維護指南](SECURITY_MAINTENANCE.md)。

PR基準審閱由同一評估器讀取GitHub即時PR與review資料；其他作者使用原生APPROVED，本人建立PR可用綁定head/base及政策原始摘要的明確COMMENTED紀錄。API操作只讀，核准資格與安全掃描結果分開判斷；合併前需再次核對，無新增高權限事件或自動合併。此紀錄是維護者決策，非第二人審查或不可修改簽章。

套件查詢按實際collector隔離失敗，OSV與GitHub補充查詢分別產生`packageMonitoring`收據；成功群組的風險保留，失敗群組不產生解除資格。套件查詢結果不代替原生／供應商覆蓋，亦不要求日常重做AST或Go原始碼引入圖。

監測收據把報告hash、run／attempt／commit及兩種Issue寫入結果綁在一起；獨立健康查詢驗證保留artifact，健康發布器只維護自身Bot紀錄。故障與恢復的通知路徑不依賴完整套件回歸，不授予風險解除權限。

工具監測分離清冊（`security-toolchain-inventory.py`）、套件／原生／官方公告查詢、來源收據（`security-toolchain-providers.py`）及覆蓋彙整（`security-toolchain-report.py`）。`security-toolchain-impact.py`只附加綁定精確清冊的本機評估，不改gate結果。部分掃描只能新增已查證風險，`sync-security-monitor-status.py`另保留覆蓋與公告待審狀態；來源政策核准不授予漏洞例外。

Firestore 供應商查詢綁定精確 JAR 與已接受的有限證據界線；公告游標另綁定實際用途來源，未審公告保留追蹤，發布／部署仍阻擋。查詢完成不代表子相依完整掃描，亦不取得自動結案資格。


GitHub自動化經 `project-gh.sh` 使用專案隔離的官方CLI，Python子程序亦明確指定此入口。`project-gh-runtime.py`驗證封裝與安裝檔案後才執行；`go-build-inventory.py`只讀已驗執行檔的Go建置資料，將模組與stdlib依各平台加入OSV查詢。模組存在不等於受影響函式可達，未知適用性保留告警並阻擋發布／部署，不把CLI父版本更新當作所有內附相依已修補。


pip子集適用性在完整版本命中合併後進行，原始結果與精確不適用證據分開保存；只移出具有完整、同環境證據的三筆setuptools及一筆msgpack結果。此層不提供一般風險接受，也不補齊缺少的provider收據。

執行環境核心另由`security-runtime-advisories.py`查核：Node.js按同一官方提交的逐檔公告清單及Git blob核對，不依賴可能落後的彙整index；CPython以當次解譯器身分與版本對應官方release commit，再查OSV的commit公告。原始查詢與環境origin獨立保存，未知版本／格式、缺檔或分頁不完整均阻擋。此對應不證明下游廠商補丁、原生庫或無CVE新聞已涵蓋，也不單獨授予自動結案資格。

核心公告保留各執行環境的版本判斷和嚴重度證據。CPython 公告缺少文字等級時，採集程式只會依已驗證的 OSV 來源，透過 GitHub 讀取同一筆 Python Software Foundation 發布的 CVE。相同公告在同輪只讀取一次，各來源分別核對。分流時同時檢查原始與彙整觀測，轉存流程沿用既有原單索引與收據。已審 PSF 編號另核對官方內容、雙向 CVE 別名及受影響分支，保留原始編號。兩個受管來源的證據必須一致才可轉入候選。

供應商公告適配器僅處理實際部署工具與 Rules Java，保留有限證據與元件風險的區分。OS／runner 映像更新不參與查詢、通知或 gate。Git checkout 契約取代日常來源指紋核准；一般 CI 可先驗證，真正政策修改在精確 head／base 的最終 PR 審閱後才可合併。套件鎖檔、資產 hash／簽章與必要 CI 保留。

`security-audit.py` 在各 collector 完成後、合併與適用性註記之前保存 `collectionEvidence`。合併用途核對完整 collector 分區與原始風險投影，再獨立評估原有四組 collector；擴充結果的相同公告、版本或註記不會移除原有風險。所有結果持續寫入完整報告及通知。缺少分區、報告與證據不一致、查詢失敗或覆蓋不足均阻擋；預設發布用途仍評估完整風險。這份證據不是簽章，CLI 不接受外部報告作為通過依據，來源與精確 PR 審閱仍是修改政策的控制點。

Java 入口依 macOS arm64／Linux x86_64 選擇各自固定封裝，先核對完整檔案與信任清冊；CI 準備專案隔離 JDK，不再繼承 PATH 的 Java。Linux 封裝只接受 manifest 固定的內部授權文件連結；修改或缺漏仍拒絕。

`java-trust.json` 固定官方建議的四類根憑證移除措施。Java setup 從完整核對的官方清單衍生預設 `cacerts`，只移除清單中仍存在的指定憑證；其他憑證及 JDK 程式檔案不變。verify 分別比對官方 manifest 與唯一允許的衍生信任檔案，不自動修復漂移。Rules、Firebase 與盤點共用同一 JDK；supplier 報告將實際信任措施、環境、版本與公告內容綁定，gate／Issue 寫入前重驗。此證據只涵蓋指定公告，不授予其他供應商問題結案資格。

專案 Python 的 OpenSSL 供應商修補由 `security-openssl-supplier.py` 負責：collector 記錄程序實際載入的函式庫身分，獨立驗證器核對精確官方套件內容、逐 CVE 修補紀錄及 live CNA。報告保留原始版本命中與獨立修補證據；gate／Issue 寫入前重驗，解除僅限同公告的全部相關環境／origin，不授予整個 Python collector 一般結案資格。其他內附元件、未知封裝與 OS 排除界線不變。

完整Linux安全流程的Python啟動邊界由 `project-openssl-runtime.py` 與 `python-openssl-env.sh` 共用：只讀取已驗證官方deb中的兩份函式庫，啟動前核對檔案，啟動後由Python自身映射再次確認。`python-toolchain.py` 在當次工具／CA檢查中拒絕回落到系統來源。報告將此副本標示為project-isolated-official-package，保存實際loadedPaths，不虛報為dpkg安裝；獨立健康流程不依賴此準備，所有未知來源仍保留風險。

精確平台／封裝適用性由 `security-project-applicability.py` 產生獨立證據：受管 Python 真實平台、已審官方 gh 建置來源圖及 upload-artifact 子集，分別綁定當次官方公告與實際資產。報告保留 rawFindings 的完整分割與可重驗 proofs；不讓一個來源的判定覆蓋其他環境。Issue writer 在完整來源／正式資產監測後，以 snapshot 中的 applicabilityResolution 辨識本機制的「不適用」結案；後續證據失效時警示，確認實際影響才重新開啟同一筆，其他 not_planned 歷史不沿用。未來未知來源或不完整查詢維持待審／阻擋。

精確用途判定由 `security-usage-applicability.py` 核對已審官方工具內容、完整 Action 入口、專案工作流程與呼叫腳本，以及逐公告前提。這涵蓋未呼叫的功能及設定明確排除的觸發條件，不把僅降低暴露的情況視為不適用。每個 origin 綁定各自版本集合，跨環境不能借用；多個來源共用公告也分開驗證。流程／來源／公告變動即保留告警，保留原始版本命中，確認影響才重開原單。

新增公告仍各自綁定證據：pip 的另一筆 C 解碼器公告透過完整官方修補檔與現有純 Python 封裝核對；GitHub CLI 的 HTML Parse／Render 公告同時核對官方 binary、來源建置圖及 Go 函式名稱表（含 inline 名稱），不以模組存在或一次字串搜尋推論可達性。Undici 的自訂 TLS callback、WebSocket 與 npm 安裝流程分別核對實際入口；npm 關閉安裝腳本的判定不套用到 Actions 的實際 HTTPS 呼叫。尚未修補的 Actions HTTP／XML 風險持續保留，發布影響由獨立用途政策核對，不藉不適用分類解除。


發布決策由`security-release-policy.py`讀取`release-decisions.json`，在完整當次掃描上產生獨立`releaseDecision`，不改findings、嚴重度或acceptedRisk；獨立Issue轉候選由另外的分流／保存流程負責。用途明分candidate／publish／deploy；精確官方資產、已審消費來源與公告變動時拒絕沿用，App版號變動本身不構成失效。公開入口與部署驗證資產簽章、來源及當次 GitHub main 安全關卡與受審 CodeQL 政策；監測artifact還要對照獨立run日誌中的掃描報告摘要，避免以同包自述hash冒充完整性。此證據不代表完整供應鏈無風險；必要證據缺漏與具體交付未解風險仍阻擋。狀態明分維護子項及版本交付，正式更新驗收／清理前不結案。

### 版本候選、獨立 Issue 與發布決策

所有監測來源共用 `security-risk-triage.py`。原始觀測按公告、元件、範圍及各環境來源保存。每項的 `issueAction` 決定是否有足夠證據新增或重開獨立風險單。確認須有當前版本、正常使用、必要前提、影響及可重驗來源。既有指定追蹤單維持原處置。#183 顯示統計、部分待審公告、優先候選與完整報告入口。`releaseEffect` 另決定發布檢查，版本候選的提醒條件及既有八項用途限制不變。

正式監測在寫入 Issue 前，先把完整掃描、跨輪狀態及歷史變動分檔保存。兩個寫入步驟各自從 GitHub 下載該次成品，核對執行編號、嘗試次數、提交、雜湊及檔案原文。#183 僅保留有限摘要與驗證用指紋。成功收據將兩次讀回結果與原單關聯綁在一起。下輪從已驗證的成功成品還原未決事項，並以該輪報告重建候選清單。歷史檔不參與新判定。

發布階段另由 `security-release-tool-use.py` 核對受審工具的使用證據。只對來源完整、僅版本命中且能在每條路徑重驗排除受影響操作或其必要前提的開發工具，回傳當前環境與階段的提醒。獨立開單、候選追蹤及原始觀測保持不變。CI 的預覽不能代替公開或部署時的實際驗證。

監測用公告 ID、元件和範圍識別同一筆觀測，按環境核對每個來源及版本。建立新的工具 Issue 後，監測會讀回機器人原單，把編號、狀態與內容指紋及來源記入當輪寫入結果。成功收據綁定原單索引。後續監測只從已驗證的主分支監測成品取得這些關聯。仍須以本輪證據判斷影響，合併與發布都不以歷史原單授權。

彙總頁分列優先待審、本輪候選與歷史，時間表示最後內容異動。先讀回候選才能轉存。原有受影響來源須有同環境結案證據，剩餘來源須符合候選條件。人工介入、衝突或證據不足時保留原單。仍有具體影響時獨立追蹤，必要時重開原單。已審預告與正式公告的對應以精確指紋及成功查詢驗證。

原始觀測與嚴重度保持不變。正式監測先保存並讀回彙總頁，核對候選及原單對應後才能以「轉候選監測」關閉指定 Issue。保留原單及版本與環境歷史，有具體影響時重開原單。收據以 `candidateDigest` 核對報告和兩份寫入結果。部分失敗禁止結案。已審預告移至歷史須精確核對訂閱與正文指紋。

已核對仍只有預告的Node官方內容可列為awaiting-details，保留通知而不自動停發；必須精確匹配來源、內容與實際工具版本。公告轉為新細節、來源失敗或工具改變時不得沿用，具體交付風險仍須判斷。本機資料與GitHub Issue是否開啟都不是發布授權。此分流沒有期限展延，普通臨時例外規則不變。

picomatch 的精確判定獨立驗證專案 npm 相依與官方 npm 內附兩個來源，綁定完整鎖檔、官方封裝、實際消費程式與固定輸入。GHSA-fc5q-39xc-vjpf 已經審閱的官方撤回另標示為 `withdrawn`，不偽裝為用途不適用或套件已修補，也不排除任何矛盾的現行命中。公告內容／撤回時間與原工具證據每次重驗，撤回取消、重新公告、來源漂移或查詢失敗仍阻擋並告警，確認影響才重開原單。監測先保存撤回審閱而不自行關閉，維護者須在正式監測與健康收據驗證後結案；原始歷史及其他告警保留。
