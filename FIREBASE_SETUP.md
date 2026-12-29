# MyTerm Firebase 與 Google 登入設定

**繁體中文** | [English](FIREBASE_SETUP.en.md)

本文件供「從原始碼自行建置，且希望啟用 Google 登入與跨裝置同步」的開發者使用。

## 先確認你是否需要設定

| 使用方式 | 是否需要自己的 Firebase 專案 |
|---|---|
| 安裝 MyTerm 官方發布版 | 本機功能不需要；開發者代管同步暫不開放新使用者，既有使用者可繼續使用 |
| 從原始碼建置，只使用主機、SSH、Terminal、Serial、SFTP | 不需要；沒有雲端設定時會建立純本機版 |
| 從原始碼建置，並使用 Google 登入與跨裝置同步 | 需要；請依本文件建立自己的 Firebase／Google Cloud 專案 |

不同 Firebase 專案的帳號、UID、Firestore 資料與同步密文彼此獨立。自行建置的 App 不應使用 MyTerm 官方 Firebase 專案。

## 服務使用範圍與登入提示

開發者代管服務受免費方案額度限制，暫不開放新使用者。MyTerm 本身保留同步能力；自行架設時使用自己的 Firebase 專案與服務政策，無需連接開發者的服務。不同專案的既有密文與帳號不會自動轉移，不能把更換 Project ID 當成資料遷移。

若看到「此雲端同步服務暫未開放此 Google 帳號使用」，既有使用者先確認 Google 帳號是否正確；新使用者請依本指南自行架設並建置。這不是要求建立另一組 MyTerm 帳戶。一般網路錯誤、服務配額或 Google 憑證問題不會被一律解讀為這項限制。

維護自己的服務時，可在 Firebase Authentication → Settings → User actions 關閉「Enable create／啟用建立功能」，限制新帳號加入服務；保留 Google provider 才能維持既有帳號登入。這不限制既有帳號用量，也不取代 Firestore Security Rules。變更後核對既有登入／重新啟動後恢復／同步，以及新帳號被拒絕；不要直接關閉 Google provider 或啟用不相容的 App Check enforcement。

含雲端設定且非 Update Lab 的建置會將選用的 `Config/Local/CloudSyncServiceNotice.txt` 嵌入 `MyTermCloudSyncServiceNotice`。自架時可省略此檔，請勿放入憑證或私人資料。「帳號與同步」不顯示這段文字。若 Firebase 拒絕登入，使用者仍會看到對應的錯誤訊息。

## 架構與安全邊界

MyTerm 的雲端流程分成兩層：

1. Google Desktop OAuth 取得 Google ID token，再由 Firebase Authentication 建立 Firebase UID 與 ID token。
2. 使用者啟用同步後，MyTerm 才以 Firebase ID token 存取 Cloud Firestore。主機、群組、密碼與已結束的 Logs 會先在 Mac 上端對端加密，Firestore 只保存密文與必要的版本資訊。

真正的資料存取邊界是 Firebase Authentication、專案內的 [Firestore Security Rules](firestore.rules) 與 MyTerm 的端對端加密；OAuth Client ID、Desktop Client Secret 與 Firebase Web API Key 會隨桌面 App 發布，不能視為伺服器端秘密。即使如此，本專案仍禁止把實際設定檔提交至 Git，避免專案識別與操作資料被誤用。

## 需求

- 一個可管理的 Firebase／Google Cloud 專案。
- 使用[專案固定的 Node.js 24.24.0](Config/Security/node-tools.json)。在 Node 24 系列中，Firebase SDK 最低需要 24.12.0，完整工具鎖檔中的 node-gyp 與 re2 至少需要 24.15.0。

- 在 Apple Silicon 開發 Mac 上，Firestore Emulator 1.23.0 需要 Java 25。先依[開發指南](DEVELOPMENT.md#apple-silicon-的隔離基底與-java)準備專案隔離的 Temurin 25。這不會更動系統 Java，App 使用者也無須安裝 Java。
- 專案固定 Firebase CLI，安裝及準備方式見下方第 7 節。後續命令使用 `scripts/firebase-tools.sh`。
- 開發工具需要 Python 3.12 以上。CLI 啟動前會核對鎖檔、Rules 測試套件的 peer 相依與兩處 minimatch 匯入。執行 `./scripts/project-node.sh --npm run test:development-tools` 可驗證實際消費端。
- macOS 27、Apple Silicon 與 Xcode 27 或相容 Command Line Tools，用於建置 MyTerm。

Firebase 工具入口僅支援本指南的 Firestore 部署、基本帳號設定及 `demo-myterm` 本機 Emulator；Auth 匯入、Hosting、替代設定與任意測試子命令會被拒絕。相依例外、期限與限制詳見[安全維護指南](SECURITY_MAINTENANCE.md)。

Firestore Emulator 的規則檔路徑、專案目錄與符號連結指向不得包含 `{`／`}`；專案入口會在啟動前拒絕，作為保留的輸入防護（原 braces 公告已撤回）。若遇到此訊息，請使用不含大括號的路徑；不要繞過 wrapper。正常規則檔修改後的自動重載仍可使用。詳見[安全維護](SECURITY_MAINTENANCE.md)。

## 1. 建立 Firebase 專案

1. 在 Firebase Console 建立新專案，或將 Firebase 加入你可管理的 Google Cloud 專案。
2. 記下 Firebase Project ID。後續 Firebase、OAuth 與本機設定必須使用同一個 Project ID。
3. 不要把本文件中的 `YOUR_FIREBASE_PROJECT_ID` 當成實際值。

Project ID 不是密碼，但它決定部署與資料存取的目標。部署指令必須每次明確指定，MyTerm 不提供預設正式專案。

參考：[Firebase 專案與 Apple App 設定](https://firebase.google.com/docs/ios/setup)

## 2. 啟用 Firebase Authentication

1. 在 Firebase Console 開啟「Authentication」。
2. 進入「Sign-in method」，啟用 Google 登入供應商。
3. 設定專案支援電子郵件。

MyTerm 會呼叫 Firebase Identity Toolkit 與 Secure Token API，把 Google ID token 換成 Firebase session 並更新登入狀態。若 Google provider 未啟用，Google OAuth 即使成功，Firebase 登入仍會失敗。

參考：[啟用 Google 作為 Firebase Authentication 登入供應商](https://firebase.google.com/docs/auth/web/google-signin)

## 3. 建立 Cloud Firestore

1. 在 Firebase Console 建立 Cloud Firestore 的 `(default)` database。
2. 選擇適合使用者與法規需求的區域；建立後通常無法直接更換位置。
3. 初始規則模式不代表 MyTerm 的最終權限。正式使用前必須部署 repository 內的 `firestore.rules` 與 `firestore.indexes.json`。

MyTerm 使用以下資料路徑：

```text
users/<Firebase UID>/vaultKeys/current
users/<Firebase UID>/vault/<record UUID>
users/<Firebase UID>/connectionLogs/<record UUID>
users/<Firebase UID>/rdpConnectionLogs/<record UUID>
```

Repository 內的 Rules 只允許已登入使用者存取自己的 UID 路徑，並限制文件欄位、大小、revision 與密文格式。`connectionLogs` 是建立後不可更新的加密最終紀錄；刪除權限只供 App 執行固定 30 天到期整理，Logs 介面不提供人工刪除。不要以測試用的全開規則取代它。

參考：[建立與管理 Cloud Firestore database](https://firebase.google.com/docs/firestore/manage-databases)

## 4. 登錄 App 並取得 Firebase 設定

1. 在 Firebase 專案設定中新增 Apple App。
2. Bundle ID 必須與 [Resources/Info.plist](Resources/Info.plist) 的 `CFBundleIdentifier` 相同；原始專案預設為 `tw.local.MySSHClient`。Fork 若更改 Bundle ID，Firebase App 與 plist 也必須一起更改。
3. 下載 `GoogleService-Info.plist`。
4. 保存為：

```text
Config/Local/GoogleService-Info.plist
```

`scripts/configure-cloud.sh` 只從這個檔案讀取 Firebase API Key 與 Project ID。MyTerm 執行時使用產生後的 `MyTermCloudConfig.plist`；一般建置不需要把原始 `GoogleService-Info.plist` 包入 App。

## 5. 建立 Google Desktop OAuth Client

1. 在同一個 Google Cloud 專案設定 OAuth consent screen／Google Auth Platform 品牌與目標使用者。
2. 若應用程式仍處於 Testing，將實際測試帳號加入 test users。
3. 建立 OAuth Client，Application type 選擇「Desktop app」。不要建立 Web application client。
4. 下載 OAuth client JSON，保存為：

```text
Config/Local/GoogleOAuthClient.json
```

Desktop client 不需要在 Console 固定登錄 redirect URI。MyTerm 每次登入只在 `127.0.0.1` 隨機連接埠啟動短期 callback，並使用 `openid email profile` scopes、PKCE、state 與 nonce。

參考：[Google OAuth 2.0 for Desktop Apps](https://developers.google.com/identity/protocols/oauth2/native-app)

## 6. 產生 MyTerm 雲端設定

確認兩個輸入檔都存在：

```text
Config/Local/GoogleService-Info.plist
Config/Local/GoogleOAuthClient.json
```

接著執行：

```sh
chmod 600 Config/Local/GoogleService-Info.plist Config/Local/GoogleOAuthClient.json
./scripts/configure-cloud.sh
```

腳本會確認 OAuth JSON 格式、兩份設定的 Project ID 一致，並產生：

```text
Config/Local/MyTermCloudConfig.plist
```

三個實際設定檔都位於 Git 排除的 `Config/Local/`，不得 commit、上傳 Issue、附在 Release 或貼到聊天中。可以用下列指令檢查格式與鍵名；輸出實際值時請自行避免錄影、截圖或分享：

```sh
plutil -lint Config/Local/GoogleService-Info.plist
plutil -lint Config/Local/MyTermCloudConfig.plist
jq -e '.installed.client_id and .installed.client_secret and .installed.project_id' \
  Config/Local/GoogleOAuthClient.json
```

## 7. 測試並部署 Firestore Rules

安裝鎖定的 Firebase 工具，唯讀核對原廠檔案後，先在本機執行模擬器測試。

```sh
./scripts/project-node.sh --npm ci --ignore-scripts
./scripts/project-node.sh scripts/verify-firebase-tools.cjs --apply-minimatch
./scripts/project-node.sh --npm run test:firestore-rules
```

登入 Firebase CLI：

```sh
./scripts/firebase-tools.sh login
```

確認目前帳號有權管理目標專案後，明確指定 Project ID 部署 Rules 與 Indexes：

```sh
./scripts/project-node.sh --npm run deploy:firestore -- --project YOUR_FIREBASE_PROJECT_ID
```

部署腳本在缺少 `--project`、格式不合法或 Firebase CLI 失敗時會停止。不要把正式 Project ID 寫回 `package.json`、`.firebaserc` 或範例設定。

參考：[Firebase CLI 部署與 `--only firestore`](https://firebase.google.com/docs/cli)

## 8. 建置含雲端功能的 MyTerm Dev

只要 `Config/Local/MyTermCloudConfig.plist` 存在，標準開發建置就會把 allow-list 中的四個執行期欄位放入 App。下列 Dev 版本僅為命名範例，請依實際目標版本調整：

```sh
./scripts/run-dev-app.sh \
  --version 1.0.22-dev.1 \
  --build "$(date '+%Y%m%d%H%M%S')"
```

建置後可以確認檔案存在，但不要公開其內容：

```sh
test -f "build/dev/MyTerm Dev.app/Contents/Resources/MyTermCloudConfig.plist"
```

若 `MyTermCloudConfig.plist` 不存在，App 仍可建置與使用本機功能，但設定頁的 Google 登入與同步會回報尚未加入雲端設定。

## 9. 人工驗收

至少完成以下案例：

1. Google 登入成功，顯示正確帳號，重新啟動 App 後可安全還原登入狀態。
2. 未啟用同步前，既有本機主機與密碼不會自動上傳。
3. 啟用同步時可建立同步密語與復原金鑰，Firestore 只出現目前 UID 下的密文文件；`connectionLogs` 不含明文主機、帳號、位址、來源裝置、時間或結果。
4. 第二台 Mac 以相同 Google 帳號與同步密語復原後，能取得主機、群組、密碼與已結束 Logs，並實際建立 SSH 連線。
5. 不同 Firebase UID 無法讀寫另一個 UID 的 `users/<UID>/...` 路徑。
6. 主機或群組刪除以加密 tombstone 傳播，目的 Mac 套用遠端刪除前會建立本機備份。
7. A 裝置的 SSH 仍在連線時，B 裝置看不到該筆進行中 Logs；A 完成、失敗或取消後，B 才取得一次含來源裝置名稱的最終紀錄。
8. 超過 30 天的 Logs 不會由離線裝置重新上傳，且到期密文會在下一次同步時整理。
9. 停用同步後，本機 SSH、Terminal、Serial、SFTP 與本機 Logs 仍可正常使用。

## 常見問題

### App 顯示尚未加入雲端設定

確認已執行 `scripts/configure-cloud.sh`，且建置前存在 `Config/Local/MyTermCloudConfig.plist`。已建好的 App 不會因為事後新增設定檔而自動更新，必須重新建置。

### OAuth 成功後 Firebase 登入失敗

Google 驗證完成但同步服務暫未開放帳號時，畫面會提供「重新嘗試」：在最多 30 分鐘且 Google 憑證仍有效期間，直接重試同步服務登入。也可選擇「使用其他 Google 帳號」。逾期、關閉 App 或登出後，需重新登入 Google。

瀏覽器顯示「已收到 Google 回應」只代表授權回應已交回 App，請回到 MyTerm 查看最終結果。若 App 提示需要確認既有身分、額外驗證或帳號已停用，請由同步服務管理者處理；若提示資料格式不正確，不代表本機主機資料遺失，請保留畫面並回報。不要把所有登入失敗都當成尚未開放。

確認 Firebase Authentication 已啟用 Google provider、OAuth Client 屬於同一個 Project ID，且 Firebase API Key 未被限制到無法呼叫 Identity Toolkit／Secure Token API。

### Firestore 回傳 permission denied

確認 Firebase CLI 登入的是正確帳號、Rules 已部署至同一個 Project ID，且資料路徑 UID 與 Firebase ID token 的 UID 相同。不要用放寬 Rules 的方式掩蓋專案或帳號不一致。

### 可以提交 API Key 或 Desktop Client Secret 嗎？

桌面 App 無法安全隱藏這些 client-side 設定，因此它們不是 Firestore 的授權邊界；但本專案仍禁止提交實際設定檔。公開 repository 只保留無真實值的範例，正式資料存取必須依靠 Firebase Authentication、Security Rules 與端對端加密。

## RDP 主機同步規則

每台從舊版升級的 Mac 須先在線上成功還原帳號一次，才能在後續啟動時離線顯示已同步的 RDP 卡片。此對應只保存在裝置端。雲端讀寫仍依既有登入、同步開關及保管庫狀態執行，不需為離線啟動新增集合或部署規則。

新增的 `users/{uid}/rdpProfiles/{uuid}` 集合限本人讀寫，接受版本化密文並保留刪除標記，禁止實體刪除和復活。既有 SSH 主機資料無須遷移。自架服務請在啟用新版同步前先核對規則差異、備份現行規則，依第 7 節驗證後部署至明確指定的專案並讀回確認。缺少規則時 RDP 分項會回報權限不足，本機設定保留。需要回復時先停止該分項寫入，核對後只回復本次規則差異，保留遠端密文。

支援原生密碼的版本沿用同一集合與外層規則。純設定沿用格式 1，端對端加密內容的格式 2 包含卡片、密碼及密碼版本，沒有新增明文欄位。舊版不理解格式 2，請先更新同步裝置。下方本機測試涵蓋雙向密碼同步、目的地變更、移除密碼與刪除主機。

具備原生 RDP 歷史功能的版本另使用 rdpConnectionLogs。請先部署對應 Rules 並核對已生效版本。只有本人可建立、讀取或刪除，禁止更新。用戶端依伺服器時間清理逾 30 天的密文。每輪會分頁讀取紀錄，並逐筆建立缺少的終態紀錄及清理過期資料，請納入用量估計。權限不足只會使 RDP 紀錄同步失敗，其他分項仍可執行。

啟用同步並備妥金鑰後，每輪會按每頁 50 筆列出本帳號的 RDP 文件，包含刪除標記。每筆待送變更另需一次有版本條件的寫入和一次讀回確認。未變更的文件不重寫，未啟用同步時不查詢。規劃用量時請計入每台 Mac 的同步次數。

本機測試先執行 Firestore Rules 套件。若要核對真實 Swift 傳輸路徑，在一個終端執行下列第一行，確認兩個模擬器皆就緒後，在另一個終端執行第二行。完成後以 Control-C 關閉模擬器。此模式只用 127.0.0.1 的 9099 和 8080，以及模擬器建立的合成帳號。

```sh
./scripts/firebase-tools.sh emulators:start --project demo-myterm --only auth,firestore
./scripts/run-rdp-profile-tests.sh --emulator
```

## 常用指令同步規則

常用指令使用獨立的`users/<UID>/commandSnippets/<UUID>`集合，內容在Mac端加密；主機、密碼與Logs的集合不變。升級來源後，使用既有`./scripts/deploy-firestore.sh --project <你的Firebase專案ID>`流程部署這份儲存庫的Rules，再使用新版App的同步總開關。不要把集合開放成公開讀寫。

在兩台已登入同一測試帳號、使用相同同步密語的新版MyTerm上，開啟設定中唯一的跨裝置同步開關；常用指令會自動納入，不需要另一個按鈕。以無機密的測試片段驗證新增、修改、刪除及離線衝突。尚未部署新Rules時，指令保留在本機並顯示未同步，原同步集合仍可使用；舊版App不會讀寫指令集合。

Rules拒絕跨UID讀寫、額外明文欄位、超過128KiB的密文、跳號revision、直接刪除及刪除後復活。App另有處理容量上限，不能把這些驗證視為Firebase整體額度或費用上限。需要回退時保留雲端密文與刪除標記，不以清空集合恢復服務。

## 遠端目錄書籤同步

新增 `users/{uid}/sftpBookmarks/{UUID}` 獨立集合，沿用現有帳號與端對端加密Master Key，不需要另開同步開關或建立索引。自架者在使用新版App前，以本指南既有部署流程更新Firestore Rules；不得只新增允許所有讀寫的規則。原有主機／密碼／Logs／常用指令集合保持相容。

驗收同帳號雙Mac的遠端書籤新增、改名、刪除、離線重啟與衝突確認；本機目錄書籤必須各自保留且不傳到另一台。缺少新版Rules時，書籤同步會顯示未完成並保留本機內容，其他功能不因而清空。同步成功不彈窗；既有「立即同步」涵蓋此分項。

## 工具使用前的個案複核

載入 CLI 前，Firebase wrapper 核對通用政策契約、專案工具完整性及實際用途風險；不查詢已結案個案。Rules 使用的 Java 保留相關安全檢查，OS 更新不列為前置。一般來源修改不需額外 revision 核准；安全政策修改併入最終 PR 審閱。雲端寫入仍需明確授權，App 的 Google 登入及同步不依賴本機 CLI。

Python 安全工具須先執行 `scripts/setup-security-tools.sh`：以固定官方 wheel／雜湊準備 pip 與獨立 certifi，分別核對獨立與 pip 內附 CA 後再進行網路驗證。兩份官方 CA 可為不同版本，各自必須符合固定版本與摘要；不修改 pip 內附檔案。監測同時盤點來源與當次受管環境；既有 App 不含這些工具，不需更新 App。只對專案安全入口使用已核對 CA，不修改系統信任；詳見[安全維護指南](SECURITY_MAINTENANCE.md)。

Linux x86_64 CI 同樣使用專案隔離 Java；以 `project-java-runtime.py setup` 準備固定官方封裝後才使用 wrapper，不繼承 runner 預裝版本。

Java setup 同時套用 `java-trust.json` 固定的官方根憑證移除措施，原始封裝與衍生信任清單分別驗證。移轉前結束既有專案 Emulator，完成後再啟動；不更改系統 CA，詳細界線見[安全維護指南](SECURITY_MAINTENANCE.md#專案-java-信任清單處置)。
