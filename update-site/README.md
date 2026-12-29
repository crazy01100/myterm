# MyTerm 更新站

**繁體中文** | [English](README.en.md)

這個目錄是 `https://mtus.lieniapp.work` 的靜態來源。

- Cloudflare Pages 採 Direct Upload，不使用 GitHub repository 的 Git integration。
- 儲存庫中的 `appcast.xml` 保留已簽署的歷史 feed，不代表目前線上最新版本；部署輸出中的 feed 由指定 GitHub Release 的已簽署資產提供，不手動修改或重新簽署已發布 feed。
- 正式 ZIP、appcast 與 release notes 由主要開發 Mac 建立，GitHub Actions 只負責驗證及部署。
- 自動部署失敗時，可由 repository 擁有者以 workflow 的 `release_tag` 指定既有已發布版本重新部署；流程仍只會使用 Release 上已簽署的成品。
- 部署完成後由 GitHub 的外部 runner 重新下載首頁、appcast、更新說明與 ZIP，核對版本、SHA-256、內容及安全標頭，避免公司內部 DNS 限制掩蓋公開站異常。
- 不得在此目錄加入 Sparkle 私鑰、Cloudflare Token、OAuth secret、Firebase 本機設定或使用者資料。

部署前以可信公鑰驗證全部五項資產，包括 manifest、已簽署的來源／相依資訊及更新說明。先執行 `scripts/setup-security-tools.sh`；獨立發行者設定 `MYTERM_SPARKLE_PUBLIC_KEY_FILE`。舊資產缺少簽署欄位時需另行相容審查。見 [安全維護指南](../SECURITY_MAINTENANCE.md)。

更新說明由共用 `scripts/render-release-notes.py` 與專用 `assets/release-notes.css` 呈現；不包含首頁導覽或重複版本標題。只撰寫使用者需要的修正、相容性與操作資訊，測試／維護紀錄另行保存。內容規範見[開發指南](../DEVELOPMENT.md)。已發布的簽署內容不回寫修改。

首頁與隱私說明需區分 App 的同步能力與開發者代管服務的開放範圍：免費方案的代管服務暫不開放新使用者，既有使用者及自架服務仍可使用同步。文案改動只有在依標準流程部署後才會出現在線上，不修改既有已簽署更新說明。

部署 workflow 僅供原庫，手動執行時選 `main`；job 綁定 `production`，環境核准規則及 Secrets 必須由管理員另行設定。舊 tag 如未綁此環境，使用目前 main 指定原 release_tag 重新部署，不改原簽署成品。環境設置、repository Secrets 移轉與方案限制見 [正式部署保護](../DEVELOPMENT.md#正式部署保護)。

## 開發工具風險決策

第 2 版起，部署前會直接核對已驗簽 ZIP 中的[授權與署名](../THIRD_PARTY_NOTICES.md)。必要檔案或內容不符時停止部署。

共用入口核對通用來源政策、當次工具與用途風險；已結案個案保留歷史，不執行專屬重查。重部署驗證固定工具、已簽署資產與當次發布證據，不能以舊版本已發布代替本次核對。詳見[安全維護指南](../SECURITY_MAINTENANCE.md)。

Python 安全工具須先執行 `scripts/setup-security-tools.sh`：以固定官方 wheel／雜湊更新 pip 與兩份 certifi，再進行網路驗證。監測同時盤點來源與當次受管環境；既有 App 不含這些工具，不需更新 App。只對專案安全入口使用已核對 CA，不修改系統信任；詳見[安全維護指南](../SECURITY_MAINTENANCE.md)。

部署透過專案Node／npm入口，使用`Tools/Deployment/package-lock.json`固定的Wrangler並停用安裝腳本。工作流程先核對隔離相依圖並執行當次安全掃描，再進入取得Cloudflare憑證的步驟；缺少必要覆蓋／簽章／分析證據或存在未審／阻擋風險時停止部署；已審工具告警依跨版本用途政策重驗，仍保留追蹤，不重建或替換既有簽署App資產。詳見[安全維護指南](../SECURITY_MAINTENANCE.md)。


下載發布資產使用 `scripts/project-gh.sh`，由前置步驟準備並驗證官方隔離CLI；不回退使用runner預裝的gh。
