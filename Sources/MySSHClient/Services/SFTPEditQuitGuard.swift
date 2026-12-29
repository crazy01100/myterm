import AppKit

@MainActor
final class SFTPEditQuitGuard: NSObject, NSApplicationDelegate {
    func applicationShouldTerminate(_ sender: NSApplication) -> NSApplication.TerminateReply {
        let edits = SFTPExternalEditStore.shared
        let hasEdits = edits.needsQuitConfirmation
        #if MYTERM_RDP_P4
        let desktops = RDPDesktopSessions.shared
        let attempts = desktops.activeAttempts
        let hasDesktops = !attempts.isEmpty
        #else
        let hasDesktops = false
        #endif
        guard hasEdits || hasDesktops else { return .terminateNow }

        let alert = NSAlert()
        alert.messageText = hasDesktops
            ? (hasEdits ? "中斷遠端桌面、停止編輯回存並退出 MyTerm？" : "中斷遠端桌面並退出 MyTerm？")
            : "停止編輯回存並退出 MyTerm？"
        var messages = [String]()
        if hasDesktops {
            messages.append("MyTerm 會中斷遠端桌面連線，不會登出遠端系統。")
        }
        if hasEdits {
            messages.append("尚有外部編輯工作或未確認回存的變更。退出會停止自動回存，本機副本會保留；重新開啟後需連線到原主機，再選擇恢復回存。編輯器不會被關閉。")
        }
        alert.informativeText = messages.joined(separator: "\n\n")
        alert.addButton(withTitle: "返回").keyEquivalent = "\u{1b}"
        alert.addButton(withTitle: hasEdits ? "保留副本並退出" : "中斷並退出")
        guard alert.runModal() == .alertSecondButtonReturn else { return .terminateCancel }

        // A modal alert runs a nested event loop. Never close newly started work
        // that was not covered by this decision, or pause editing on cancellation.
        #if MYTERM_RDP_P4
        guard desktops.activeAttempts.isSubset(of: attempts) else { return .terminateCancel }
        #endif
        guard hasEdits || !edits.needsQuitConfirmation else { return .terminateCancel }
        if hasEdits { edits.pauseForQuit() }
        return .terminateNow
    }
}
