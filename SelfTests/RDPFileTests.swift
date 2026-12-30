#if MYTERM_RDP_P4 && RDP_DESKTOP_SELFTEST
import Foundation
import CryptoKit
import Darwin

import AppKit

@main @MainActor struct RDPFileTests {
    static var checks = 0
    static func check(_ success: Bool, _ line: Int = #line) {
        guard success else { print("file check failed", line); exit(1) }
        checks += 1
    }
    static func denied(_ action: () throws -> Void, _ line: Int = #line) {
        do { try action(); check(false, line) } catch { checks += 1 }
    }
    static func digest(_ file: URL) throws -> SHA256.Digest {
        var hash = SHA256()
        let f = try FileHandle(forReadingFrom: file)
        defer { try? f.close() }
        while let bytes = try f.read(upToCount: 32768), !bytes.isEmpty { hash.update(data: bytes) }
        return hash.finalize()
    }

    static func main() throws {
        let fm = FileManager.default
        let dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try fm.createDirectory(at: dir, withIntermediateDirectories: false, attributes: [.posixPermissions: 0o700])
        defer { try? fm.removeItem(at: dir) }
        func path(_ name: String) -> URL { dir.appendingPathComponent(name) }
        func partials() throws -> [String] { try fm.contentsOfDirectory(atPath: dir.path).filter { $0.hasSuffix(".part") } }
        for name in ["", ".", "..", "/tmp/item", "..\\item", "a:b", "test/dir", "aux.txt", "NUL",
                     ".hidden", "name.", "a\nb", "x\u{202e}abc", String(repeating:"字",count:90)] {
            check(!RDPFileLimits.valid(name))
        }
        for name in ["範例.ps1","記錄.log","message.txt","test.zip"] { check(RDPFileLimits.valid(name)) }
        let chunk = RDPFileLimits.chunk
        var total = 0
        for length in [0,1,chunk-1,chunk,chunk+1,2*chunk+1,RDPFileLimits.size] {
            let from = path("中文-\(length).txt")
            let to = path("本機-\(length).log")
            let data = Data((0..<chunk).map { UInt8(truncatingIfNeeded: $0) })
            check(fm.createFile(atPath: from.path, contents: nil))
            let f = try FileHandle(forWritingTo: from)
            for start in stride(from:0,to:length,by:chunk) { try f.write(contentsOf:data.prefix(min(chunk,length-start))) }
            try f.close()
            let source = try RDPFileSource(from)
            let sink = try RDPFileSink(to, size: length)
            check(source.size == length)
            check(!fm.fileExists(atPath: to.path))
            while source.offset < source.size {
                let bytes = try source.read(at: source.offset,count:min(chunk,source.size-source.offset))
                try sink.append(bytes,at:sink.offset)
                total += bytes.count
            }
            try sink.publish()
            check(try digest(from) == digest(to))
            var info = stat()
            check(lstat(to.path,&info) == 0 && info.st_size == length && info.st_mode & 0o777 == 0o600)
            check(getxattr(to.path,"com.apple.quarantine",nil,0,0,0)>0)
            denied { _ = try RDPFileSink(to,size:0) }
            check(try partials().isEmpty)
            try fm.removeItem(at: from)
            try fm.removeItem(at: to)
        }
        let f = path("output.txt")
        denied { _ = try RDPFileSink(f,size:RDPFileLimits.size+1) }
        denied { _ = try RDPFileSource(dir) }
        do {
            let target = try RDPFileSink(f,size:2)
            try target.append(Data([1]),at:0)
            denied { try target.append(Data([2]),at:0) }
            denied { try target.publish() }
            try target.append(Data([2]),at:1)
            try Data([9]).write(to:f)
            denied { try target.publish() }
            check(try Data(contentsOf:f) == Data([9]))
        }
        check(try partials().isEmpty)
        let linked = path("link")
        try fm.createSymbolicLink(at:linked,withDestinationURL:f)
        denied { _ = try RDPFileSource(linked) }
        denied { _ = try RDPFileSink(linked,size:0) }
        let source = try RDPFileSource(f)
        denied { _ = try source.read(at:1,count:1) }
        try Data([8]).write(to:f,options:.atomic)
        denied { _ = try source.read(at:0,count:1) }
        let other = try RDPFileSource(f)
        let writer = try FileHandle(forWritingTo:f)
        try writer.write(contentsOf: Data([3,4]))
        try writer.close()
        denied { try other.validate() }
        var message = RDPFileMessage(op:.write,id:7,number:0,body:Data([1,2,3])).encoded()
        var prefix = Data()
        for _ in 0..<15 {
            prefix.append(message.removeFirst())
            check(try RDPFileMessage.take(&prefix) == nil)
        }
        prefix.append(message)
        let packet = try RDPFileMessage.take(&prefix)
        check(packet?.id==7 && packet?.body==Data([1,2,3]) && prefix.isEmpty)
        // Visibility is a control frame. It must not consume any bytes of
        // the next completion acknowledgement, even across a split read.
        var frames = RDPFileMessage(op: .visible, id: 8, number: 1, body: Data()).encoded()
        let ack = RDPFileMessage(op: .done, id: 8, number: 40003, body: Data()).encoded()
        frames.append(ack.prefix(12))
        let visibility = try RDPFileMessage.take(&frames)
        check(visibility?.op == .visible && visibility?.id == 8 && visibility?.number == 1)
        check(visibility?.body.isEmpty == true)
        check(try RDPFileMessage.take(&frames) == nil)
        frames.append(ack.suffix(1))
        let done = try RDPFileMessage.take(&frames)
        check(done?.op == .done && done?.id == 8 && done?.number == 40003 && frames.isEmpty)
        var tooLong = Data(repeating:255,count:13)
        denied { _ = try RDPFileMessage.take(&tooLong) }
        do {
            let partial = try RDPFileSink(path("broken.txt"),size:5)
            try partial.append(Data([1]),at:0)
            RDPFileReceipt.recover()
            check(try partials().count == 1)
            withExtendedLifetime(partial) {}
        }
        check(try partials().isEmpty)
        let id = UUID()
        let name = ".myterm-\(id.uuidString).part"
        let leftover = path(name)
        let fd = open(leftover.path, O_CREAT|O_EXCL|O_WRONLY,0o600)
        var statbuf = stat()
        check(fd >= 0 && fstat(fd,&statbuf)==0)
        try RDPFileReceipt.tag(fd,id:id)
        close(fd)
        let receipt = RDPFileReceipt(directory:try RDPFileLimits.resolvedDirectory(dir),id:id,device:statbuf.st_dev,inode:statbuf.st_ino)
        try RDPFileReceipt.update { $0.append(receipt) }
        let unrelated = path(".myterm-unrelated.part")
        try Data([8]).write(to:unrelated)
        RDPFileReceipt.recover()
        check(!fm.fileExists(atPath:leftover.path))
        check(try Data(contentsOf:unrelated)==Data([8]))
        try Data([9]).write(to:leftover)
        try RDPFileReceipt.update { $0.append(receipt) }
        RDPFileReceipt.recover()
        check(try Data(contentsOf:leftover)==Data([9]))
        // A dedicated board keeps personal clipboard data out of the test.
        let board = NSPasteboard.withUniqueName()
        defer { board.releaseGlobally() }
        let original = path("Finder 原檔.txt")
        try Data([4, 5]).write(to: original)
        board.clearContents()
        check(board.writeObjects([original as NSURL]))
        let version = board.changeCount
        check(try RDPFileBridge.finderURL(board, version: version).path == original.path)
        board.clearContents()
        check(board.writeObjects([original as NSURL, f as NSURL]))
        denied { _ = try RDPFileBridge.finderURL(board, version: version) }
        denied { _ = try RDPFileBridge.finderURL(board, version: board.changeCount) }
        board.clearContents()
        check(board.setString("file:///synthetic", forType: .string))
        denied { _ = try RDPFileBridge.finderURL(board, version: board.changeCount) }
        let userCopy = path("保留.txt")
        var temporary: RDPFileSink? = try .temporaryCopy(name: "遠端檔案.txt", size: 2)
        check(temporary?.clipboardURL == nil)
        try temporary?.append(Data([3, 4]), at: 0)
        try temporary?.publish()
        guard let staged = temporary?.clipboardURL else { throw RDPFileError.storage }
        check(getxattr(staged.path, "com.apple.quarantine", nil, 0, 0, 0) > 0)
        check(staged.lastPathComponent == "遠端檔案.txt")
        try fm.copyItem(at: staged, to: userCopy)
        RDPFileReceipt.recover()
        check(fm.fileExists(atPath: staged.path))
        temporary = nil
        check(!fm.fileExists(atPath: staged.path))
        check(!fm.fileExists(atPath: staged.deletingLastPathComponent().path))
        check(try Data(contentsOf: userCopy) == Data([3, 4]))
        check(try Data(contentsOf: original) == Data([4, 5]))
        denied { _ = try RDPFileSink.temporaryCopy(name: "../x", size: 1) }
        print(checks,"storage and framing checks passed,",total,"bytes verified by SHA-256")
    }
}
#endif
