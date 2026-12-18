import CryptoKit
import FastP2PCore
import Foundation
import Security

enum SharedStoreError: LocalizedError {
    case invalidToken
    case invalidBootstrap
    case encodingFailed

    var errorDescription: String? {
        switch self {
        case .invalidToken: return "安装 Token 无效，请输入 16 位非零开头的数字"
        case .invalidBootstrap: return "内置网关配置无效"
        case .encodingFailed: return "配置序列化失败"
        }
    }
}

struct EnrollmentRecord: Codable {
    var token: String
    var configJSON: String
    var gatewayFingerprint: String
    var deviceID: String
}

final class SharedStore {
    static let shared = SharedStore()

    private let fm = FileManager.default
    private let lock = NSLock()
    private let ioLock = NSLock()
    private let flushQueue = DispatchQueue(label: "top.fastp2p.ios.store-flush", qos: .utility)
    private let maxLogBytes: UInt64 = 512 * 1024
    private let maxPendingLogLines = 512
    private let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.locale = Locale(identifier: "en_US_POSIX")
        f.dateFormat = "HH:mm:ss"
        return f
    }()
    private var pendingLogLines: [String] = []
    private var pendingStatus: TunnelLiveStatus?
    private var flushScheduled = false
    private var clearGeneration: UInt64 = 0

    private init() {}

    var baseDirectory: URL {
        if let groupURL = fm.containerURL(forSecurityApplicationGroupIdentifier: FastP2PConstants.appGroupID) {
            let dir = groupURL.appendingPathComponent("fastp2p", isDirectory: true)
            try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
            return dir
        }
        let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first
            ?? URL(fileURLWithPath: NSTemporaryDirectory(), isDirectory: true)
        let dir = docs.appendingPathComponent("fastp2p", isDirectory: true)
        try? fm.createDirectory(at: dir, withIntermediateDirectories: true)
        return dir
    }

    private var enrollmentURL: URL { baseDirectory.appendingPathComponent("enrollment.json") }
    private var managedURL: URL { baseDirectory.appendingPathComponent("managed.json") }
    private var statusURL: URL { baseDirectory.appendingPathComponent("status.json") }
    private var logURL: URL { baseDirectory.appendingPathComponent("fastp2p.log") }

    static func isValidToken(_ token: String) -> Bool {
        guard token.count == 16, let first = token.first, first >= "1", first <= "9" else {
            return false
        }
        return token.allSatisfy { $0.isASCII && $0.isNumber }
    }

    static func sha256Hex(_ text: String) -> String {
        let digest = SHA256.hash(data: Data(text.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    static func defaultGatewayJSON() -> String {
        guard let cstr = fp_ios_default_gateway_json() else { return "{}" }
        return String(cString: cstr)
    }

    static func coreVersion() -> String {
        guard let cstr = fp_ios_version() else { return "" }
        return String(cString: cstr)
    }

    func buildEnrollment(token rawToken: String) throws -> EnrollmentRecord {
        let token = rawToken.trimmingCharacters(in: .whitespacesAndNewlines)
        guard Self.isValidToken(token) else {
            throw SharedStoreError.invalidToken
        }
        guard let bootData = Self.defaultGatewayJSON().data(using: .utf8),
              let bootObj = try JSONSerialization.jsonObject(with: bootData) as? [String: Any],
              let host = bootObj["host"] as? String,
              let port = (bootObj["port"] as? NSNumber)?.intValue,
              port >= 1, port <= 65535 else {
            throw SharedStoreError.invalidBootstrap
        }
        let caPem = (bootObj["ca"] as? String) ?? ""
        let fingerprint = Self.sha256Hex("\(host)\n\(port)\n\(caPem)")

        let existing = loadEnrollment()
        let deviceID = (existing?.deviceID.count == 32)
            ? existing!.deviceID
            : UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased()

        var existingPublicPort: Int?
        if let oldJSON = existing?.configJSON.data(using: .utf8),
           let oldRoot = try? JSONSerialization.jsonObject(with: oldJSON) as? [String: Any],
           let oldNet = oldRoot["network"] as? [String: Any],
           let pp = (oldNet["PublicIPPort"] as? NSNumber)?.intValue, pp > 0 {
            existingPublicPort = pp
        }

        var network: [String: Any] = [
            "AutoNode": true,
            "DeviceID": deviceID,
            "ServerHost": host,
            "ServerPort": port,
            "Token": 0,
        ]
        if let pp = existingPublicPort {
            network["PublicIPPort"] = pp
        }
        var root: [String: Any] = [
            "product": "fastp2p",
            "network": network,
        ]
        if !caPem.isEmpty {
            root["CACertBuiltin"] = Self.sha256Hex(caPem)
        }
        let cfgData = try JSONSerialization.data(withJSONObject: root, options: [.sortedKeys])
        guard let cfgStr = String(data: cfgData, encoding: .utf8) else {
            throw SharedStoreError.encodingFailed
        }
        return EnrollmentRecord(
            token: token,
            configJSON: cfgStr,
            gatewayFingerprint: fingerprint,
            deviceID: deviceID
        )
    }

    func saveEnrollment(_ record: EnrollmentRecord) throws {
        lock.lock()
        defer { lock.unlock() }
        let data = try JSONEncoder().encode(record)
        try data.write(to: enrollmentURL, options: [.atomic, .completeFileProtectionUntilFirstUserAuthentication])
    }

    func loadEnrollment() -> EnrollmentRecord? {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: enrollmentURL) else { return nil }
        return try? JSONDecoder().decode(EnrollmentRecord.self, from: data)
    }

    func clearEnrollment() {
        lock.lock()
        defer { lock.unlock() }
        try? fm.removeItem(at: enrollmentURL)
        try? fm.removeItem(at: managedURL)
        try? fm.removeItem(at: statusURL)
    }

    func updateSavedPublicPort(_ port: Int) {
        guard port > 0, var rec = loadEnrollment(),
              let data = rec.configJSON.data(using: .utf8),
              var root = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              var net = root["network"] as? [String: Any] else { return }
        if (net["PublicIPPort"] as? NSNumber)?.intValue == port { return }
        net["PublicIPPort"] = port
        root["network"] = net
        if let nextData = try? JSONSerialization.data(withJSONObject: root, options: [.sortedKeys]),
           let nextStr = String(data: nextData, encoding: .utf8) {
            rec.configJSON = nextStr
            try? saveEnrollment(rec)
        }
    }

    func saveManagedJSON(_ json: String) {
        lock.lock()
        defer { lock.unlock() }
        try? Data(json.utf8).write(to: managedURL, options: [.atomic])
    }

    func loadManagedJSON() -> String {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: managedURL),
              let str = String(data: data, encoding: .utf8) else {
            return "{}"
        }
        return str
    }

    func clearManaged() {
        lock.lock()
        defer { lock.unlock() }
        try? fm.removeItem(at: managedURL)
    }

    func hasEffectiveSdwan(for enrollment: EnrollmentRecord) -> Bool {
        guard let baseData = enrollment.configJSON.data(using: .utf8),
              let baseObj = (try? JSONSerialization.jsonObject(with: baseData)) as? [String: Any] else {
            return false
        }
        let sourceHash = Self.sha256Hex("\(enrollment.gatewayFingerprint)\n\(enrollment.token)")
        var effective: [String: Any] = [:]
        if let mdata = loadManagedJSON().data(using: .utf8),
           let saved = (try? JSONSerialization.jsonObject(with: mdata)) as? [String: Any],
           (saved["source"] as? String) == sourceHash,
           let fields = saved["fields"] as? [String: Any] {
            let rev = (saved["revision"] as? NSNumber)?.uint64Value ?? 0
            let rejected = rev != 0 && ((saved["rejected"] as? Bool) ?? false)
            effective = (rejected ? (saved["fallback"] as? [String: Any]) : nil) ?? fields
        }
        let merged = Self.mergeManaged(base: baseObj, managed: effective)
        if let sdwan = merged["sdwan"] as? [String: Any], !sdwan.isEmpty {
            return true
        }
        return false
    }

    private func scheduleFlushLocked() {
        guard !flushScheduled else { return }
        flushScheduled = true
        flushQueue.asyncAfter(deadline: .now() + 0.3) { [weak self] in
            self?.performFlush()
        }
    }

    private func performFlush() {
        lock.lock()
        let lines = pendingLogLines
        pendingLogLines.removeAll(keepingCapacity: true)
        let genAtPop = clearGeneration
        let statusToWrite = pendingStatus
        pendingStatus = nil
        flushScheduled = false
        lock.unlock()

        guard !lines.isEmpty || statusToWrite != nil else { return }
        ioLock.lock()
        defer { ioLock.unlock() }

        if let statusToWrite, let data = try? JSONEncoder().encode(statusToWrite) {
            try? data.write(to: statusURL, options: [.atomic])
        }
        lock.lock()
        let stillValid = (clearGeneration == genAtPop)
        lock.unlock()
        if stillValid && !lines.isEmpty {
            let chunk = Data(lines.joined().utf8)
            if let attrs = try? fm.attributesOfItem(atPath: logURL.path),
               let sz = attrs[.size] as? UInt64,
               sz >= maxLogBytes {
                if let existing = try? Data(contentsOf: logURL), existing.count > 131072 {
                    var tail = existing.suffix(131072)
                    if let nl = tail.firstIndex(of: 0x0A), nl + 1 < tail.endIndex {
                        tail = tail[(nl + 1)...]
                    } else {
                        while let first = tail.first, (first & 0xC0) == 0x80 {
                            tail = tail.dropFirst()
                        }
                    }
                    try? tail.write(to: logURL, options: [.atomic])
                }
            }
            if fm.fileExists(atPath: logURL.path),
               let handle = try? FileHandle(forWritingTo: logURL) {
                defer { try? handle.close() }
                _ = try? handle.seekToEnd()
                try? handle.write(contentsOf: chunk)
            } else {
                try? chunk.write(to: logURL, options: [.atomic])
            }
        }
    }

    func flushSync() {
        performFlush()
    }

    func saveStatus(_ status: TunnelLiveStatus) {
        lock.lock()
        pendingStatus = status
        scheduleFlushLocked()
        lock.unlock()
    }

    func loadStatus() -> TunnelLiveStatus {
        performFlush()
        ioLock.lock()
        defer { ioLock.unlock() }
        guard let data = try? Data(contentsOf: statusURL),
              let decoded = try? JSONDecoder().decode(TunnelLiveStatus.self, from: data) else {
            return .idle
        }
        return decoded
    }

    func appendLog(_ message: String) {
        lock.lock()
        let line = "\(timeFormatter.string(from: Date())) \(message)\n"
        if pendingLogLines.count >= maxPendingLogLines {
            pendingLogLines.removeFirst(pendingLogLines.count - maxPendingLogLines + 1)
        }
        pendingLogLines.append(line)
        scheduleFlushLocked()
        lock.unlock()
    }

    func readLogs(maxLines: Int = 200) -> [String] {
        performFlush()
        ioLock.lock()
        defer { ioLock.unlock() }
        guard let data = try? Data(contentsOf: logURL) else {
            return []
        }
        let text = String(decoding: data, as: UTF8.self)
        let lines = text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        return Array(lines.suffix(maxLines))
    }

    func clearLogs() {
        ioLock.lock()
        defer { ioLock.unlock() }
        lock.lock()
        pendingLogLines.removeAll(keepingCapacity: false)
        clearGeneration &+= 1
        lock.unlock()
        try? fm.removeItem(at: logURL)
    }

    func exportLogSnapshot() throws -> URL {
        performFlush()
        ioLock.lock()
        let rawData = try? Data(contentsOf: logURL)
        ioLock.unlock()

        let exportURL = fm.temporaryDirectory.appendingPathComponent("fastp2p.log")
        let payload: Data
        if let rawData, !rawData.isEmpty {
            payload = rawData
        } else {
            let formatter = DateFormatter()
            formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
            payload = Data("\(formatter.string(from: Date())) FastP2P 暂无运行日志\n".utf8)
        }
        try payload.write(to: exportURL, options: [.atomic])
        return exportURL
    }

    static func mergeManaged(base: [String: Any], managed: [String: Any]) -> [String: Any] {
        var result = base
        for key in FastP2PConstants.managedKeys {
            guard let value = managed[key] else { continue }
            if key == "sdwan" && value is NSNull {
                result.removeValue(forKey: "sdwan")
            } else {
                result[key] = value
            }
        }
        return result
    }

    static func canonicalJSON(_ object: Any?) -> String {
        guard let object else { return "null" }
        if object is NSNull { return "null" }
        if JSONSerialization.isValidJSONObject(object),
           let data = try? JSONSerialization.data(withJSONObject: object, options: [.sortedKeys]),
           let text = String(data: data, encoding: .utf8) {
            return text
        }
        return String(describing: object)
    }
}
