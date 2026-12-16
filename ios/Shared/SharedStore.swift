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
        case .invalidToken: return "安装 Token 无效，需要 16 位数字（可粘贴完整安装命令或链接）"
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
    private let maxLogBytes: UInt64 = 512 * 1024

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
    private var prefsURL: URL { baseDirectory.appendingPathComponent("prefs.json") }

    static func extractToken(from raw: String) -> String? {
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if isValidToken(trimmed) {
            return trimmed
        }
        if let url = URL(string: trimmed),
           let components = URLComponents(url: url, resolvingAgainstBaseURL: false),
           let q = components.queryItems?.first(where: { $0.name.lowercased() == "token" })?.value,
           isValidToken(q) {
            return q
        }
        let pattern = #"(?<![0-9])[1-9][0-9]{15}(?![0-9])"#
        if let regex = try? NSRegularExpression(pattern: pattern),
           let match = regex.firstMatch(in: trimmed, range: NSRange(trimmed.startIndex..., in: trimmed)),
           let range = Range(match.range, in: trimmed) {
            return String(trimmed[range])
        }
        return nil
    }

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
        guard let token = Self.extractToken(from: rawToken) else {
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

    func saveStatus(_ status: TunnelLiveStatus) {
        lock.lock()
        defer { lock.unlock() }
        if let data = try? JSONEncoder().encode(status) {
            try? data.write(to: statusURL, options: [.atomic])
        }
    }

    func loadStatus() -> TunnelLiveStatus {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: statusURL),
              let decoded = try? JSONDecoder().decode(TunnelLiveStatus.self, from: data) else {
            return .idle
        }
        return decoded
    }

    func preferredRunMode() -> FastP2PRunMode {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: prefsURL),
              let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let raw = obj["runMode"] as? String,
              let mode = FastP2PRunMode(rawValue: raw) else {
            return .auto
        }
        return mode
    }

    func setPreferredRunMode(_ mode: FastP2PRunMode) {
        lock.lock()
        defer { lock.unlock() }
        let obj: [String: Any] = ["runMode": mode.rawValue]
        if let data = try? JSONSerialization.data(withJSONObject: obj) {
            try? data.write(to: prefsURL, options: [.atomic])
        }
    }

    func appendLog(_ message: String) {
        lock.lock()
        defer { lock.unlock() }
        let formatter = DateFormatter()
        formatter.dateFormat = "HH:mm:ss"
        let line = "\(formatter.string(from: Date())) \(message)\n"
        if let attrs = try? fm.attributesOfItem(atPath: logURL.path),
           let sz = attrs[.size] as? UInt64,
           sz >= maxLogBytes {
            if let existing = try? Data(contentsOf: logURL), existing.count > 131072 {
                let tail = existing.suffix(131072)
                try? tail.write(to: logURL, options: [.atomic])
            }
        }
        if fm.fileExists(atPath: logURL.path),
           let handle = try? FileHandle(forWritingTo: logURL) {
            defer { try? handle.close() }
            _ = try? handle.seekToEnd()
            try? handle.write(contentsOf: Data(line.utf8))
        } else {
            try? Data(line.utf8).write(to: logURL, options: [.atomic])
        }
    }

    func readLogs(maxLines: Int = 200) -> [String] {
        lock.lock()
        defer { lock.unlock() }
        guard let data = try? Data(contentsOf: logURL),
              let text = String(data: data, encoding: .utf8) else {
            return []
        }
        let lines = text.split(separator: "\n", omittingEmptySubsequences: true).map(String.init)
        return Array(lines.suffix(maxLines))
    }

    func clearLogs() {
        lock.lock()
        defer { lock.unlock() }
        try? fm.removeItem(at: logURL)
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
