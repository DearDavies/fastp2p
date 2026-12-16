import Darwin
import Foundation

struct JailbreakDaemonStatus: Codable, Equatable {
    var ok: Bool
    var daemon: Bool?
    var rootless: Bool?
    var enrolled: Bool?
    var enabled: Bool?
    var running: Bool?
    var state: Int?
    var status: String?
    var node: String?
    var deviceId: String?
    var publicPort: Int?
    var sdwanIp: String?
    var version: String?
    var lastError: String?
    var error: String?
    var alreadyEnrolled: Bool?
}

struct JailbreakLogsResponse: Codable {
    var ok: Bool
    var logs: [String]?
}

final class JailbreakDaemonClient {
    static let shared = JailbreakDaemonClient()

    private init() {}

    var isJailbreakEnvironment: Bool {
        let fm = FileManager.default
        return fm.fileExists(atPath: "/var/jb")
            || fm.fileExists(atPath: FastP2PConstants.jailbreakRootlessSocket)
            || fm.fileExists(atPath: FastP2PConstants.jailbreakRootfulSocket)
    }

    var socketPath: String? {
        let fm = FileManager.default
        if fm.fileExists(atPath: FastP2PConstants.jailbreakRootlessSocket) {
            return FastP2PConstants.jailbreakRootlessSocket
        }
        if fm.fileExists(atPath: FastP2PConstants.jailbreakRootfulSocket) {
            return FastP2PConstants.jailbreakRootfulSocket
        }
        return nil
    }

    var isDaemonAvailable: Bool {
        guard socketPath != nil else { return false }
        return fetchStatus()?.ok == true
    }

    func fetchStatus() -> JailbreakDaemonStatus? {
        guard let data = sendRequest(["cmd": "status"]) else { return nil }
        return try? JSONDecoder().decode(JailbreakDaemonStatus.self, from: data)
    }

    func fetchLogs() -> [String] {
        guard let data = sendRequest(["cmd": "logs"]),
              let decoded = try? JSONDecoder().decode(JailbreakLogsResponse.self, from: data) else {
            return []
        }
        return decoded.logs ?? []
    }

    func enroll(token: String) -> JailbreakDaemonStatus? {
        guard let data = sendRequest(["cmd": "enroll", "token": token]) else { return nil }
        return try? JSONDecoder().decode(JailbreakDaemonStatus.self, from: data)
    }

    func start() -> JailbreakDaemonStatus? {
        guard let data = sendRequest(["cmd": "start"]) else { return nil }
        return try? JSONDecoder().decode(JailbreakDaemonStatus.self, from: data)
    }

    func stop() -> JailbreakDaemonStatus? {
        guard let data = sendRequest(["cmd": "stop"]) else { return nil }
        return try? JSONDecoder().decode(JailbreakDaemonStatus.self, from: data)
    }

    func restart() -> JailbreakDaemonStatus? {
        guard let data = sendRequest(["cmd": "restart"]) else { return nil }
        return try? JSONDecoder().decode(JailbreakDaemonStatus.self, from: data)
    }

    func unenroll() -> JailbreakDaemonStatus? {
        guard let data = sendRequest(["cmd": "unenroll"]) else { return nil }
        return try? JSONDecoder().decode(JailbreakDaemonStatus.self, from: data)
    }

    private func sendRequest(_ dict: [String: Any]) -> Data? {
        guard let path = socketPath,
              let jsonData = try? JSONSerialization.data(withJSONObject: dict) else {
            return nil
        }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        defer { close(fd) }

        var tv = timeval(tv_sec: 2, tv_usec: 0)
        _ = setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        _ = setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        var nosig: Int32 = 1
        _ = setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &nosig, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let maxLen = MemoryLayout.size(ofValue: addr.sun_path) - 1
        guard pathBytes.count <= maxLen else { return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { raw in
            for i in 0..<pathBytes.count {
                raw[i] = pathBytes[i]
            }
            raw[pathBytes.count] = 0
        }

        let connectRC = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                connect(fd, sa, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        guard connectRC == 0 else { return nil }

        var payload = jsonData
        payload.append(0x0A)
        let wrote = payload.withUnsafeBytes { buf -> Int in
            guard let base = buf.baseAddress else { return -1 }
            return write(fd, base, buf.count)
        }
        guard wrote == payload.count else { return nil }

        var response = Data()
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = read(fd, &chunk, chunk.count)
            if n > 0 {
                response.append(chunk, count: n)
                if chunk[0..<n].contains(0x0A) { break }
                if response.count > 262144 { break }
            } else {
                break
            }
        }
        return response.isEmpty ? nil : response
    }
}
