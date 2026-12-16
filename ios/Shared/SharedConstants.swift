import Foundation

enum FastP2PConstants {
    static let appBundleID = "top.fastp2p.ios"
    static let tunnelBundleID = "top.fastp2p.ios.packet-tunnel"
    static let appGroupID = "group.top.fastp2p.ios"
    static let urlScheme = "fastp2p"
    static let tunnelLocalizedName = "FastP2P SD-WAN"
    static let sdwanMTU: Int = 1280
    static let managedKeys = ["apps", "socks5", "sdwan"]
    static let jailbreakRootlessSocket = "/var/jb/var/run/fastp2p.sock"
    static let jailbreakRootfulSocket = "/var/run/fastp2p.sock"
}

struct TunnelLiveStatus: Codable, Equatable {
    var running: Bool
    var state: Int
    var statusText: String
    var node: String
    var deviceId: String
    var publicPort: Int
    var sdwanIp: String
    var sdwanActive: Bool
    var dnsMounted: Bool
    var lastError: String
    var version: String
    var updatedAt: TimeInterval

    static let idle = TunnelLiveStatus(
        running: false,
        state: 0,
        statusText: "未连接",
        node: "",
        deviceId: "",
        publicPort: 0,
        sdwanIp: "",
        sdwanActive: false,
        dnsMounted: false,
        lastError: "",
        version: "",
        updatedAt: 0
    )
}
