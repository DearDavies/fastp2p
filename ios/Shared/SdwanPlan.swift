import Darwin
import Foundation
import NetworkExtension

struct SdwanRouteEntry: Hashable {
    let network: String
    let prefixLength: Int
    let mask: String
}

struct SdwanPlan {
    let address: String
    let subnetMask: String
    let dns: String?
    let dnsRouted: Bool
    let exportingSubnet: Bool
    let routes: [SdwanRouteEntry]

    init(config: [String: Any]) throws {
        guard let rawAddr = config["Address"] as? String else {
            throw NSError(domain: "FastP2P.Sdwan", code: 1, userInfo: [NSLocalizedDescriptionKey: "缺少虚拟 IPv4 地址"])
        }
        let checkedAddr = try Self.validateIPv4(rawAddr)
        self.address = checkedAddr
        let selfBits = try Self.ipv4Bits(checkedAddr)

        let (localIps, localLanPrefixes) = Self.localPhysicalPrefixes()
        var localRoutes: [String] = []
        if let ownNets = config["LocalRoutes"] as? [String] {
            for item in ownNets {
                localRoutes.append(try Self.normalizeCIDR(item))
            }
        }
        self.exportingSubnet = !localRoutes.isEmpty

        guard let peers = config["Peers"] as? [[String: Any]], !peers.isEmpty, peers.count <= 32 else {
            throw NSError(domain: "FastP2P.Sdwan", code: 2, userInfo: [NSLocalizedDescriptionKey: "SD-WAN 对端列表无效"])
        }

        var parsedRoutes: [SdwanRouteEntry] = []
        var routeCIDRs: [String] = []
        var skippedCIDRs: [String] = []
        var seen = Set<SdwanRouteEntry>()

        for peer in peers {
            guard let pAddrRaw = peer["Address"] as? String else { continue }
            let pAddr = try Self.validateIPv4(pAddrRaw)
            let hostEntry = SdwanRouteEntry(network: pAddr, prefixLength: 32, mask: "255.255.255.255")
            if seen.insert(hostEntry).inserted {
                parsedRoutes.append(hostEntry)
                routeCIDRs.append("\(pAddr)/32")
            }
            if let nets = peer["Routes"] as? [String] {
                for rawNet in nets {
                    let cidr = try Self.normalizeCIDR(rawNet)
                    if localLanPrefixes.contains(cidr) || Self.isLocalHostRoute(cidr, localIps: localIps) {
                        skippedCIDRs.append(cidr)
                        continue
                    }
                    let parts = cidr.split(separator: "/")
                    let netStr = String(parts[0])
                    let bits = Int(parts[1]) ?? 32
                    let entry = SdwanRouteEntry(network: netStr, prefixLength: bits, mask: Self.maskString(bits: bits))
                    if seen.insert(entry).inserted {
                        parsedRoutes.append(entry)
                        routeCIDRs.append(cidr)
                    }
                }
            }
        }
        if parsedRoutes.count > 127 {
            throw NSError(domain: "FastP2P.Sdwan", code: 3, userInfo: [NSLocalizedDescriptionKey: "SD-WAN 路由数量过多"])
        }

        var parsedDns: String? = nil
        var routed = false
        let ignoreDns = (config["IgnoreDNS"] as? Bool) ?? false
        if !ignoreDns, let rawDnsObj = config["DNS"], !(rawDnsObj is NSNull) {
            var rawDns: String?
            if let s = rawDnsObj as? String {
                rawDns = s.trimmingCharacters(in: .whitespacesAndNewlines)
            } else if let arr = rawDnsObj as? [String], arr.count <= 1 {
                rawDns = arr.first?.trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if let candidate = rawDns, !candidate.isEmpty {
                let checkedDns = try Self.validateIPv4(candidate)
                let dnsBits = try Self.ipv4Bits(checkedDns)
                let ownedLocally = (dnsBits == selfBits) || localIps.contains(dnsBits)
                    || Self.bestPrefixBits(prefixes: localRoutes, ip: dnsBits) >= 0
                let routeBits = Self.bestPrefixBits(prefixes: routeCIDRs, ip: dnsBits)
                let skippedBits = Self.bestPrefixBits(prefixes: skippedCIDRs, ip: dnsBits)
                if !ownedLocally && (skippedBits < 0 || routeBits > skippedBits) {
                    parsedDns = checkedDns
                    routed = routeBits >= 0
                }
            }
        }

        self.subnetMask = "255.255.255.255"
        self.routes = parsedRoutes
        self.dns = parsedDns
        self.dnsRouted = routed
    }

    func makeNetworkSettings(withDns: Bool) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: [address], subnetMasks: [subnetMask])
        ipv4.includedRoutes = routes.map {
            NEIPv4Route(destinationAddress: $0.network, subnetMask: $0.mask)
        }
        settings.ipv4Settings = ipv4
        settings.mtu = NSNumber(value: FastP2PConstants.sdwanMTU)
        if withDns, let dnsServer = dns, dnsRouted {
            let dnsSettings = NEDNSSettings(servers: [dnsServer])
            dnsSettings.matchDomains = [""]
            settings.dnsSettings = dnsSettings
        }
        return settings
    }

    static func makePlaceholderSettings() -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "127.0.0.1")
        let ipv4 = NEIPv4Settings(addresses: ["10.3.2.254"], subnetMasks: ["255.255.255.255"])
        ipv4.includedRoutes = []
        settings.ipv4Settings = ipv4
        settings.mtu = NSNumber(value: FastP2PConstants.sdwanMTU)
        return settings
    }

    static func validateIPv4(_ text: String) throws -> String {
        var addr = in_addr()
        let ok = text.withCString { inet_pton(AF_INET, $0, &addr) }
        guard ok == 1 else {
            throw NSError(domain: "FastP2P.Sdwan", code: 4, userInfo: [NSLocalizedDescriptionKey: "无效 IPv4: \(text)"])
        }
        return text
    }

    static func normalizeCIDR(_ text: String) throws -> String {
        if let slash = text.firstIndex(of: "/") {
            let ipPart = String(text[..<slash])
            let bitsPart = String(text[text.index(after: slash)...])
            _ = try validateIPv4(ipPart)
            guard let bits = Int(bitsPart), bits >= 1, bits <= 32 else {
                throw NSError(domain: "FastP2P.Sdwan", code: 5, userInfo: [NSLocalizedDescriptionKey: "无效前缀: \(text)"])
            }
            let masked = try ipv4Bits(ipPart) & prefixMask(bits)
            return "\(bitsToIPv4(masked))/\(bits)"
        }
        return "\(try validateIPv4(text))/32"
    }

    static func ipv4Bits(_ text: String) throws -> UInt32 {
        var addr = in_addr()
        let ok = text.withCString { inet_pton(AF_INET, $0, &addr) }
        guard ok == 1 else {
            throw NSError(domain: "FastP2P.Sdwan", code: 4, userInfo: [NSLocalizedDescriptionKey: "无效 IPv4: \(text)"])
        }
        return UInt32(bigEndian: addr.s_addr)
    }

    static func prefixMask(_ bits: Int) -> UInt32 {
        if bits <= 0 { return 0 }
        if bits >= 32 { return 0xFFFF_FFFF }
        return 0xFFFF_FFFF << UInt32(32 - bits)
    }

    static func bitsToIPv4(_ bits: UInt32) -> String {
        "\((bits >> 24) & 255).\((bits >> 16) & 255).\((bits >> 8) & 255).\(bits & 255)"
    }

    static func maskString(bits: Int) -> String {
        bitsToIPv4(prefixMask(bits))
    }

    private static func bestPrefixBits(prefixes: [String], ip: UInt32) -> Int {
        var best = -1
        for cidr in prefixes {
            let parts = cidr.split(separator: "/")
            guard parts.count == 2,
                  let net = try? ipv4Bits(String(parts[0])),
                  let bits = Int(parts[1]) else { continue }
            let mask = prefixMask(bits)
            if (ip & mask) == (net & mask), bits > best {
                best = bits
            }
        }
        return best
    }

    private static func isLocalHostRoute(_ cidr: String, localIps: [UInt32]) -> Bool {
        guard cidr.hasSuffix("/32") else { return false }
        let ipText = String(cidr.dropLast(3))
        guard let ip = try? ipv4Bits(ipText) else { return false }
        return localIps.contains(ip)
    }

    private static func localPhysicalPrefixes() -> ([UInt32], Set<String>) {
        var localIps: [UInt32] = []
        var prefixes = Set<String>()
        var ifap: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifap) == 0, let first = ifap else { return (localIps, prefixes) }
        defer { freeifaddrs(ifap) }

        var ptr: UnsafeMutablePointer<ifaddrs>? = first
        while let ifa = ptr?.pointee {
            defer { ptr = ifa.ifa_next }
            guard let namePtr = ifa.ifa_name,
                  let addrPtr = ifa.ifa_addr,
                  addrPtr.pointee.sa_family == UInt8(AF_INET) else { continue }
            let flags = Int32(ifa.ifa_flags)
            if (flags & IFF_UP) == 0 || (flags & IFF_LOOPBACK) != 0 { continue }
            let name = String(cString: namePtr)
            if name.hasPrefix("utun") || name.hasPrefix("ipsec") || name.hasPrefix("ppp") { continue }

            let sin = addrPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
            let ip = UInt32(bigEndian: sin.sin_addr.s_addr)
            localIps.append(ip)

            if let maskPtr = ifa.ifa_netmask, maskPtr.pointee.sa_family == UInt8(AF_INET) {
                let msin = maskPtr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee }
                let mask = UInt32(bigEndian: msin.sin_addr.s_addr)
                let plen = mask.nonzeroBitCount
                if plen >= 1 && plen <= 32 && prefixMask(plen) == mask {
                    prefixes.insert("\(bitsToIPv4(ip & mask))/\(plen)")
                }
            }
        }
        return (localIps, prefixes)
    }
}
