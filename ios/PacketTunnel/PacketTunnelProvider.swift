import Darwin
import FastP2PCore
import Foundation
import Network
import NetworkExtension

private func fpEventCallback(
    type: Int32,
    state: Int32,
    code: Int32,
    id: UInt64,
    message: UnsafePointer<CChar>?,
    ctx: UnsafeMutableRawPointer?
) {
    guard let ctx else { return }
    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    let text = message.map { String(cString: $0) } ?? ""
    provider.handleNativeEvent(type: Int(type), state: Int(state), code: Int(code), id: id, message: text)
}

private func fpConfigCallback(
    bridge: OpaquePointer?,
    fieldsJSON: UnsafePointer<CChar>?,
    revision: UInt64,
    ctx: UnsafeMutableRawPointer?
) -> Int32 {
    guard let ctx, let fieldsJSON else { return -1 }
    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    let json = String(cString: fieldsJSON)
    return Int32(provider.handleGatewayConfig(bridge: bridge, fieldsJSON: json, revision: revision))
}

private func fpRestartCallback(ctx: UnsafeMutableRawPointer?) {
    guard let ctx else { return }
    let provider = Unmanaged<PacketTunnelProvider>.fromOpaque(ctx).takeUnretainedValue()
    provider.handleGatewayRestart()
}

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private let stateLock = NSLock()
    private let ioQueue = DispatchQueue(label: "top.fastp2p.ios.tun-io", qos: .userInteractive)
    private let pathMonitor = NWPathMonitor()
    private let pathQueue = DispatchQueue(label: "top.fastp2p.ios.path")

    private var workerThread: Thread?
    private let workerDone = DispatchSemaphore(value: 0)
    private var stopping = false
    private var wantReload = false
    private var reloadAtUptime: TimeInterval = 0
    private var readLoopStarted = false

    private var activePeerFd: Int32 = -1
    private var activeBridge: OpaquePointer?
    private var readSource: DispatchSourceRead?

    private var currentStatus = TunnelLiveStatus.idle
    private var configBase: [String: Any] = [:]
    private var managedFields: [String: Any] = [:]
    private var effectiveManaged: [String: Any] = [:]
    private var configSourceHash = ""
    private var configToken = ""
    private var managedRevision: UInt64 = 0
    private var managedRejected = false
    private var managedReady = false
    private var lastPathSummary = ""

    override func startTunnel(
        options: [String: NSObject]?,
        completionHandler: @escaping (Error?) -> Void
    ) {
        let store = SharedStore.shared
        guard let enrollment = store.loadEnrollment() else {
            let err = NSError(
                domain: "FastP2P.Tunnel",
                code: 1001,
                userInfo: [NSLocalizedDescriptionKey: "尚未输入 16 位安装 Token，请在 FastP2P 应用中输入后再连接"]
            )
            store.appendLog("startTunnel aborted: not enrolled")
            completionHandler(err)
            return
        }

        stateLock.lock()
        stopping = false
        wantReload = false
        reloadAtUptime = 0
        currentStatus = TunnelLiveStatus(
            running: true,
            state: 1,
            statusText: "正在连接网关",
            node: "",
            deviceId: enrollment.deviceID,
            publicPort: 0,
            sdwanIp: "",
            sdwanActive: false,
            dnsMounted: false,
            lastError: "",
            version: SharedStore.coreVersion(),
            updatedAt: Date().timeIntervalSince1970,
            connectedAt: nil
        )
        stateLock.unlock()
        store.saveStatus(currentStatus)
        store.appendLog("NEPacketTunnelProvider starting (v\(SharedStore.coreVersion()))")
        store.flushSync()

        let initialSettings = buildInitialNetworkSettings(enrollment: enrollment)
        setTunnelNetworkSettings(initialSettings) { [weak self] error in
            guard let self else {
                completionHandler(error)
                return
            }
            if let error {
                store.appendLog("initial setTunnelNetworkSettings failed: \(error.localizedDescription)")
                completionHandler(error)
                return
            }
            self.startPathMonitor()
            self.startPacketFlowReaderIfNeeded()
            let thread = Thread { [weak self] in
                self?.runWorkerLoop()
            }
            thread.name = "fastp2p-ne-owner"
            thread.qualityOfService = .userInitiated
            self.workerThread = thread
            thread.start()
            completionHandler(nil)
        }
    }

    override func stopTunnel(
        with reason: NEProviderStopReason,
        completionHandler: @escaping () -> Void
    ) {
        SharedStore.shared.appendLog("stopTunnel requested (reason=\(reason.rawValue))")
        pathMonitor.cancel()
        stateLock.lock()
        stopping = true
        stateLock.unlock()

        if workerThread != nil {
            _ = workerDone.wait(timeout: .now() + .seconds(5))
            workerThread = nil
        }
        teardownActiveSocketPair()
        updateStatus { status in
            status.running = false
            status.state = 0
            status.statusText = "未连接"
            status.sdwanActive = false
            status.dnsMounted = false
            status.connectedAt = nil
        }
        SharedStore.shared.flushSync()
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        let cmd = (try? JSONSerialization.jsonObject(with: messageData) as? [String: Any])?["cmd"] as? String ?? "status"
        if cmd == "reload" || cmd == "restart" {
            stateLock.lock()
            wantReload = true
            stateLock.unlock()
            SharedStore.shared.appendLog("reload requested by app")
        }
        stateLock.lock()
        let snapshot = currentStatus
        stateLock.unlock()
        let encoded = try? JSONEncoder().encode(snapshot)
        completionHandler?(encoded)
    }

    private func buildInitialNetworkSettings(enrollment: EnrollmentRecord) -> NEPacketTunnelNetworkSettings {
        if let baseData = enrollment.configJSON.data(using: .utf8),
           let baseObj = (try? JSONSerialization.jsonObject(with: baseData)) as? [String: Any],
           let managedData = SharedStore.shared.loadManagedJSON().data(using: .utf8),
           let saved = (try? JSONSerialization.jsonObject(with: managedData)) as? [String: Any],
           let fields = saved["fields"] as? [String: Any] {
            let rejected = (saved["rejected"] as? Bool) ?? false
            let eff = (rejected ? (saved["fallback"] as? [String: Any]) : nil) ?? fields
            let merged = SharedStore.mergeManaged(base: baseObj, managed: eff)
            if let sdwan = merged["sdwan"] as? [String: Any],
               let plan = try? SdwanPlan(config: sdwan) {
                return plan.makeNetworkSettings(withDns: false)
            }
        }
        return SdwanPlan.makePlaceholderSettings()
    }

    private func applyNetworkSettingsSync(_ settings: NEPacketTunnelNetworkSettings) -> Bool {
        let sem = DispatchSemaphore(value: 0)
        var ok = false
        setTunnelNetworkSettings(settings) { error in
            if let error {
                SharedStore.shared.appendLog("setTunnelNetworkSettings error: \(error.localizedDescription)")
                ok = false
            } else {
                ok = true
            }
            sem.signal()
        }
        _ = sem.wait(timeout: .now() + .seconds(5))
        return ok
    }

    private func startPathMonitor() {
        pathMonitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let kind: String
            if path.usesInterfaceType(.wifi) { kind = "wifi" }
            else if path.usesInterfaceType(.cellular) { kind = "cellular" }
            else if path.usesInterfaceType(.wiredEthernet) { kind = "wired" }
            else { kind = "other" }
            let summary = "\(path.status):\(kind)"
            if !self.lastPathSummary.isEmpty && self.lastPathSummary != summary {
                SharedStore.shared.appendLog("network path changed: \(self.lastPathSummary) -> \(summary)")
                self.stateLock.lock()
                if let bridge = self.activeBridge {
                    fp_ios_bridge_notify_network_change(bridge)
                }
                self.stateLock.unlock()
            }
            self.lastPathSummary = summary
        }
        pathMonitor.start(queue: pathQueue)
    }

    private func startPacketFlowReaderIfNeeded() {
        stateLock.lock()
        if readLoopStarted {
            stateLock.unlock()
            return
        }
        readLoopStarted = true
        stateLock.unlock()
        scheduleReadPackets()
    }

    private func scheduleReadPackets() {
        packetFlow.readPackets { [weak self] packets, protocols in
            guard let self else { return }
            self.stateLock.lock()
            let stop = self.stopping
            let peerFd = self.activePeerFd
            self.stateLock.unlock()

            if stop { return }
            if peerFd >= 0 {
                for idx in 0..<packets.count {
                    if idx < protocols.count && protocols[idx].int32Value != AF_INET {
                        continue
                    }
                    let pkt = packets[idx]
                    if pkt.isEmpty || pkt.count > FastP2PConstants.sdwanMTU { continue }
                    pkt.withUnsafeBytes { raw in
                        guard let base = raw.baseAddress else { return }
                        _ = Darwin.write(peerFd, base, pkt.count)
                    }
                }
            }
            self.scheduleReadPackets()
        }
    }

    private func installSocketPairForTunnel() -> Int32 {
        teardownActiveSocketPair()
        var pair: [Int32] = [-1, -1]
        guard fp_ios_socketpair_dgram(&pair) == 0 else {
            return -1
        }
        let clientFd = pair[0]
        let peerFd = pair[1]

        let source = DispatchSource.makeReadSource(fileDescriptor: peerFd, queue: ioQueue)
        source.setEventHandler { [weak self] in
            guard let self else { return }
            var batchPackets: [Data] = []
            var batchProtos: [NSNumber] = []
            batchPackets.reserveCapacity(32)
            batchProtos.reserveCapacity(32)
            var buf = [UInt8](repeating: 0, count: 2048)

            for _ in 0..<32 {
                let n = Darwin.read(peerFd, &buf, buf.count)
                if n <= 0 { break }
                let ver = (buf[0] >> 4) & 0x0F
                let family = (ver == 6) ? AF_INET6 : AF_INET
                batchPackets.append(Data(bytes: buf, count: n))
                batchProtos.append(NSNumber(value: family))
            }
            if !batchPackets.isEmpty {
                self.packetFlow.writePackets(batchPackets, withProtocols: batchProtos)
            }
        }
        source.setCancelHandler {
            Darwin.close(peerFd)
        }

        stateLock.lock()
        activePeerFd = peerFd
        readSource = source
        stateLock.unlock()
        source.resume()
        return clientFd
    }

    private func teardownActiveSocketPair() {
        stateLock.lock()
        let src = readSource
        readSource = nil
        activePeerFd = -1
        stateLock.unlock()
        src?.cancel()
    }

    private func runWorkerLoop() {
        defer {
            teardownActiveSocketPair()
            workerDone.signal()
        }

        let store = SharedStore.shared
        let selfOpaque = Unmanaged.passUnretained(self).toOpaque()

        while !isStopping() {
            guard let enrollment = store.loadEnrollment(),
                  let baseData = enrollment.configJSON.data(using: .utf8),
                  let baseObj = (try? JSONSerialization.jsonObject(with: baseData)) as? [String: Any] else {
                updateStatus { s in
                    s.statusText = "缺少接入配置"
                    s.lastError = "未找到已保存的接入凭据"
                }
                Thread.sleep(forTimeInterval: 1.0)
                continue
            }

            let sourceHash = SharedStore.sha256Hex("\(enrollment.gatewayFingerprint)\n\(enrollment.token)")
            var savedRecord: [String: Any] = [:]
            if let mdata = store.loadManagedJSON().data(using: .utf8),
               let mobj = (try? JSONSerialization.jsonObject(with: mdata)) as? [String: Any] {
                savedRecord = mobj
            }

            var loadedFields: [String: Any] = [:]
            var loadedRev: UInt64 = 0
            var loadedRejected = false
            var loadedFallback: [String: Any]?
            if (savedRecord["source"] as? String) == sourceHash,
               let f = savedRecord["fields"] as? [String: Any] {
                loadedFields = f
                loadedRev = (savedRecord["revision"] as? NSNumber)?.uint64Value ?? 0
                loadedRejected = loadedRev != 0 && ((savedRecord["rejected"] as? Bool) ?? false)
                loadedFallback = savedRecord["fallback"] as? [String: Any]
            }
            let effective = (loadedRejected ? loadedFallback : nil) ?? loadedFields

            stateLock.lock()
            configBase = baseObj
            managedFields = loadedFields
            effectiveManaged = effective
            configSourceHash = sourceHash
            configToken = enrollment.token
            managedRevision = loadedRev
            managedRejected = loadedRejected
            managedReady = false
            wantReload = false
            reloadAtUptime = 0
            stateLock.unlock()

            var nativeConfig = SharedStore.mergeManaged(base: baseObj, managed: effective)
            var activePlan: SdwanPlan?
            var sdwanObj = nativeConfig["sdwan"] as? [String: Any]
            if let sd = sdwanObj, !sd.isEmpty {
                do {
                    let plan = try SdwanPlan(config: sd)
                    activePlan = plan
                    if plan.exportingSubnet {
                        var vpnSd = sd
                        vpnSd.removeValue(forKey: "LocalRoutes")
                        if plan.dns == nil { vpnSd.removeValue(forKey: "DNS") }
                        nativeConfig["sdwan"] = vpnSd
                        sdwanObj = vpnSd
                        store.appendLog("VPN mode stripped LocalRoutes (subnet export is unavailable in NEPacketTunnelProvider)")
                    }
                } catch {
                    store.appendLog("invalid SD-WAN plan: \(error.localizedDescription)")
                    nativeConfig.removeValue(forKey: "sdwan")
                    sdwanObj = nil
                }
            }

            let netSettings = activePlan?.makeNetworkSettings(withDns: false) ?? SdwanPlan.makePlaceholderSettings()
            let settingsOK = applyNetworkSettingsSync(netSettings)

            guard let cfgData = try? JSONSerialization.data(withJSONObject: nativeConfig),
                  let cfgString = String(data: cfgData, encoding: .utf8) else {
                Thread.sleep(forTimeInterval: 2.0)
                continue
            }

            let bridge = fp_ios_bridge_create(
                cfgString,
                enrollment.token,
                nil,
                fpEventCallback,
                fpConfigCallback,
                fpRestartCallback,
                selfOpaque
            )
            guard let bridge else {
                if rejectManagedIfFallback(savedRecord: savedRecord) {
                    continue
                }
                updateStatus { s in
                    s.statusText = "初始化失败"
                    s.lastError = "接入配置无效"
                }
                Thread.sleep(forTimeInterval: 3.0)
                continue
            }

            var tunAttached = false
            if activePlan != nil && settingsOK {
                let clientFd = installSocketPairForTunnel()
                if clientFd >= 0 {
                    let attachRC = fp_ios_bridge_attach_tun(bridge, clientFd)
                    Darwin.close(clientFd)
                    tunAttached = (attachRC == 0)
                }
            }

            stateLock.lock()
            managedReady = (effective["sdwan"] == nil) || (sdwanObj == nil) || tunAttached
            stateLock.unlock()

            let startRC = fp_ios_bridge_start(bridge)
            if startRC != 0 {
                let errText = fp_ios_bridge_last_error(bridge).map { String(cString: $0) } ?? "启动失败"
                store.appendLog("bridge start failed (\(startRC)): \(errText)")
                fp_ios_bridge_destroy(bridge)
                teardownActiveSocketPair()
                if rejectManagedIfFallback(savedRecord: savedRecord) {
                    continue
                }
                updateStatus { s in
                    s.statusText = "启动失败"
                    s.lastError = errText
                }
                Thread.sleep(forTimeInterval: 3.0)
                continue
            }

            stateLock.lock()
            activeBridge = bridge
            stateLock.unlock()

            updateStatus { s in
                s.running = true
                s.state = 1
                s.statusText = "正在连接网关"
                s.connectedAt = nil
                s.sdwanIp = activePlan?.address ?? ""
                s.sdwanActive = tunAttached
                s.dnsMounted = false
                s.publicPort = Int(fp_ios_bridge_public_port(bridge))
                if let did = fp_ios_bridge_device_id(bridge) {
                    s.deviceId = String(cString: did)
                }
                s.lastError = ""
            }

            var portSaved = false
            var dnsMounted = false
            var dnsTransitionSince: TimeInterval = 0
            var dnsRetryAfter: TimeInterval = 0
            var lastStatusWrite: TimeInterval = 0

            while !isStopping() {
                if shouldReloadNow() {
                    break
                }
                let stepRC = fp_ios_bridge_step(bridge, 250)
                if stepRC == Int32(FP_IOS_STEP_RESTART) {
                    break
                }
                if stepRC < 0 {
                    let errText = fp_ios_bridge_last_error(bridge).map { String(cString: $0) } ?? "连接中断"
                    store.appendLog("bridge step failed (\(stepRC)): \(errText)")
                    updateStatus { s in
                        s.state = 3
                        s.statusText = "正在重连网关"
                        s.connectedAt = nil
                        s.lastError = errText
                    }
                    break
                }

                let now = ProcessInfo.processInfo.systemUptime
                let st = Int(fp_ios_bridge_state(bridge))
                if !portSaved && st == 2 {
                    let pub = Int(fp_ios_bridge_public_port(bridge))
                    if pub > 0 {
                        store.updateSavedPublicPort(pub)
                        portSaved = true
                    }
                }

                if tunAttached, let plan = activePlan, plan.dns != nil, plan.dnsRouted {
                    let wantDns = fp_ios_bridge_sdwan_dns_ready(bridge) == 1
                    if wantDns != dnsMounted {
                        if dnsTransitionSince == 0 {
                            dnsTransitionSince = now
                        } else if now - dnsTransitionSince >= (wantDns ? 1.0 : 4.0) && now >= dnsRetryAfter {
                            dnsTransitionSince = 0
                            if applyNetworkSettingsSync(plan.makeNetworkSettings(withDns: wantDns)) {
                                dnsMounted = wantDns
                                store.appendLog(wantDns ? "SD-WAN DNS mounted (\(plan.dns ?? ""))" : "SD-WAN DNS withdrawn")
                                updateStatus { s in s.dnsMounted = wantDns }
                            } else {
                                dnsRetryAfter = now + 10.0
                            }
                        }
                    } else {
                        dnsTransitionSince = 0
                    }
                }

                if now - lastStatusWrite >= 1.5 {
                    lastStatusWrite = now
                    let nodeStr = fp_ios_bridge_node(bridge).map { String(cString: $0) } ?? ""
                    let pubPort = Int(fp_ios_bridge_public_port(bridge))
                    updateStatus { s in
                        s.state = st
                        s.node = nodeStr
                        s.publicPort = pubPort
                        if st == 2 {
                            if s.connectedAt == nil {
                                s.connectedAt = Date().timeIntervalSince1970
                            }
                            s.statusText = "已连接"
                            s.lastError = ""
                        } else {
                            s.connectedAt = nil
                            s.statusText = st == 3 ? "正在重连网关" : st == 1 ? "正在连接网关" : "未连接"
                        }
                    }
                }
            }

            stateLock.lock()
            activeBridge = nil
            stateLock.unlock()

            fp_ios_bridge_destroy(bridge)
            teardownActiveSocketPair()
            if !isStopping() {
                Thread.sleep(forTimeInterval: 0.25)
            }
        }
    }

    private func rejectManagedIfFallback(savedRecord: [String: Any]) -> Bool {
        stateLock.lock()
        let rev = managedRevision
        let alreadyRejected = managedRejected
        stateLock.unlock()
        guard !alreadyRejected, rev != 0, savedRecord["fallback"] != nil else { return false }
        var next = savedRecord
        next["rejected"] = true
        if let data = try? JSONSerialization.data(withJSONObject: next),
           let str = String(data: data, encoding: .utf8) {
            SharedStore.shared.saveManagedJSON(str)
            SharedStore.shared.appendLog("rejected gateway config rev=\(rev), rolling back")
            return true
        }
        return false
    }

    func handleNativeEvent(type: Int, state: Int, code: Int, id: UInt64, message: String) {
        SharedStore.shared.appendLog("event type=\(type) state=\(state) code=\(code) id=\(id) \(message)")
        updateStatus { s in
            s.state = state
            if state == 2 {
                if s.connectedAt == nil {
                    s.connectedAt = Date().timeIntervalSince1970
                }
                s.lastError = ""
            } else {
                s.connectedAt = nil
            }
            if type == 0 {
                s.statusText = state == 2 ? "已连接" : state == 3 ? "正在重连网关" : state == 1 ? "正在连接网关" : "未连接"
            }
            if type == 1 && !message.isEmpty {
                s.lastError = message
            }
        }
    }

    func handleGatewayConfig(bridge: OpaquePointer?, fieldsJSON: String, revision: UInt64) -> Int {
        stateLock.lock()
        let base = configBase
        let currentEffective = effectiveManaged
        let currentManaged = managedFields
        let currentRev = managedRevision
        let rejected = managedRejected
        let ready = managedReady
        let reloading = reloadAtUptime != 0
        let source = configSourceHash
        let token = configToken
        stateLock.unlock()

        if revision == 0 || base.isEmpty { return -1 }
        if reloading { return 1 }

        guard let pdata = fieldsJSON.data(using: .utf8),
              let patch = (try? JSONSerialization.jsonObject(with: pdata)) as? [String: Any] else {
            return -1
        }
        var desired = currentEffective
        for key in FastP2PConstants.managedKeys {
            if let value = patch[key] {
                desired[key] = value
            }
        }

        if SharedStore.canonicalJSON(desired) == SharedStore.canonicalJSON(currentManaged)
            && revision == currentRev {
            return rejected ? -1 : (ready ? 0 : 1)
        }

        let candidate = SharedStore.mergeManaged(base: base, managed: desired)
        let currentMerged = SharedStore.mergeManaged(base: base, managed: currentEffective)
        let sameSdwan = SharedStore.canonicalJSON(candidate["sdwan"]) == SharedStore.canonicalJSON(currentMerged["sdwan"])

        guard let candData = try? JSONSerialization.data(withJSONObject: candidate),
              let candStr = String(data: candData, encoding: .utf8) else {
            return -1
        }

        var record: [String: Any] = [
            "source": source,
            "revision": revision,
            "fields": desired,
        ]

        if ready && sameSdwan, let bridge {
            let rc = Int(fp_ios_bridge_prepare_rules(bridge, candStr))
            if rc != 0 { return rc }
            if let rdata = try? JSONSerialization.data(withJSONObject: record),
               let rstr = String(data: rdata, encoding: .utf8) {
                SharedStore.shared.saveManagedJSON(rstr)
            }
            stateLock.lock()
            managedFields = desired
            effectiveManaged = desired
            managedRevision = revision
            managedRejected = false
            stateLock.unlock()
            SharedStore.shared.appendLog("gateway rules hot-applied rev=\(revision)")
            return 0
        }

        guard let probe = fp_ios_bridge_create(candStr, token, nil, nil, nil, nil, nil) else {
            return -1
        }
        fp_ios_bridge_destroy(probe)

        record["fallback"] = currentEffective
        if let rdata = try? JSONSerialization.data(withJSONObject: record),
           let rstr = String(data: rdata, encoding: .utf8) {
            SharedStore.shared.saveManagedJSON(rstr)
        }
        stateLock.lock()
        reloadAtUptime = ProcessInfo.processInfo.systemUptime + 0.2
        stateLock.unlock()
        SharedStore.shared.appendLog("gateway SD-WAN update rev=\(revision) staged; reloading tunnel")
        return 1
    }

    func handleGatewayRestart() {
        SharedStore.shared.appendLog("gateway requested restart")
        stateLock.lock()
        wantReload = true
        stateLock.unlock()
    }

    private func isStopping() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        return stopping
    }

    private func shouldReloadNow() -> Bool {
        stateLock.lock()
        defer { stateLock.unlock() }
        if wantReload { return true }
        if reloadAtUptime != 0 && ProcessInfo.processInfo.systemUptime >= reloadAtUptime {
            return true
        }
        return false
    }

    private func updateStatus(_ mutate: (inout TunnelLiveStatus) -> Void) {
        stateLock.lock()
        mutate(&currentStatus)
        currentStatus.updatedAt = Date().timeIntervalSince1970
        let copy = currentStatus
        stateLock.unlock()
        SharedStore.shared.saveStatus(copy)
    }
}
