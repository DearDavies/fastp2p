import SwiftUI
import UIKit

struct ContentView: View {
    @ObservedObject var viewModel: AppViewModel

    var body: some View {
        TabView {
            DashboardView(viewModel: viewModel)
                .tabItem {
                    Label("连接", systemImage: "bolt.shield.fill")
                }

            RulesView(viewModel: viewModel)
                .tabItem {
                    Label("组网与规则", systemImage: "network")
                }

            LogsSettingsView(viewModel: viewModel)
                .tabItem {
                    Label("日志与设置", systemImage: "terminal.fill")
                }
        }
        .task {
            await viewModel.runPollingLoop()
        }
        .alert("替换安装 Token", isPresented: $viewModel.showReplaceConfirm) {
            Button("取消", role: .cancel) {
                viewModel.pendingReplaceToken = nil
            }
            Button("替换", role: .destructive) {
                viewModel.confirmReplaceToken()
            }
        } message: {
            Text("当前设备已绑定其他安装 Token，是否替换为新的接入凭据？")
        }
    }
}

private struct DashboardView: View {
    @ObservedObject var viewModel: AppViewModel

    private var statusColor: Color {
        if !viewModel.isRunning { return .secondary }
        switch viewModel.connectionState {
        case 2: return .green
        case 1, 3: return .orange
        default: return .secondary
        }
    }

    var body: some View {
        NavigationView {
            List {
                Section {
                    VStack(alignment: .leading, spacing: 12) {
                        HStack(spacing: 10) {
                            Circle()
                                .fill(statusColor)
                                .frame(width: 12, height: 12)
                            Text(viewModel.statusText)
                                .font(.title2.bold())
                            Spacer()
                            Text(viewModel.effectiveMode == .jailbreakDaemon ? "越狱守护" : "系统 VPN")
                                .font(.caption.bold())
                                .padding(.horizontal, 8)
                                .padding(.vertical, 4)
                                .background(viewModel.effectiveMode == .jailbreakDaemon ? Color.purple.opacity(0.15) : Color.blue.opacity(0.15))
                                .foregroundColor(viewModel.effectiveMode == .jailbreakDaemon ? .purple : .blue)
                                .clipShape(Capsule())
                        }

                        if !viewModel.nodeName.isEmpty {
                            infoRow("节点名称", viewModel.nodeName)
                        }
                        if !viewModel.sdwanIP.isEmpty {
                            infoRow("SD-WAN IP", viewModel.sdwanIP + (viewModel.dnsMounted ? " (DNS 已挂载)" : ""))
                        }
                        if viewModel.publicPort > 0 {
                            infoRow("业务端口", "\(viewModel.publicPort)")
                        }
                        if !viewModel.lastError.isEmpty {
                            Text(viewModel.lastError)
                                .font(.footnote)
                                .foregroundColor(.red)
                        }
                    }
                    .padding(.vertical, 6)

                    HStack(spacing: 12) {
                        Button {
                            if viewModel.isRunning {
                                viewModel.stopConnection()
                            } else {
                                viewModel.startConnection()
                            }
                        } label: {
                            HStack {
                                Spacer()
                                Image(systemName: viewModel.isRunning ? "stop.fill" : "play.fill")
                                Text(viewModel.isRunning ? "断开连接" : "启动连接")
                                    .fontWeight(.semibold)
                                Spacer()
                            }
                            .padding(.vertical, 8)
                        }
                        .buttonStyle(.borderedProminent)
                        .tint(viewModel.isRunning ? .red : .blue)
                        .disabled(!viewModel.enrolled)

                        if viewModel.isRunning {
                            Button {
                                viewModel.restartConnection()
                            } label: {
                                Image(systemName: "arrow.clockwise")
                                    .padding(.vertical, 8)
                            }
                            .buttonStyle(.bordered)
                        }
                    }
                }

                if let msg = viewModel.bannerMessage {
                    Section {
                        Text(msg)
                            .font(.footnote)
                            .foregroundColor(.orange)
                    }
                }

                Section(header: Text(viewModel.enrolled ? "更换接入凭据" : "绑定网关 Token")) {
                    TextField("粘贴 16 位安装 Token、安装链接或命令", text: $viewModel.tokenInput)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))

                    HStack {
                        Button("从剪贴板粘贴") {
                            if let clip = UIPasteboard.general.string {
                                viewModel.tokenInput = clip
                            }
                        }
                        .buttonStyle(.bordered)

                        Spacer()

                        Button("确认绑定") {
                            viewModel.submitEnrollment(rawInput: viewModel.tokenInput)
                        }
                        .buttonStyle(.borderedProminent)
                        .disabled(viewModel.tokenInput.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                    }
                }

                Section(header: Text("运行环境")) {
                    infoRow("客户端版本", "v\(viewModel.coreVersion)")
                    infoRow("设备状态", viewModel.isJailbreakDetected
                            ? (viewModel.isDaemonReachable
                               ? "越狱设备 (\(viewModel.daemonRootless ? "Rootless /var/jb" : "Rootful")) · 守护已就绪"
                               : "越狱设备 · 守护未启动")
                            : "非越狱设备 (标准 iOS 沙盒)")
                }
            }
            .navigationTitle("FastP2P")
            .toolbar {
                ToolbarItem(placement: .navigationBarTrailing) {
                    Button {
                        viewModel.refreshNow()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                }
            }
        }
        .navigationViewStyle(.stack)
    }

    private func infoRow(_ label: String, _ value: String) -> some View {
        HStack {
            Text(label)
                .foregroundColor(.secondary)
            Spacer()
            Text(value)
                .font(.system(.subheadline, design: .monospaced))
        }
    }
}

private struct RulesView: View {
    @ObservedObject var viewModel: AppViewModel

    var body: some View {
        NavigationView {
            List {
                Section(header: Text("SD-WAN 虚拟组网")) {
                    if viewModel.sdwanPeers.isEmpty {
                        Text("暂未下发 SD-WAN 组网配置，请在网关控制台将本设备加入组网。")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    } else {
                        ForEach(viewModel.sdwanPeers) { item in
                            ruleRow(item)
                        }
                    }
                }

                Section(header: Text("端口转发规则")) {
                    if viewModel.forwardRules.isEmpty {
                        Text("暂无端口转发规则")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    } else {
                        ForEach(viewModel.forwardRules) { item in
                            ruleRow(item)
                        }
                    }
                }

                Section(header: Text("SOCKS5 代理")) {
                    if viewModel.socks5Rules.isEmpty {
                        Text("暂无 SOCKS5 规则")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    } else {
                        ForEach(viewModel.socks5Rules) { item in
                            ruleRow(item)
                        }
                    }
                }
            }
            .navigationTitle("组网与规则")
        }
        .navigationViewStyle(.stack)
    }

    private func ruleRow(_ item: ManagedRuleSummary) -> some View {
        HStack {
            VStack(alignment: .leading, spacing: 4) {
                Text(item.title)
                    .font(.subheadline.bold())
                Text(item.subtitle)
                    .font(.caption)
                    .foregroundColor(.secondary)
            }
            Spacer()
            Text(item.badge)
                .font(.caption2.bold())
                .padding(.horizontal, 6)
                .padding(.vertical, 3)
                .background(Color.secondary.opacity(0.15))
                .clipShape(Capsule())
        }
    }
}

private struct LogsSettingsView: View {
    @ObservedObject var viewModel: AppViewModel

    var body: some View {
        NavigationView {
            List {
                Section(header: Text("运行模式")) {
                    Picker("隧道模式", selection: Binding(
                        get: { viewModel.preferredMode },
                        set: { viewModel.setPreferredMode($0) }
                    )) {
                        ForEach(FastP2PRunMode.allCases) { mode in
                            Text(mode.displayName).tag(mode)
                        }
                    }
                    Text("越狱设备推荐使用「越狱原生守护」，通过 Root utun 常驻后台、无 VPN 图标且不受 50 MB 扩展内存限制；非越狱设备自动使用系统 VPN (NetworkExtension)。")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }

                Section(header: Text("设备身份")) {
                    HStack {
                        Text("Device ID")
                        Spacer()
                        Text(viewModel.deviceID.isEmpty ? "-" : viewModel.deviceID)
                            .font(.system(.caption, design: .monospaced))
                            .foregroundColor(.secondary)
                    }
                    if viewModel.enrolled {
                        Button("清除绑定并退出", role: .destructive) {
                            viewModel.unenrollDevice()
                        }
                    }
                }

                Section(header: HStack {
                    Text("运行日志")
                    Spacer()
                    Button("复制") {
                        UIPasteboard.general.string = viewModel.logs.joined(separator: "\n")
                    }
                    .font(.caption)
                    Button("清空") {
                        viewModel.clearLogs()
                    }
                    .font(.caption)
                }) {
                    if viewModel.logs.isEmpty {
                        Text("暂无日志")
                            .font(.footnote)
                            .foregroundColor(.secondary)
                    } else {
                        ScrollView(.horizontal, showsIndicators: true) {
                            VStack(alignment: .leading, spacing: 3) {
                                ForEach(Array(viewModel.logs.enumerated()), id: \.offset) { _, line in
                                    Text(line)
                                        .font(.system(size: 11, design: .monospaced))
                                        .textSelection(.enabled)
                                }
                            }
                            .padding(.vertical, 4)
                        }
                    }
                }

                Section(header: Text("关于")) {
                    Text("FastP2P iOS v\(viewModel.coreVersion) · AGPLv3 + Commercial Dual License")
                        .font(.caption)
                        .foregroundColor(.secondary)
                }
            }
            .navigationTitle("日志与设置")
        }
        .navigationViewStyle(.stack)
    }
}
