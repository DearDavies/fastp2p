import SwiftUI
import UIKit

private let fastP2PBrandColor = Color(red: 16.0 / 255.0, green: 182.0 / 255.0, blue: 164.0 / 255.0)

struct ContentView: View {
    @ObservedObject var viewModel: VPNViewModel
    @State private var showLogSheet = false
    @State private var mainExportURL: URL?
    @FocusState private var tokenFocused: Bool

    var body: some View {
        ZStack {
            Color(uiColor: .systemGroupedBackground)
                .ignoresSafeArea()

            ScrollView {
                VStack(spacing: 16) {
                    headerView
                    statusCard
                    tokenCard
                    connectButton
                    logCard

                    if let notice = viewModel.exportNotice {
                        Text(notice)
                            .font(.footnote.weight(.medium))
                            .foregroundColor(fastP2PBrandColor)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                            .padding(.horizontal, 14)
                            .background(fastP2PBrandColor.opacity(0.14))
                            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                    }
                }
                .padding(.horizontal, 20)
                .padding(.top, 16)
                .padding(.bottom, 28)
            }
            .onTapGesture {
                tokenFocused = false
            }
        }
        .task {
            await viewModel.runPollingLoop()
        }
        .sheet(isPresented: $showLogSheet) {
            LogSheetView(viewModel: viewModel)
        }
        .sheet(isPresented: Binding(
            get: { mainExportURL != nil },
            set: { if !$0 { mainExportURL = nil } }
        )) {
            if let url = mainExportURL {
                LogDocumentExporter(fileURL: url) { exported in
                    mainExportURL = nil
                    if exported {
                        viewModel.showExportNotice("已导出 fastp2p.log")
                    }
                }
            }
        }
    }

    private var headerView: some View {
        HStack(spacing: 12) {
            Image("AppLogo")
                .resizable()
                .scaledToFit()
                .frame(width: 42, height: 42)
                .clipShape(RoundedRectangle(cornerRadius: 10, style: .continuous))

            VStack(alignment: .leading, spacing: 2) {
                Text("FastP2P")
                    .font(.title2.bold())
                Text(viewModel.modeSubtitle)
                    .font(.caption)
                    .foregroundColor(.secondary)
                    .lineLimit(1)
            }

            Spacer()
        }
        .padding(.bottom, 4)
    }

    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(spacing: 14) {
                statusBadgeIcon

                VStack(alignment: .leading, spacing: 4) {
                    Text(viewModel.statusTitle)
                        .font(.title3.bold())
                    Text(viewModel.statusSubtitle)
                        .font(.caption)
                        .foregroundColor(.secondary)
                        .fixedSize(horizontal: false, vertical: true)
                }

                Spacer(minLength: 0)
            }

            if !viewModel.lastError.isEmpty {
                Text(viewModel.lastError)
                    .font(.footnote)
                    .foregroundColor(.red)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .background(Color.red.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            }

            if !viewModel.vpnNotice.isEmpty {
                Text(viewModel.vpnNotice)
                    .font(.footnote)
                    .foregroundColor(.orange)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.horizontal, 12)
                    .padding(.vertical, 10)
                    .background(Color.orange.opacity(0.13))
                    .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            }

            if viewModel.vpnPermissionPending && viewModel.isActiveSession {
                Button {
                    viewModel.authorizeSystemVPN()
                } label: {
                    Text("授权系统 VPN（启用异地组网）")
                        .font(.subheadline.weight(.semibold))
                        .foregroundColor(.white)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 11)
                        .background(Color.orange)
                        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
                }
            }

            if viewModel.phase == .connected {
                Divider()

                LazyVGrid(
                    columns: [
                        GridItem(.flexible(), spacing: 10),
                        GridItem(.flexible(), spacing: 10),
                    ],
                    spacing: 10
                ) {
                    metricTile(title: "节点名称", value: viewModel.nodeName.isEmpty ? "-" : viewModel.nodeName, mono: false)
                    metricTile(title: "在线时长", value: viewModel.uptimeText, mono: true)
                    metricTile(
                        title: "SD-WAN 地址",
                        value: viewModel.sdwanIP.isEmpty ? "未下发" : (viewModel.dnsMounted ? "\(viewModel.sdwanIP) · DNS" : viewModel.sdwanIP),
                        mono: true
                    )
                    metricTile(title: "业务端口", value: viewModel.publicPort > 0 ? "\(viewModel.publicPort)" : "-", mono: true)
                }
            }
        }
        .padding(18)
        .background(Color(uiColor: .secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
    }

    @ViewBuilder
    private var statusBadgeIcon: some View {
        switch viewModel.phase {
        case .connected:
            ZStack {
                Circle()
                    .fill(fastP2PBrandColor.opacity(0.16))
                    .frame(width: 52, height: 52)
                Image(systemName: "checkmark")
                    .font(.title3.bold())
                    .foregroundColor(fastP2PBrandColor)
            }
        case .connecting, .reconnecting, .disconnecting:
            ZStack {
                Circle()
                    .fill(Color.orange.opacity(0.16))
                    .frame(width: 52, height: 52)
                ProgressView()
                    .tint(.orange)
            }
        case .disconnected:
            ZStack {
                Circle()
                    .fill(viewModel.lastError.isEmpty ? Color(uiColor: .tertiarySystemFill) : Color.red.opacity(0.14))
                    .frame(width: 52, height: 52)
                Image(systemName: viewModel.lastError.isEmpty ? "shield" : "exclamationmark.circle")
                    .font(.title3.weight(.semibold))
                    .foregroundColor(viewModel.lastError.isEmpty ? .secondary : .red)
            }
        }
    }

    private func metricTile(title: String, value: String, mono: Bool) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title)
                .font(.caption)
                .foregroundColor(.secondary)
            Text(value)
                .font(mono ? .system(.subheadline, design: .monospaced).weight(.semibold) : .subheadline.weight(.semibold))
                .lineLimit(1)
                .minimumScaleFactor(0.8)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.horizontal, 12)
        .padding(.vertical, 10)
        .background(Color(uiColor: .tertiarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
    }

    private var tokenCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Text("安装 Token")
                    .font(.caption.weight(.semibold))
                    .foregroundColor(.secondary)
                Spacer()
                Text("\(viewModel.tokenInput.count) / 16")
                    .font(.caption.monospacedDigit())
                    .foregroundColor(viewModel.isValidToken ? fastP2PBrandColor : .secondary)
            }

            HStack(spacing: 8) {
                TextField("请输入 16 位数字 Token", text: $viewModel.tokenInput)
                    .keyboardType(.asciiCapableNumberPad)
                    .textInputAutocapitalization(.never)
                    .disableAutocorrection(true)
                    .font(.system(size: 15, design: .monospaced))
                    .disabled(viewModel.isInputLocked)
                    .focused($tokenFocused)
                    .onChange(of: viewModel.tokenInput) { newValue in
                        viewModel.sanitizeTokenInput(newValue)
                    }

                if viewModel.isInputLocked {
                    Text("已锁定")
                        .font(.caption.weight(.semibold))
                        .foregroundColor(.secondary)
                } else if !viewModel.tokenInput.isEmpty {
                    Button("清空") {
                        viewModel.clearTokenInput()
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundColor(.red)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(Color.red.opacity(0.12))
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                } else {
                    Button("粘贴") {
                        viewModel.pasteTokenFromClipboard()
                    }
                    .font(.caption.weight(.semibold))
                    .foregroundColor(fastP2PBrandColor)
                    .padding(.horizontal, 10)
                    .padding(.vertical, 6)
                    .background(fastP2PBrandColor.opacity(0.14))
                    .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 12)
            .background(Color(uiColor: .tertiarySystemFill))
            .clipShape(RoundedRectangle(cornerRadius: 12, style: .continuous))

            Text(tokenHintText)
                .font(.caption)
                .foregroundColor(tokenHintColor)
        }
        .padding(16)
        .background(Color(uiColor: .secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
    }

    private var tokenHintText: String {
        if viewModel.isInputLocked {
            return "连接期间已锁定 Token，断开后可修改。"
        }
        if viewModel.tokenInput.isEmpty {
            return "请输入网关控制台分配的 16 位数字 Token。"
        }
        if viewModel.isValidToken {
            return "Token 格式有效，点击下方「连接」接入网关。"
        }
        return "Token 必须为 16 位非零开头的数字。"
    }

    private var tokenHintColor: Color {
        if viewModel.isInputLocked || viewModel.tokenInput.isEmpty {
            return .secondary
        }
        return viewModel.isValidToken ? fastP2PBrandColor : .orange
    }

    private var connectButton: some View {
        let disabled = viewModel.phase == .disconnecting || (!viewModel.isActiveSession && !viewModel.isValidToken)
        let bgColor: Color = {
            switch viewModel.phase {
            case .connected:
                return .red
            case .connecting, .reconnecting:
                return .orange
            case .disconnecting:
                return .secondary
            case .disconnected:
                return fastP2PBrandColor
            }
        }()

        return Button {
            tokenFocused = false
            viewModel.toggleConnection()
        } label: {
            HStack(spacing: 8) {
                Image(systemName: viewModel.isActiveSession ? "stop.fill" : "play.fill")
                    .font(.subheadline.weight(.bold))
                Text(viewModel.isActiveSession ? "断开连接" : "连接")
                    .font(.headline)
            }
            .foregroundColor(.white)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 15)
            .background(bgColor.opacity(disabled ? 0.45 : 1.0))
            .clipShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
        }
        .disabled(disabled)
    }

    private var logCard: some View {
        HStack(spacing: 12) {
            Button {
                showLogSheet = true
            } label: {
                HStack(spacing: 10) {
                    ZStack {
                        RoundedRectangle(cornerRadius: 8, style: .continuous)
                            .fill(Color(uiColor: .tertiarySystemFill))
                            .frame(width: 32, height: 32)
                        Image(systemName: "terminal")
                            .font(.caption.weight(.semibold))
                            .foregroundColor(.secondary)
                    }

                    VStack(alignment: .leading, spacing: 2) {
                        Text("运行日志")
                            .font(.subheadline.weight(.medium))
                            .foregroundColor(.primary)
                        Text(viewModel.logs.last ?? "暂无日志")
                            .font(.caption)
                            .foregroundColor(.secondary)
                            .lineLimit(1)
                    }

                    Spacer(minLength: 0)
                }
            }
            .buttonStyle(.plain)

            Button("导出") {
                if let url = viewModel.makeExportLogURL() {
                    mainExportURL = url
                }
            }
            .font(.caption.weight(.semibold))
            .foregroundColor(fastP2PBrandColor)
            .padding(.horizontal, 12)
            .padding(.vertical, 7)
            .background(fastP2PBrandColor.opacity(0.14))
            .clipShape(RoundedRectangle(cornerRadius: 8, style: .continuous))
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 14)
        .background(Color(uiColor: .secondarySystemGroupedBackground))
        .clipShape(RoundedRectangle(cornerRadius: 18, style: .continuous))
    }
}

private struct LogSheetView: View {
    @ObservedObject var viewModel: VPNViewModel
    @Environment(\.dismiss) private var dismiss
    @State private var sheetExportURL: URL?

    var body: some View {
        NavigationView {
            Group {
                if viewModel.logs.isEmpty {
                    VStack(spacing: 8) {
                        Image(systemName: "doc.text")
                            .font(.largeTitle)
                            .foregroundColor(.secondary)
                        Text("暂无运行日志")
                            .font(.subheadline)
                            .foregroundColor(.secondary)
                    }
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    ScrollView {
                        LazyVStack(alignment: .leading, spacing: 6) {
                            ForEach(Array(viewModel.logs.enumerated()), id: \.offset) { _, line in
                                Text(line)
                                    .font(.system(.caption, design: .monospaced))
                                    .textSelection(.enabled)
                                    .frame(maxWidth: .infinity, alignment: .leading)
                            }
                        }
                        .padding(16)
                    }
                }
            }
            .navigationTitle("运行日志")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .navigationBarLeading) {
                    Button("关闭") {
                        dismiss()
                    }
                }
                ToolbarItemGroup(placement: .navigationBarTrailing) {
                    Button("导出") {
                        if let url = viewModel.makeExportLogURL() {
                            sheetExportURL = url
                        }
                    }
                    .foregroundColor(fastP2PBrandColor)

                    Button("清空") {
                        viewModel.clearLogs()
                    }
                    .foregroundColor(.red)
                    .disabled(viewModel.logs.isEmpty)
                }
            }
        }
        .sheet(isPresented: Binding(
            get: { sheetExportURL != nil },
            set: { if !$0 { sheetExportURL = nil } }
        )) {
            if let url = sheetExportURL {
                LogDocumentExporter(fileURL: url) { exported in
                    sheetExportURL = nil
                    if exported {
                        viewModel.showExportNotice("已导出 fastp2p.log")
                    }
                }
            }
        }
    }
}

private struct LogDocumentExporter: UIViewControllerRepresentable {
    let fileURL: URL
    let onComplete: (Bool) -> Void

    func makeCoordinator() -> Coordinator {
        Coordinator(onComplete: onComplete)
    }

    func makeUIViewController(context: Context) -> UIDocumentPickerViewController {
        let picker = UIDocumentPickerViewController(forExporting: [fileURL], asCopy: true)
        picker.delegate = context.coordinator
        picker.shouldShowFileExtensions = true
        return picker
    }

    func updateUIViewController(_ uiViewController: UIDocumentPickerViewController, context: Context) {}

    final class Coordinator: NSObject, UIDocumentPickerDelegate {
        let onComplete: (Bool) -> Void

        init(onComplete: @escaping (Bool) -> Void) {
            self.onComplete = onComplete
        }

        func documentPicker(_ controller: UIDocumentPickerViewController, didPickDocumentsAt urls: [URL]) {
            onComplete(!urls.isEmpty)
        }

        func documentPickerWasCancelled(_ controller: UIDocumentPickerViewController) {
            onComplete(false)
        }
    }
}
