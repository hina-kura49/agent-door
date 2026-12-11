// Agent Door menu bar app: start/stop the proxy in ask mode, and see what it
// found without opening a terminal.
//
// It reads the same audit log the CLI writes
// (~/Library/Application Support/agent-door/audit.jsonl) and runs
// `agent-door serve --ask --notify` as a child process. Dialogs for held
// traffic are shown by the agent-door process itself. The push guard section
// and its approval panels are in PushGuard.swift.

import AppKit
import SwiftUI

// MARK: - Texts

/// AGENT_DOOR_LANG=en|ja overrides the macOS language (the CLI's dialogs read it too).
let isJapanese: Bool = {
    if let l = ProcessInfo.processInfo.environment["AGENT_DOOR_LANG"], !l.isEmpty { return l.hasPrefix("ja") }
    return (Locale.preferredLanguages.first ?? "").hasPrefix("ja")
}()

/// `--guide-snapshot <dir>`: render the setup guide to PNG and quit.
let snapshotDir: String? = {
    let a = CommandLine.arguments
    guard let i = a.firstIndex(of: "--guide-snapshot"), i + 1 < a.count else { return nil }
    return a[i + 1]
}()

func t(_ en: String, _ ja: String) -> String { isJapanese ? ja : en }

let detectorNames: [String: (String, String)] = [
    "secret.aws_access_key_id": ("AWS access key", "AWS のアクセスキー"),
    "secret.aws_secret_access_key": ("AWS secret key", "AWS の秘密鍵"),
    "secret.github_token": ("GitHub token", "GitHub のトークン"),
    "secret.openai_api_key": ("OpenAI API key", "OpenAI の API キー"),
    "secret.anthropic_api_key": ("Anthropic API key", "Anthropic の API キー"),
    "secret.private_key": ("private key", "秘密鍵"),
    "secret.jwt": ("JWT", "JWT"),
    "secret.env_assignment": (".env secret", ".env の秘密の値"),
    "secret.high_entropy": ("random-looking secret", "秘密らしき値"),
    "pii.email": ("e-mail", "メールアドレス"),
    "pii.phone": ("phone number", "電話番号"),
    "pii.credit_card": ("card number", "カード番号"),
    "pii.my_number": ("My Number", "マイナンバー"),
    "egress.new_destination": ("new destination", "初めての送り先"),
    "injection.prompt": ("prompt injection", "プロンプトインジェクション"),
    "mcp.tool_poisoning": ("poisoned tool", "仕込みのあるツール"),
    "mcp.tools_changed": ("tools changed", "ツールの定義が変化"),
    "proxy.tls_intercept_failed": ("not inspected (TLS)", "中身を見られなかった"),
]

func detectorName(_ d: String) -> String {
    guard let n = detectorNames[d] else { return d }
    return isJapanese ? n.1 : n.0
}

// MARK: - Paths

let dataDir = FileManager.default.homeDirectoryForCurrentUser
    .appendingPathComponent("Library/Application Support/agent-door")
let auditURL = dataDir.appendingPathComponent("audit.jsonl")
let rulesURL = dataDir.appendingPathComponent("allow.txt")

/// The agent-door CLI: bundled copy first, then the usual install locations.
func doorPath() -> String? {
    var candidates: [String] = []
    if let res = Bundle.main.resourcePath { candidates.append(res + "/agent-door") }
    candidates += [
        "/opt/homebrew/bin/agent-door",
        "/usr/local/bin/agent-door",
        FileManager.default.homeDirectoryForCurrentUser.path + "/.cargo/bin/agent-door",
    ]
    return candidates.first { FileManager.default.isExecutableFile(atPath: $0) }
}

// MARK: - Model

struct Item: Identifiable {
    let id: Int
    let time: Date
    let kind: String  // finding | decision
    let severity: String
    let allowed: Bool?
    let inbound: Bool
    let host: String
    let what: String
    let who: String
}

@MainActor
final class Store: ObservableObject {
    @Published var items: [Item] = []
    @Published var highLastHour = 0
    @Published var blockedToday = 0
    @Published var running = false
    @Published var mode = ""
    @Published var error: String?
    /// Snapshots set `running` and `mode` by hand.
    var frozen = false

    private var proc: Process?
    private var timer: Timer?
    private var lastSize: UInt64 = 0

    /// Protection stays on across launches unless the user turned it off.
    private var wantsWatching: Bool {
        get { UserDefaults.standard.object(forKey: "watching") as? Bool ?? true }
        set { UserDefaults.standard.set(newValue, forKey: "watching") }
    }

    init() {
        AppDelegate.store = self
        if let dir = snapshotDir {
            DispatchQueue.main.async {
                Guide.snapshot(to: dir, store: self)
                Checkup.snapshot(to: dir)
                NSApp.terminate(nil)
            }
            return
        }
        refresh()
        if wantsWatching {
            // Start only if nothing (e.g. `brew services`) already listens on 8877.
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) {
                if !self.running { self.start() }
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 2.5) { Guide.showOnFirstLaunch(store: self) }
        timer = Timer.scheduledTimer(withTimeInterval: 2, repeats: true) { [weak self] _ in
            Task { @MainActor in self?.refresh() }
        }
    }

    func refresh() {
        checkProxy()
        let size = (try? FileManager.default.attributesOfItem(atPath: auditURL.path)[.size] as? UInt64) ?? 0
        if size == lastSize { return }
        lastSize = size
        guard let h = try? FileHandle(forReadingFrom: auditURL) else { return }
        defer { try? h.close() }
        let window: UInt64 = 512 * 1024
        try? h.seek(toOffset: size > window ? size - window : 0)
        let data = (try? h.readToEnd()) ?? Data()
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        var out: [Item] = []
        for (i, line) in String(decoding: data, as: UTF8.self).split(separator: "\n").enumerated() {
            guard let obj = try? JSONSerialization.jsonObject(with: Data(line.utf8)) as? [String: Any],
                  let ev = obj["event"] as? String, ev == "finding" || ev == "decision",
                  let ts = obj["ts"] as? String, let date = iso.date(from: ts)
            else { continue }
            var dets: [String] = []
            if ev == "finding" {
                dets = ((obj["findings"] as? [[String: Any]]) ?? []).compactMap { $0["detector"] as? String }
            } else {
                dets = (obj["detectors"] as? [String]) ?? []
            }
            let proc = obj["process"] as? [String: Any]
            let chain = (proc?["chain"] as? [[String: Any]]) ?? []
            let who = (proc?["agent"] as? String) ?? (chain.first?["name"] as? String) ?? "?"
            out.append(Item(
                id: i, time: date, kind: ev,
                severity: (obj["severity"] as? String) ?? "",
                allowed: obj["allowed"] as? Bool,
                inbound: (obj["direction"] as? String) == "inbound",
                host: (obj["host"] as? String) ?? "?",
                what: dets.map(detectorName).joined(separator: ", "),
                who: who))
        }
        let hourAgo = Date().addingTimeInterval(-3600)
        let startOfDay = Calendar.current.startOfDay(for: Date())
        highLastHour = out.filter { $0.kind == "finding" && $0.severity == "high" && $0.time > hourAgo }.count
        blockedToday = out.filter { $0.kind == "decision" && $0.allowed == false && $0.time > startOfDay }.count
        // Hide low-severity noise from the menu; the CLI shows everything.
        items = Array(out.filter { $0.kind == "decision" || $0.severity == "high" || $0.severity == "medium" }.suffix(12).reversed())
    }

    /// Ask the proxy on 8877 whether it is up, and in which mode.
    func checkProxy() {
        if frozen { return }
        var req = URLRequest(url: URL(string: "http://127.0.0.1:8877/")!)
        req.timeoutInterval = 1
        let cfg = URLSessionConfiguration.ephemeral
        cfg.connectionProxyDictionary = [:]
        URLSession(configuration: cfg).dataTask(with: req) { data, _, _ in
            let body = data.map { String(decoding: $0, as: UTF8.self) } ?? ""
            Task { @MainActor in
                self.running = body.contains("agent-door is running") || body.contains("bansho is running")
                self.mode = body.contains("mode=ask") ? "ask" : (self.running ? "detect" : "")
            }
        }.resume()
    }

    func start() {
        error = nil
        guard let bin = doorPath() else {
            error = t("agent-door CLI not found. Install it with `brew install agent-door` or `cargo install`.",
                      "agent-door のコマンドが見つかりません。`brew install agent-door` か `cargo install` で入れてください。")
            return
        }
        let p = Process()
        p.executableURL = URL(fileURLWithPath: bin)
        p.arguments = ["serve", "--ask", "--notify"]
        // The child exits on its own if this app dies without stopping it
        // (SIGTERM, crash). Older CLIs ignore the variable.
        var env = ProcessInfo.processInfo.environment
        env["AGENT_DOOR_EXIT_WITH_PARENT"] = "1"
        p.environment = env
        wantsWatching = true
        p.standardOutput = FileHandle.nullDevice
        p.standardError = FileHandle.nullDevice
        do {
            try p.run()
            proc = p
        } catch {
            self.error = error.localizedDescription
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 1) { self.checkProxy() }
    }

    /// `remember`: keep protection off on the next launch (the user turned it
    /// off). Quitting the app stops the proxy but keeps the preference.
    func stop(remember: Bool = true) {
        if remember { wantsWatching = false }
        proc?.terminate()
        proc = nil
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.5) { self.checkProxy() }
    }

    var ownsProxy: Bool { proc?.isRunning == true }

    func openTail() { inTerminal("tail -f") }

    private func inTerminal(_ args: String) {
        guard let bin = doorPath() else { return }
        let script = """
        on run argv
        tell application "Terminal"
        activate
        do script (quoted form of item 1 of argv) & " " & item 2 of argv
        end tell
        end run
        """
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/usr/bin/osascript")
        p.arguments = ["-e", script, bin, args]
        try? p.run()
    }

    func openRules() {
        if !FileManager.default.fileExists(atPath: rulesURL.path) {
            try? FileManager.default.createDirectory(at: dataDir, withIntermediateDirectories: true)
            try? "# \(t("Always-allow rules (one per line). Delete a line to remove it.", "「いつも通す」の一覧（1 行に 1 つ）。行を消すと取り消せます。"))\n"
                .write(to: rulesURL, atomically: true, encoding: .utf8)
        }
        NSWorkspace.shared.open(rulesURL)
    }

    func openFolder() { NSWorkspace.shared.open(dataDir) }
}

// MARK: - Views

struct ItemRow: View {
    let item: Item
    static let fmt: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "HH:mm"
        return f
    }()

    var body: some View {
        HStack(alignment: .top, spacing: 6) {
            Text(Self.fmt.string(from: item.time)).monospacedDigit().foregroundStyle(.secondary)
            badge
            VStack(alignment: .leading, spacing: 1) {
                Text("\(item.who) \(item.inbound ? "←" : "→") \(item.host)").lineLimit(1)
                Text(item.what).foregroundStyle(.secondary).lineLimit(1)
            }
        }
        .font(.system(size: 12))
    }

    @ViewBuilder var badge: some View {
        if item.kind == "decision" {
            Text(item.allowed == true ? t("ALLOWED", "通した") : t("BLOCKED", "止めた"))
                .font(.system(size: 10, weight: .bold))
                .padding(.horizontal, 4).padding(.vertical, 1)
                .background(item.allowed == true ? Color.green.opacity(0.25) : Color.red.opacity(0.3))
                .clipShape(RoundedRectangle(cornerRadius: 3))
        } else {
            Text(item.severity.uppercased())
                .font(.system(size: 10, weight: .bold))
                .foregroundStyle(item.severity == "high" ? Color.red : Color.orange)
        }
    }
}

struct MenuView: View {
    @ObservedObject var store: Store
    @ObservedObject var guardStore: GuardStore
    @ObservedObject var guide = Guide.model

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack {
                Circle().fill(store.running ? Color.green : Color.gray).frame(width: 8, height: 8)
                Text(status).font(.headline)
                Spacer()
                if store.running {
                    if store.ownsProxy {
                        Button(t("Stop", "止める")) { store.stop() }
                    }
                } else {
                    Button(t("Start (ask mode)", "見張りを始める")) { store.start() }
                        .keyboardShortcut(.defaultAction)
                }
            }
            if let e = store.error {
                Text(e).font(.caption).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true)
            }
            if guide.connected {
                Label(t("Claude Code started in Terminal goes through AgentDoor.", "ターミナルで始めた Claude Code を見張ります。"),
                      systemImage: "checkmark.circle.fill")
                    .font(.system(size: 12)).foregroundStyle(.secondary)
            } else {
                Button(t("Connect Claude Code…", "Claude Code とつなぐ…")) {
                    guide.page = 3
                    Guide.show(store: store)
                }
                .font(.system(size: 12))
            }
            HStack(spacing: 16) {
                Label("\(store.highLastHour)", systemImage: "exclamationmark.triangle")
                    .help(t("High-severity findings in the last hour", "直近 1 時間の重大な検出"))
                Label("\(store.blockedToday)", systemImage: "hand.raised")
                    .help(t("Blocked today", "今日止めた数"))
            }
            .font(.system(size: 12))
            Divider()
            Text(t("Recent", "最近の出来事")).font(.subheadline).foregroundStyle(.secondary)
            if store.items.isEmpty {
                Text(t("Nothing yet.", "まだありません。")).font(.system(size: 12)).foregroundStyle(.secondary)
            } else {
                ForEach(store.items) { ItemRow(item: $0) }
            }
            Divider()
            PushGuardSection(store: guardStore)
            Divider()
            Button(t("Check-up…", "点検する…")) { Checkup.show() }
                .help(t("Reads your AI tools' settings and shows what to fix", "AI の道具の設定を読み、直すことを見せます"))
            Button(t("Setup guide…", "使い方ガイド…")) {
                guide.page = 0
                Guide.show(store: store)
            }
            HStack {
                Button(t("Log in Terminal", "ターミナルで記録")) { store.openTail() }
                Button(t("Allow rules", "許可の一覧")) { store.openRules() }
                Button(t("Folder", "フォルダ")) { store.openFolder() }
                Spacer()
                Button(t("Quit", "終了")) {
                    store.stop(remember: false)
                    NSApp.terminate(nil)
                }
            }
            .font(.system(size: 12))
        }
        .padding(12)
        .frame(width: 400)
        .onAppear { guide.refresh() }
    }

    var status: String {
        switch store.mode {
        case "ask": return t("Watching (ask mode)", "見張り中（尋ねるモード）")
        case "detect": return t("Watching (detect only)", "見張り中（記録のみ）")
        default: return t("Not running", "止まっています")
        }
    }
}

/// Stops the proxy child however the app quits (menu, AppleScript `quit`,
/// logout). Signals are covered by the child watching its parent.
final class AppDelegate: NSObject, NSApplicationDelegate {
    @MainActor static weak var store: Store?

    func applicationWillTerminate(_ notification: Notification) {
        MainActor.assumeIsolated { AppDelegate.store?.stop(remember: false) }
    }
}

@main
struct AgentDoorApp: App {
    @NSApplicationDelegateAdaptor(AppDelegate.self) private var delegate
    @StateObject private var store = Store()
    @StateObject private var guardStore = GuardStore()

    var body: some Scene {
        MenuBarExtra {
            MenuView(store: store, guardStore: guardStore)
        } label: {
            if !guardStore.requests.isEmpty {
                Image(systemName: "exclamationmark.shield.fill")
            } else if store.highLastHour == 0 && store.running, let gate = gateImage {
                Image(nsImage: gate)
            } else {
                Image(systemName: icon)
            }
        }
        .menuBarExtraStyle(.window)
    }

    /// The gate (template image, follows light/dark menu bar) while watching.
    var gateImage: NSImage? {
        guard let img = Bundle.main.image(forResource: "menubar") else { return nil }
        img.isTemplate = true
        return img
    }

    /// Fallbacks: a warning after a high-severity finding, a slashed shield
    /// when protection is off.
    var icon: String {
        if store.highLastHour > 0 { return "exclamationmark.shield.fill" }
        return store.running ? "shield.lefthalf.filled" : "shield.slash"
    }
}
