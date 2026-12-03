// Push guard section of the menu bar app (formerly the CCBlindBar app).
//
// The CLI side (`agent-door guard hook pre-push`, run by git) writes
//   <data>/guard/events.jsonl          one line per checked push
//   <data>/guard/requests/<id>.json    a paused push waiting for an answer
// and this app answers with <id>.answer = {"decision": "push" | "cancel"}.
// It touches <data>/guard/app.alive every second so the hook knows to ask
// here instead of in the terminal. On/off settings live in state.json,
// which both sides read and write.

import AppKit
import SwiftUI

let guardDir = dataDir.appendingPathComponent("guard")
let guardRequests = guardDir.appendingPathComponent("requests")
let guardEvents = guardDir.appendingPathComponent("events.jsonl")
let guardAlive = guardDir.appendingPathComponent("app.alive")
let guardState = guardDir.appendingPathComponent("state.json")

func mtime(_ url: URL) -> Date? {
    (try? FileManager.default.attributesOfItem(atPath: url.path))?[.modificationDate] as? Date
}

func writeAtomically(_ data: Data, to url: URL) throws {
    try FileManager.default.createDirectory(
        at: url.deletingLastPathComponent(), withIntermediateDirectories: true)
    try data.write(to: url, options: .atomic)
}

/// Same as the CLI's canonicalize(): resolves symlinks, keeps /private/tmp.
func normalizedPath(_ path: String) -> String {
    guard let c = realpath(path, nil) else { return path }
    defer { free(c) }
    return String(cString: c)
}

// MARK: - Model

/// One finding, as printed by `agent-door guard scan --json` (same shape as ccblind's).
struct GuardFinding: Codable, Hashable, Identifiable {
    var rule_id: String
    var confidence: String
    var severity: String
    var `where`: String
    var field: String
    var matched: String

    var id: String { "\(rule_id)|\(`where`)|\(matched)" }
}

struct PushEvent: Codable, Identifiable {
    var repo: String
    var remote: String?
    var url: String?
    var branch: String?
    var time: String
    var findings: [GuardFinding]
    var decision: String
    var via: String?

    var id: String { "\(time)|\(repo)|\(branch ?? "")|\(decision)" }
    var repoName: String { (repo as NSString).lastPathComponent }
    var date: Date? { ISO8601DateFormatter().date(from: time) }

    var symbol: String {
        switch decision {
        case "clean": return "checkmark.circle"
        case "info": return "info.circle"
        case "push": return "exclamationmark.triangle"
        default: return "xmark.octagon"  // cancel, timeout, blocked
        }
    }

    var outcome: String {
        switch decision {
        case "clean": return t("clean", "問題なし")
        case "info": return t("pushed (info only)", "送った（参考のみ）")
        case "push": return t("pushed anyway", "そのまま送った")
        case "cancel": return t("cancelled", "取り消した")
        case "timeout": return t("cancelled (no answer)", "取り消した（返事なし）")
        case "blocked": return t("stopped", "止めた")
        default: return decision
        }
    }
}

struct PushRequest: Codable, Identifiable {
    var id: String
    var repo: String
    var remote: String?
    var url: String?
    var branch: String?
    var time: String?
    var expires: Double
    var findings: [GuardFinding]

    var repoName: String { (repo as NSString).lastPathComponent }
}

@MainActor
final class GuardStore: ObservableObject {
    @Published private(set) var events: [PushEvent] = []  // newest first
    @Published private(set) var requests: [PushRequest] = []
    @Published private(set) var state: [String: Any] = [:]
    @Published private(set) var scanning: String?

    let panels = GuardPanels()
    private var timer: Timer?
    private var eventsMtime: Date?
    private var stateMtime: Date?
    private var scannedRepos: [String] {
        get { UserDefaults.standard.stringArray(forKey: "guardScannedRepos") ?? [] }
        set { UserDefaults.standard.set(Array(newValue.prefix(10)), forKey: "guardScannedRepos") }
    }

    init() {
        tick()
        let t = Timer(timeInterval: 1, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
        RunLoop.main.add(t, forMode: .common)
        timer = t
    }

    func tick() {
        touchAlive()
        loadState()
        loadEvents()
        loadRequests()
    }

    private func touchAlive() {
        let fm = FileManager.default
        try? fm.createDirectory(at: guardDir, withIntermediateDirectories: true)
        if fm.fileExists(atPath: guardAlive.path) {
            try? fm.setAttributes([.modificationDate: Date()], ofItemAtPath: guardAlive.path)
        } else {
            fm.createFile(atPath: guardAlive.path, contents: Data())
        }
    }

    private func loadState() {
        let m = mtime(guardState)
        guard m != stateMtime else { return }
        stateMtime = m
        if let data = try? Data(contentsOf: guardState),
            let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any]
        {
            state = obj
        } else {
            state = [:]
        }
    }

    private func loadEvents() {
        let m = mtime(guardEvents)
        guard m != eventsMtime else { return }
        eventsMtime = m
        guard let text = try? String(contentsOf: guardEvents, encoding: .utf8) else {
            events = []
            return
        }
        let dec = JSONDecoder()
        events = text.split(separator: "\n").suffix(20).reversed().compactMap {
            try? dec.decode(PushEvent.self, from: Data($0.utf8))
        }
    }

    private func loadRequests() {
        let fm = FileManager.default
        let now = Date().timeIntervalSince1970
        let files = (try? fm.contentsOfDirectory(at: guardRequests, includingPropertiesForKeys: nil)) ?? []
        var open: [PushRequest] = []
        for url in files where url.pathExtension == "answer" {
            let req = url.deletingPathExtension().appendingPathExtension("json")
            if !fm.fileExists(atPath: req.path), let m = mtime(url), m.timeIntervalSinceNow < -60 {
                try? fm.removeItem(at: url)  // the hook stopped waiting before the answer arrived
            }
        }
        for url in files where url.pathExtension == "json" {
            guard let data = try? Data(contentsOf: url),
                let req = try? JSONDecoder().decode(PushRequest.self, from: data)
            else { continue }
            if req.expires < now - 60 {
                try? fm.removeItem(at: url)  // left behind by a killed hook
                continue
            }
            let answered = fm.fileExists(
                atPath: url.deletingPathExtension().appendingPathExtension("answer").path)
            if req.expires > now && !answered { open.append(req) }
        }
        let sorted = open.sorted { $0.expires < $1.expires }
        if sorted.map(\.id) != requests.map(\.id) { requests = sorted }
        panels.sync(requests: requests, store: self)
    }

    // MARK: what the menu shows

    var watchingAll: Bool { !(state["disabled"] as? Bool ?? false) }

    var disabledRepos: Set<String> {
        Set((state["disabled_repos"] as? [String] ?? []).map(normalizedPath))
    }

    func isWatched(_ repo: String) -> Bool { !disabledRepos.contains(normalizedPath(repo)) }

    /// Repositories seen in pushes or scanned by hand, newest first.
    var recentRepos: [String] {
        var seen = Set<String>()
        var out: [String] = []
        for r in events.map(\.repo) + scannedRepos + Array(disabledRepos) where seen.insert(r).inserted {
            out.append(r)
        }
        return Array(out.prefix(12))
    }

    var lastPushHadWarning: Bool {
        events.first?.findings.contains { $0.severity == "warn" } ?? false
    }

    // MARK: actions

    func answer(_ req: PushRequest, _ decision: String) {
        let url = guardRequests.appendingPathComponent("\(req.id).answer")
        if let data = try? JSONSerialization.data(withJSONObject: ["decision": decision]) {
            try? writeAtomically(data, to: url)
        }
        loadRequests()
    }

    private func saveState(_ change: (inout [String: Any]) -> Void) {
        var s = state
        change(&s)
        if let data = try? JSONSerialization.data(withJSONObject: s, options: [.prettyPrinted, .sortedKeys]) {
            try? writeAtomically(data, to: guardState)
        }
        stateMtime = nil
        loadState()
    }

    func setWatchingAll(_ on: Bool) { saveState { $0["disabled"] = !on } }

    func setWatched(_ repo: String, _ on: Bool) {
        let r = normalizedPath(repo)
        saveState { s in
            var list = (s["disabled_repos"] as? [String] ?? []).filter { normalizedPath($0) != r }
            if !on { list.append(r) }
            s["disabled_repos"] = list
        }
    }

    func openInFinder(_ repo: String) { NSWorkspace.shared.open(URL(fileURLWithPath: repo)) }

    func ignore(_ ruleID: String, in repo: String) {
        runDoor(["guard", "ignore", ruleID], in: repo) { ok, out in
            if !ok { Self.showError(t("Could not ignore \(ruleID)", "\(ruleID) を除外できませんでした"), out) }
        }
    }

    func chooseAndScan() {
        let panel = NSOpenPanel()
        panel.canChooseDirectories = true
        panel.canChooseFiles = false
        panel.prompt = t("Scan", "調べる")
        panel.message = t(
            "Choose a git repository to check its unpushed commits for AI signatures",
            "まだ送っていないコミットに AI の署名が無いか調べる git リポジトリを選んでください")
        NSApp.activate(ignoringOtherApps: true)
        if panel.runModal() == .OK, let url = panel.url { scan(url.path) }
    }

    func scan(_ repo: String) {
        scannedRepos = [repo] + scannedRepos.filter { $0 != repo }
        scanning = repo
        runDoor(["guard", "scan", "--json"], in: repo) { [weak self] ok, out in
            guard let self else { return }
            self.scanning = nil
            if !ok {
                Self.showError(t("Could not scan \((repo as NSString).lastPathComponent)", "調べられませんでした"), out)
                return
            }
            let findings = (try? JSONDecoder().decode([GuardFinding].self, from: Data(out.utf8))) ?? []
            self.panels.showScan(repo: repo, findings: findings, store: self)
        }
    }

    private func runDoor(_ args: [String], in repo: String, completion: @escaping @MainActor (Bool, String) -> Void) {
        guard let bin = doorPath() else {
            completion(false, t("agent-door CLI not found.", "agent-door のコマンドが見つかりません。"))
            return
        }
        DispatchQueue.global().async {
            let p = Process()
            p.executableURL = URL(fileURLWithPath: bin)
            p.arguments = args
            p.currentDirectoryURL = URL(fileURLWithPath: repo)
            var env = ProcessInfo.processInfo.environment
            env["PATH"] = "/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:" + (env["PATH"] ?? "")
            p.environment = env
            let out = Pipe()
            let err = Pipe()
            p.standardOutput = out
            p.standardError = err
            var ok = false
            var text = ""
            do {
                try p.run()
                let o = out.fileHandleForReading.readDataToEndOfFile()
                let e = err.fileHandleForReading.readDataToEndOfFile()
                p.waitUntilExit()
                ok = p.terminationStatus == 0
                let stdout = String(decoding: o, as: UTF8.self)
                let stderr = String(decoding: e, as: UTF8.self)
                text = ok ? stdout : (stderr.isEmpty ? stdout : stderr)
            } catch {
                text = error.localizedDescription
            }
            let (r, s) = (ok, text)
            DispatchQueue.main.async { MainActor.assumeIsolated { completion(r, s) } }
        }
    }

    static func showError(_ title: String, _ message: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = message
        NSApp.activate(ignoringOtherApps: true)
        alert.runModal()
    }
}

// MARK: - Menu section

struct PushGuardSection: View {
    @ObservedObject var store: GuardStore

    static let fmt: DateFormatter = {
        let f = DateFormatter()
        f.dateFormat = "M/d HH:mm"
        return f
    }()

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Text(t("Push guard", "push の見張り")).font(.subheadline).foregroundStyle(.secondary)
                Spacer()
                Toggle(
                    t("Every push", "すべての push"),
                    isOn: Binding(get: { store.watchingAll }, set: { store.setWatchingAll($0) })
                )
                .toggleStyle(.switch).controlSize(.mini).font(.system(size: 11))
            }
            if !store.requests.isEmpty {
                Button(t("Answer \(store.requests.count) paused push(es)…", "止めている push に答える（\(store.requests.count) 件）…")) {
                    store.panels.showAll()
                }
            }
            if store.events.isEmpty {
                Text(t("No pushes checked yet. Turn it on: agent-door guard install --global",
                       "まだ push はありません。始めるには: agent-door guard install --global"))
                    .font(.system(size: 11)).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            ForEach(store.events.prefix(5)) { e in
                PushRow(event: e, store: store)
            }
            HStack {
                Menu(t("Repositories", "リポジトリ")) {
                    if store.recentRepos.isEmpty {
                        Text(t("Repositories appear here after a push", "push のあとに並びます"))
                    }
                    ForEach(store.recentRepos, id: \.self) { repo in
                        Toggle(
                            (repo as NSString).lastPathComponent,
                            isOn: Binding(get: { store.isWatched(repo) }, set: { store.setWatched(repo, $0) }))
                    }
                }
                .disabled(!store.watchingAll)
                Menu(store.scanning == nil ? t("Scan now", "今すぐ調べる") : t("Scanning…", "調べています…")) {
                    Button(t("Choose folder…", "フォルダを選ぶ…")) { store.chooseAndScan() }
                    if !store.recentRepos.isEmpty { Divider() }
                    ForEach(store.recentRepos, id: \.self) { repo in
                        Button((repo as NSString).lastPathComponent) { store.scan(repo) }
                    }
                }
                .disabled(store.scanning != nil)
            }
            .font(.system(size: 12))
            .fixedSize()
        }
    }
}

struct PushRow: View {
    let event: PushEvent
    let store: GuardStore

    var body: some View {
        Menu {
            Text(event.outcome + (event.remote.map { " · \($0)" } ?? ""))
            Button(t("Open in Finder", "Finder で開く")) { store.openInFinder(event.repo) }
            if !event.findings.isEmpty { Divider() }
            ForEach(event.findings) { f in
                Menu("\(f.rule_id)  \(f.matched)") {
                    Text("\(f.where) · \(f.field) · \(f.confidence)")
                    Button(t("Ignore this rule in this repo", "このリポジトリではこの規則を除外")) {
                        store.ignore(f.rule_id, in: event.repo)
                    }
                }
            }
        } label: {
            HStack(spacing: 6) {
                Image(systemName: event.symbol)
                Text(event.date.map { PushGuardSection.fmt.string(from: $0) } ?? "").monospacedDigit()
                    .foregroundStyle(.secondary)
                Text(event.repoName + ((event.branch?.isEmpty ?? true) ? "" : " / \(event.branch!)")).lineLimit(1)
                Spacer()
                Text(event.findings.isEmpty ? event.outcome : "\(event.findings.count) · \(event.outcome)")
                    .foregroundStyle(.secondary).lineLimit(1)
            }
            .font(.system(size: 12))
        }
        .menuStyle(.borderlessButton)
        .menuIndicator(.hidden)
    }
}

// MARK: - Floating panels

/// One small floating panel per paused push (plus scan results), stacked in the
/// top-right corner. They float above other windows but don't steal focus.
@MainActor
final class GuardPanels {
    private var requestPanels: [String: NSPanel] = [:]
    private var scanPanel: NSPanel?

    func sync(requests: [PushRequest], store: GuardStore) {
        let ids = Set(requests.map(\.id))
        for (id, panel) in requestPanels where !ids.contains(id) {
            (panel as? ClosingPanel)?.onClose = nil
            panel.close()  // answered here, or the hook gave up / was stopped
            requestPanels[id] = nil
        }
        var added = false
        for req in requests where requestPanels[req.id] == nil {
            let view = RequestView(request: req) { [weak store] d in store?.answer(req, d) }
            requestPanels[req.id] = makePanel(title: "agent-door", content: view) { [weak store] in
                store?.answer(req, "cancel")
            }
            added = true
        }
        if added {
            NSSound(named: "Funk")?.play()
            layout()
        }
    }

    func showAll() {
        for p in requestPanels.values { p.orderFrontRegardless() }
    }

    func showScan(repo: String, findings: [GuardFinding], store: GuardStore) {
        scanPanel?.close()
        var panel: NSPanel?
        let view = ScanView(
            repo: repo, findings: findings,
            onIgnore: { [weak store] rule in store?.ignore(rule, in: repo) },
            onClose: { panel?.close() })
        panel = makePanel(title: t("agent-door scan", "agent-door の確認"), content: view, onClose: nil)
        scanPanel = panel
        layout()
    }

    private func makePanel<V: View>(title: String, content: V, onClose: (() -> Void)?) -> NSPanel {
        let panel = ClosingPanel(
            contentRect: NSRect(x: 0, y: 0, width: 380, height: 200),
            styleMask: [.titled, .closable, .nonactivatingPanel, .utilityWindow],
            backing: .buffered, defer: false)
        panel.title = title
        panel.level = .floating
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary]
        panel.onClose = onClose
        let host = NSHostingView(rootView: content.frame(width: 380).fixedSize(horizontal: false, vertical: true))
        panel.contentView = host
        panel.setContentSize(host.fittingSize)
        panel.orderFrontRegardless()
        return panel
    }

    private func layout() {
        guard let screen = NSScreen.main?.visibleFrame else { return }
        var top = screen.maxY - 12
        let panels = requestPanels.values.sorted { $0.title < $1.title } + [scanPanel].compactMap { $0 }
        for p in panels where p.isVisible {
            let size = p.frame.size
            p.setFrameOrigin(NSPoint(x: screen.maxX - size.width - 12, y: top - size.height))
            top -= size.height + 8
        }
    }
}

/// A panel whose close button counts as "Cancel".
final class ClosingPanel: NSPanel {
    var onClose: (() -> Void)?
    override func close() {
        let cb = onClose
        onClose = nil
        super.close()
        cb?()
    }
}

struct RequestView: View {
    let request: PushRequest
    let answer: (String) -> Void

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(alignment: .firstTextBaseline) {
                Image(systemName: "exclamationmark.shield").foregroundStyle(.orange)
                VStack(alignment: .leading, spacing: 2) {
                    Text(t("AI signatures in this push", "この push に AI の署名があります")).font(.headline)
                    Text(
                        "\(request.repoName) → \(request.remote ?? "remote")"
                            + (request.branch.map { $0.isEmpty ? "" : " / \($0)" } ?? "")
                    )
                    .font(.subheadline).foregroundStyle(.secondary)
                }
            }
            FindingList(findings: request.findings)
            HStack {
                TimelineView(.periodic(from: .now, by: 1)) { ctx in
                    let left = max(0, Int(request.expires - ctx.date.timeIntervalSince1970))
                    Text(t("Cancels in \(left) s", "あと \(left) 秒で取り消し"))
                        .font(.caption).foregroundStyle(.secondary).monospacedDigit()
                }
                Spacer()
                Button(t("Cancel", "取り消す")) { answer("cancel") }.keyboardShortcut(.cancelAction)
                Button(t("Push anyway", "そのまま送る")) { answer("push") }
            }
        }
        .padding(14)
    }
}

struct ScanView: View {
    let repo: String
    let findings: [GuardFinding]
    let onIgnore: (String) -> Void
    let onClose: () -> Void
    @State private var ignored: Set<String> = []

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            Text((repo as NSString).lastPathComponent).font(.headline)
            if findings.isEmpty {
                Label(t("No AI signatures in unpushed commits", "まだ送っていないコミットに AI の署名はありません"),
                      systemImage: "checkmark.circle")
            } else {
                ForEach(findings) { f in
                    HStack {
                        FindingRow(finding: f)
                        Spacer()
                        Button(ignored.contains(f.rule_id) ? t("Ignored", "除外した") : t("Ignore here", "ここでは除外")) {
                            ignored.insert(f.rule_id)
                            onIgnore(f.rule_id)
                        }
                        .disabled(ignored.contains(f.rule_id))
                        .help(t("Add \(f.rule_id) to .agent-door.toml in this repository",
                                "このリポジトリの .agent-door.toml に \(f.rule_id) を足します"))
                    }
                }
            }
            HStack {
                Spacer()
                Button(t("Close", "閉じる"), action: onClose).keyboardShortcut(.cancelAction)
            }
        }
        .padding(14)
    }
}

struct FindingList: View {
    let findings: [GuardFinding]
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            ForEach(findings.prefix(8)) { FindingRow(finding: $0) }
            if findings.count > 8 {
                Text(t("and \(findings.count - 8) more", "ほか \(findings.count - 8) 件"))
                    .font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

struct FindingRow: View {
    let finding: GuardFinding
    var body: some View {
        VStack(alignment: .leading, spacing: 1) {
            Text("\(finding.where)  \(finding.rule_id)").font(.system(.caption, design: .monospaced))
            Text(finding.matched).font(.caption).foregroundStyle(.secondary).lineLimit(1).truncationMode(.tail)
        }
    }
}
