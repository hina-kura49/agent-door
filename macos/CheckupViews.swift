// The check-up inside the app: runs `agent-door scan --json` (reads files
// only) and shows a big safety score and the list of things to fix, each in
// plain words. Findings the CLI can fix safely (`target` in the JSON) get a
// Fix button (`agent-door fix`, which saves a copy of the file first and
// changes only that one value) and then an Undo button. The others say how to
// fix them by hand. The technical part sits under "Details (for developers)".

import AppKit
import SwiftUI

struct CheckItem: Identifiable {
    let id: Int
    let kind: String
    let severity: String
    let agent: String
    let place: String
    let what: String
    let fix: String
    let file: String?
    let pointer: String?
    var state: State = .open

    enum State { case open, fixed, failed }
}

@MainActor
final class CheckupModel: ObservableObject {
    @Published var score: Int?
    @Published var items: [CheckItem] = []
    @Published var running = false
    @Published var busy = false
    @Published var message: String?
    @Published var fixedCount = 0
    var frozen = false

    func run() {
        guard !frozen, let bin = doorPath() else { return }
        running = true
        DispatchQueue.global().async {
            let v = runDoor(bin, ["scan", "--json", "--dir", NSHomeDirectory()])
            DispatchQueue.main.async {
                self.running = false
                guard let v else {
                    self.message = t("The check-up could not run.", "点検を始められませんでした。")
                    return
                }
                self.load(v)
            }
        }
    }

    func load(_ v: [String: Any]) {
        score = v["score"] as? Int
        let raw = (v["items"] as? [[String: Any]]) ?? []
        // Keep fixed items on the list (with Undo) until the window closes.
        let kept = items.filter { $0.state == .fixed }
        var out: [CheckItem] = kept
        for (i, it) in raw.enumerated() {
            let target = it["target"] as? [String: Any]
            out.append(CheckItem(
                id: 1000 + i + kept.count * 10000,
                kind: it["id"] as? String ?? "",
                severity: it["severity"] as? String ?? "",
                agent: it["agent"] as? String ?? "",
                place: it["place"] as? String ?? "",
                what: it["what"] as? String ?? "",
                fix: it["fix"] as? String ?? "",
                file: target?["file"] as? String,
                pointer: target?["pointer"] as? String))
        }
        items = out
    }

    var openCount: Int { items.filter { $0.state != .fixed }.count }

    func fix(_ item: CheckItem, undo: Bool = false) {
        guard let bin = doorPath(), let file = item.file, let pointer = item.pointer else { return }
        busy = true
        message = nil
        DispatchQueue.global().async {
            var args = ["fix", "--file", file, "--pointer", pointer]
            if undo { args.append("--undo") }
            let v = runDoor(bin, args)
            DispatchQueue.main.async {
                self.busy = false
                let ok = v?["ok"] as? Bool ?? false
                if let i = self.items.firstIndex(where: { $0.id == item.id }) {
                    if ok {
                        self.items[i].state = undo ? .open : .fixed
                    } else {
                        self.items[i].state = .failed
                    }
                }
                if !ok {
                    self.message = (v?["error"] as? String) == "invalid"
                        ? t("That settings file has a mistake in it, so nothing was changed.", "その設定ファイルに書き間違いがあるので、何も変えませんでした。")
                        : t("Couldn't change it. Nothing was lost.", "変えられませんでした。何も失われていません。")
                }
                if undo, ok {
                    // Undone items come back from the next scan.
                    self.items.removeAll { $0.id == item.id }
                }
                self.run()
            }
        }
    }
}

/// A short title for each kind of finding, in everyday words.
func plainTitle(_ kind: String) -> String {
    switch kind {
    case "mcp.unwatched": return t("A tool the AI uses isn't watched", "AI が使う道具が、見張りの外にあります")
    case "mcp.unpinned_package": return t("A tool downloads its newest version every time", "AI が使う道具が、毎回いちばん新しい版を取ってきて動きます")
    case "mcp.plain_http": return t("A tool is reached without encryption", "AI が使う道具と、暗号化なしでつないでいます")
    case "config.plaintext_secret": return t("A key is written in a settings file as is", "設定ファイルに、鍵がそのまま書いてあります")
    case "agent.bypass_permissions": return t("The AI may do anything without asking", "AI が確認なしで何でもできる設定です")
    case "agent.any_shell": return t("The AI may run any command without asking", "AI がどんなコマンドでも確認なしで動かせます")
    case "agent.skip_danger_prompt": return t("No warning before the AI's \"do anything\" mode", "AI の「何でもできるモード」に入る前の確認が出ません")
    case "agent.risky_hook": return t("An automatic step sends data out or runs downloads", "自動で動く処理に、外へ送ったり、取ってきたものを動かしたりする命令があります")
    case "agent.no_sandbox": return t("The AI runs outside its safety fence and without asking", "AI が安全の囲いの外で、確認せずに動きます")
    case "instructions.hidden_text": return t("Hidden text in the AI's instructions", "AI への指示ファイルに、人には見えない文が隠れています")
    case "instructions.risky_command": return t("A risky command in the AI's instructions", "AI への指示ファイルに、危ない命令があります")
    case "instructions.secret": return t("A key in the AI's instructions", "AI への指示ファイルに、鍵が書いてあります")
    case "git.hooks_path_missing", "guard.not_covered", "guard.no_claude_hook":
        return t("The check before publishing code has a gap", "コードを公開する前の点検に、抜けがあります")
    default: return kind
    }
}

/// Why it matters, in one plain sentence.
func plainWhy(_ kind: String) -> String? {
    switch kind {
    case "mcp.unwatched": return t("Fix it and AgentDoor checks what goes to and from this tool too.", "直すと、この道具とのやりとりも AgentDoor が確かめます。")
    case "mcp.unpinned_package": return t("If the tool's author account is taken over, the tool can be swapped the next time it starts.", "道具の作者のアカウントが乗っ取られると、次に動かしたときに中身が差し替わるおそれがあります。")
    case "mcp.plain_http": return t("What goes back and forth could be read or changed on the way.", "やりとりが、途中で読まれたり書き換えられたりするおそれがあります。")
    case "config.plaintext_secret": return t("Anyone (or any AI) who reads that file can use the key.", "そのファイルを読んだ人や AI が、鍵を使えてしまいます。")
    case "agent.bypass_permissions", "agent.no_sandbox": return t("The AI can change files and run commands on this Mac without asking you.", "AI が、あなたに聞かずに、この Mac のファイルを変えたりコマンドを動かしたりできます。")
    case "agent.any_shell": return t("The AI can run any command, even one that deletes files, without asking you.", "AI が、ファイルを消すようなコマンドでも、あなたに聞かずに動かせます。")
    case "agent.skip_danger_prompt": return t("Fix it and you are asked before the AI may do anything without asking.", "直すと、AI が何でもできるモードに入る前に、確認が出るようになります。")
    case "agent.risky_hook": return t("Data could be sent out without you noticing.", "知らないうちに、データが外へ送られるおそれがあります。")
    case "instructions.hidden_text": return t("Text only the AI reads could steer it.", "AI だけが読む隠れた文で、AI が操られるおそれがあります。")
    case "instructions.risky_command": return t("The AI could follow that command and do something harmful.", "AI がその命令に従って、危ないことをするおそれがあります。")
    case "instructions.secret": return t("The AI could send that key out.", "AI がその鍵を外へ送ってしまうおそれがあります。")
    case "git.hooks_path_missing", "guard.not_covered", "guard.no_claude_hook": return t("Traces of the AI could end up in code you publish.", "AI が書いた印が、公開するコードに残るおそれがあります。")
    default: return nil
    }
}

/// How to fix it, in everyday words. The exact setting is under "Details (for developers)".
func plainFix(_ kind: String) -> String {
    switch kind {
    case "mcp.unwatched": return t("Press Fix and AgentDoor starts watching this tool.", "「直す」を押すと、この道具も AgentDoor が見張ります。")
    case "mcp.unpinned_package": return t("Have the tool fixed to one version. Asking whoever set it up is the surest way.", "この道具を、決まった版に固定してください。設定した人に頼むのが確実です。")
    case "mcp.plain_http": return t("Switch to the tool's encrypted address. The tool's own instructions say how.", "この道具を、暗号化されたつなぎ先に変えてください。道具の案内に書いてあります。")
    case "config.plaintext_secret", "instructions.secret": return t("Take the key out of that file, and make a new key in case it has leaked.", "そのファイルから鍵を消し、念のため鍵を作り直してください。")
    case "agent.bypass_permissions": return t("In Claude Code's settings, stop using the mode where the AI does anything without asking.", "Claude Code の設定で、AI が確認なしで何でもするモードを、ふだんは使わないようにしてください。")
    case "agent.any_shell": return t("Let the AI run only the commands you choose, not every command.", "AI に任せるコマンドを、決まったものだけに絞ってください。")
    case "agent.skip_danger_prompt": return t("Press Fix and the warning comes back.", "「直す」を押すと、確認が出るように戻ります。")
    case "agent.risky_hook": return t("If you don't remember adding this automatic step, remove it.", "自分で入れた覚えがなければ、この自動の処理を消してください。")
    case "agent.no_sandbox": return t("Set the AI to run inside its safety fence again.", "AI を安全の囲いの中で動かす設定に戻してください。")
    case "instructions.hidden_text": return t("If you didn't write that file, delete it.", "自分で書いたファイルでなければ、消してください。")
    case "instructions.risky_command": return t("Check that you wrote it, or that you trust whoever made it.", "自分で書いたものか、作った人を信用できるかを確かめてください。")
    case "git.hooks_path_missing": return t("A code setting points to a place that no longer exists. Ask someone who knows the setup to fix it.", "コードの設定に、もう無い場所を指す行があります。くわしい人に直してもらってください。")
    case "guard.not_covered", "guard.no_claude_hook": return t("Turn on AgentDoor's check before publishing again. Ask someone who knows the setup if unsure.", "AgentDoor の公開前の点検を入れ直してください。分からなければ、くわしい人に頼んでください。")
    default: return t("Show “Details (for developers)” below to someone who knows the setup.", "下の「くわしく見る（開発者向け）」を、くわしい人に見せて直してもらってください。")
    }
}

@MainActor
enum Checkup {
    private static var window: NSWindow?
    static let model = CheckupModel()

    static func show() {
        model.run()
        if window == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 640, height: 620),
                             styleMask: [.titled, .closable, .resizable, .fullSizeContentView], backing: .buffered, defer: false)
            w.titlebarAppearsTransparent = true
            w.titleVisibility = .hidden
            w.isReleasedWhenClosed = false
            w.title = t("AgentDoor check-up", "AgentDoor の点検")
            w.contentView = NSHostingView(rootView: CheckupView(model: model))
            w.center()
            window = w
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    /// For README pictures: a made-up result, rendered offscreen.
    static func snapshot(to dir: String) {
        let lang = isJapanese ? "ja" : "en"
        let m = CheckupModel()
        m.frozen = true
        m.load([
            "score": 55,
            "items": [
                ["id": "agent.any_shell", "severity": "high", "agent": "Claude Code", "place": "~/.claude/settings.json › permissions.allow",
                 "what": t("Any shell command runs without asking (Bash(*))", "どんなシェルのコマンドでも確認なしで実行できます（Bash(*)）"),
                 "fix": t("Allow only the commands you need, e.g. Bash(npm test:*)", "Bash(npm test:*) のように、使うコマンドだけを許可してください")],
                ["id": "mcp.unwatched", "severity": "low", "agent": "Claude Code", "place": "~/.claude.json › mcpServers.github",
                 "what": t("MCP server \"github\" is not watched by agent-door", "MCP サーバー「github」は agent-door の見張りの外です"),
                 "fix": "agent-door mcp --ask --name github -- npx -y @modelcontextprotocol/server-github@2025.4.8",
                 "target": ["file": "~/.claude.json", "pointer": "/mcpServers/github"]],
                ["id": "agent.skip_danger_prompt", "severity": "low", "agent": "Claude Code", "place": "~/.claude/settings.json › skipDangerousModePermissionPrompt",
                 "what": t("The confirmation before entering bypass mode is turned off", "全許可モードに入るときの確認が出ない設定です"),
                 "fix": t("Set it to false or remove it", "false にするか、行を消してください"),
                 "target": ["file": "~/.claude/settings.json", "pointer": "/skipDangerousModePermissionPrompt"]],
            ],
        ])
        for (name, fixed) in [("checkup", false), ("checkup-fixed", true)] {
            if fixed, let i = m.items.firstIndex(where: { $0.kind == "mcp.unwatched" }) { m.items[i].state = .fixed }
            let host = NSHostingView(rootView: CheckupView(model: m).environment(\.colorScheme, .light))
            host.frame = NSRect(x: 0, y: 0, width: 640, height: 620)
            let w = NSWindow(contentRect: host.frame, styleMask: [.borderless], backing: .buffered, defer: false)
            w.appearance = NSAppearance(named: .aqua)
            w.contentView = host
            host.layoutSubtreeIfNeeded()
            RunLoop.main.run(until: Date().addingTimeInterval(0.3))
            guard let rep = host.bitmapImageRepForCachingDisplay(in: host.bounds) else { continue }
            host.cacheDisplay(in: host.bounds, to: rep)
            if let png = rep.representation(using: .png, properties: [:]) {
                try? png.write(to: URL(fileURLWithPath: "\(dir)/\(lang)-\(name).png"))
            }
        }
    }
}

struct CheckupView: View {
    @ObservedObject var model: CheckupModel
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        VStack(spacing: 0) {
            header.frame(height: 190)
            ScrollView {
                VStack(alignment: .leading, spacing: 12) {
                    if let msg = model.message {
                        Text(msg).font(.callout).foregroundStyle(.red)
                    }
                    if model.items.isEmpty && !model.running {
                        Check(t("Nothing to fix.", "直すことはありません。"), ok: true)
                    }
                    ForEach(model.items) { CheckRow(item: $0, model: model) }
                    Text(t("The check-up only reads settings files on this Mac. Nothing is run and nothing is sent anywhere.",
                           "点検は、この Mac の設定ファイルを読むだけです。何も動かさず、どこにも送りません。"))
                        .font(.system(size: 11)).foregroundStyle(.secondary)
                }
                .padding(.horizontal, 28).padding(.vertical, 18)
            }
            HStack {
                Spacer()
                Button(t("Check again", "もう一度点検する")) { model.run() }.disabled(model.running || model.busy)
                    .buttonStyle(SecondaryButton())
            }
            .controlSize(.large).padding(.horizontal, 28).padding(.bottom, 18).padding(.top, 6)
        }
        .frame(minWidth: 560, minHeight: 520)
        .background(Look.paper(scheme == .dark))
        .tint(Look.accent)
    }

    var header: some View {
        ZStack {
            LinearGradient(colors: [Look.iconTop, Look.iconBottom], startPoint: .topLeading, endPoint: .bottomTrailing)
            RadialGradient(colors: [.white.opacity(0.25), .clear], center: .center, startRadius: 0, endRadius: 170)
            HStack(spacing: 28) {
                VStack(spacing: 0) {
                    Text(t("Safety", "安全度")).font(.system(size: 15, weight: .semibold))
                    HStack(alignment: .firstTextBaseline, spacing: 2) {
                        Text(model.running && model.score == nil ? "…" : "\(model.score ?? 0)")
                            .font(.system(size: 64, weight: .heavy, design: .rounded)).monospacedDigit()
                        Text(t("/100", "点")).font(.system(size: 18, weight: .bold))
                    }
                }
                Rectangle().fill(.white.opacity(0.5)).frame(width: 1, height: 80)
                VStack(alignment: .leading, spacing: 4) {
                    Text(t("To fix", "直すこと")).font(.system(size: 15, weight: .semibold))
                    Text(isJapanese ? "\(model.openCount) 個" : "\(model.openCount)")
                        .font(.system(size: 40, weight: .heavy, design: .rounded))
                }
            }
            .foregroundStyle(.white)
            .padding(.top, 18)
        }
    }
}

struct CheckRow: View {
    let item: CheckItem
    @ObservedObject var model: CheckupModel
    @State private var open = false

    var color: Color {
        switch item.severity {
        case "high": return .red
        case "medium": return .orange
        default: return .secondary
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: item.state == .fixed ? "checkmark.circle.fill" : (item.severity == "high" ? "exclamationmark.octagon.fill" : "exclamationmark.triangle.fill"))
                    .foregroundStyle(item.state == .fixed ? Color.green : color).font(.system(size: 16))
                VStack(alignment: .leading, spacing: 3) {
                    Text(plainTitle(item.kind)).font(.system(size: 14, weight: .semibold))
                        .strikethrough(item.state == .fixed)
                    Text(item.state == .fixed ? t("Fixed. A copy of the file was saved first.", "直しました。直す前に、ファイルの控えを取りました。") : (plainWhy(item.kind) ?? item.what))
                        .font(.system(size: 12)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
                    if item.state != .fixed {
                        Text(t("How to fix: ", "直し方: ") + plainFix(item.kind))
                            .font(.system(size: 12)).fixedSize(horizontal: false, vertical: true)
                    }
                }
                Spacer(minLength: 8)
                if item.file != nil {
                    if item.state == .fixed {
                        Button(t("Undo", "元に戻す")) { model.fix(item, undo: true) }.disabled(model.busy).buttonStyle(SecondaryButton())
                    } else {
                        Button(t("Fix", "直す")) { model.fix(item) }
                            .buttonStyle(PrimaryButton()).disabled(model.busy)
                    }
                }
            }
            Details(open: $open) {
                Text("\(item.agent) · \(item.kind) · \(item.severity)")
                Text(item.what)
                Text(item.place)
                Text(item.fix)
            }
            .padding(.leading, 24)
        }
        .padding(12)
        .background(RoundedRectangle(cornerRadius: 12).fill(.background.opacity(0.7)))
    }
}
