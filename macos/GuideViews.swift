// The setup guide: five pages that open on the first launch and from the menu
// (Setup guide…). Each page says one thing, checks the Mac's state itself and
// shows ✓ when that step is done:
//   1. welcome, protection is on  2. optional: trust AgentDoor's key ("Not now" is the default;
//   `agent-door ca --trust`, with undo)  3. Claude Code is installed and signed in  4. connect automatically
//   (`agent-door connect`, with undo)  5. how to use it
// Plain words in the text; commands and file names only under "Details (for
// developers)". The colors are the app icon's blue-violet and mint
// (assets/logo/e-checkpoint.svg).
//
// `AgentDoor --guide-snapshot <dir>` renders every page (and a few states) to
// PNG offscreen for the README, then quits.

import AppKit
import SwiftUI

// MARK: - Look

enum Look {
    /// The app icon's gradient (assets/logo/e-checkpoint.svg: #4f63ff → #5b3ff0 → #3a1fae).
    static let iconTop = Color(red: 0.310, green: 0.388, blue: 1.0)
    static let iconBottom = Color(red: 0.227, green: 0.122, blue: 0.682)
    /// Buttons, the current page dot and highlights: the icon's blue-violet.
    static let accent = Color(red: 0.357, green: 0.247, blue: 0.941)
    /// The light between the two halves of the icon.
    static let mint = Color(red: 0.490, green: 1.0, blue: 0.839)

    static func paper(_ dark: Bool) -> LinearGradient {
        dark
            ? LinearGradient(colors: [Color(red: 0.13, green: 0.11, blue: 0.25), Color(red: 0.09, green: 0.08, blue: 0.15)],
                             startPoint: .top, endPoint: .bottom)
            : LinearGradient(colors: [Color(red: 0.93, green: 0.92, blue: 1.0), Color(red: 0.98, green: 0.97, blue: 1.0)],
                             startPoint: .top, endPoint: .bottom)
    }
}

// MARK: - Model

/// What `agent-door doctor` says, plus the answer of the last connect/undo.
@MainActor
final class GuideModel: ObservableObject {
    @Published var page = 0
    @Published var claudeInstalled = false
    @Published var claudeSignedIn = false
    @Published var connected = false
    @Published var caTrusted = false
    /// The key page's choice. "Not now" unless the person picks the other one.
    @Published var wantsTrust = false
    @Published var other = false
    @Published var shellSupported = true
    @Published var busy = false
    @Published var message: String?
    @Published var backup: String?
    @Published var shellFile: String?
    /// Snapshots set the states by hand and turn checking off.
    var frozen = false

    static let pageCount = 5

    func refresh() {
        guard !frozen, let bin = doorPath() else { return }
        DispatchQueue.global().async {
            let v = runDoor(bin, ["doctor"])
            DispatchQueue.main.async {
                guard let v else { return }
                self.claudeInstalled = v["claude_installed"] as? Bool ?? false
                self.claudeSignedIn = v["claude_signed_in"] as? Bool ?? false
                self.connected = v["connected"] as? Bool ?? false
                self.caTrusted = v["ca_trusted"] as? Bool ?? false
                self.other = v["other"] as? Bool ?? false
                self.shellSupported = v["shell_supported"] as? Bool ?? true
                self.shellFile = v["shell_file"] as? String
            }
        }
    }

    func connect() { change(["connect"]) }
    func trust() { change(["ca", "--trust"]) }
    func untrust() { change(["ca", "--untrust"]) }
    func undo() { change(["disconnect"]) }

    private func change(_ args: [String]) {
        guard let bin = doorPath() else {
            message = t("AgentDoor is missing a part. Download it again.", "AgentDoor の部品が見つかりません。入れ直してください。")
            return
        }
        busy = true
        message = nil
        DispatchQueue.global().async {
            let v = runDoor(bin, args)
            DispatchQueue.main.async {
                self.busy = false
                if let b = v?["backup"] as? String { self.backup = b }
                switch (v?["result"] as? String) ?? (v?["error"] as? String) ?? "" {
                case "connected", "already", "disconnected", "not_connected", "trusted", "untrusted", "not_trusted": break
                case "cancelled":
                    self.message = t("The password window was closed. Nothing was changed.", "パスワードの窓が閉じられました。何も変えていません。")
                case "other":
                    self.message = t("You already have your own setting for Claude Code, so nothing was changed.",
                                     "Claude Code の起動に、あなた自身の設定がすでにあります。そのままにしました。")
                case "shell":
                    self.message = t("Your Terminal uses a shell AgentDoor can't set up. See the details below.",
                                     "お使いのターミナルの種類には、自動ではつなげません。下の「くわしく見る」をご覧ください。")
                default:
                    self.message = t("Couldn't change the setting. Nothing was lost.", "設定を変えられませんでした。何も失われていません。")
                }
                self.refresh()
            }
        }
    }
}

/// Run the CLI and read its JSON answer.
nonisolated func runDoor(_ bin: String, _ args: [String]) -> [String: Any]? {
    let p = Process()
    p.executableURL = URL(fileURLWithPath: bin)
    p.arguments = args
    let out = Pipe()
    p.standardOutput = out
    p.standardError = FileHandle.nullDevice
    do { try p.run() } catch { return nil }
    let data = out.fileHandleForReading.readDataToEndOfFile()
    p.waitUntilExit()
    return (try? JSONSerialization.jsonObject(with: data)) as? [String: Any]
}

// MARK: - Window

@MainActor
enum Guide {
    private static var window: NSWindow?
    static let model = GuideModel()
    static var shownKey = "guideShown"

    static func showOnFirstLaunch(store: Store) {
        if UserDefaults.standard.bool(forKey: shownKey) { return }
        UserDefaults.standard.set(true, forKey: shownKey)
        show(store: store)
    }

    static func show(store: Store) {
        model.refresh()
        if window == nil {
            let w = NSWindow(contentRect: NSRect(x: 0, y: 0, width: GuideView.size.width, height: GuideView.size.height),
                             styleMask: [.titled, .closable, .fullSizeContentView], backing: .buffered, defer: false)
            w.titlebarAppearsTransparent = true
            w.titleVisibility = .hidden
            w.isReleasedWhenClosed = false
            w.title = t("AgentDoor setup guide", "AgentDoor の使い方ガイド")
            w.contentView = NSHostingView(rootView: GuideView(model: model, store: store))
            w.center()
            window = w
        }
        NSApp.activate(ignoringOtherApps: true)
        window?.makeKeyAndOrderFront(nil)
    }

    /// Render the pages to PNG (light appearance, the current language).
    static func snapshot(to dir: String, store: Store) {
        try? FileManager.default.createDirectory(atPath: dir, withIntermediateDirectories: true)
        let lang = isJapanese ? "ja" : "en"
        let m = GuideModel()
        m.frozen = true
        store.frozen = true
        // name, page, watching, installed, signed in, connected, details open (+ trusted)
        let shots: [(String, Int, Bool, Bool, Bool, Bool, Bool)] = [
            ("1-welcome-off", 0, false, true, true, false, false),
            ("1-welcome", 0, true, true, true, false, false),
            ("2-key", 1, true, true, true, false, false),
            ("2-key-chosen", 1, true, true, true, false, false),
            ("2-key-trusted", 1, true, true, true, true, false),
            ("2-key-details", 1, true, true, true, false, true),
            ("3-claude-missing", 2, true, false, false, false, false),
            ("3-claude", 2, true, true, true, false, false),
            ("4-connect", 3, true, true, true, false, false),
            ("4-connected", 3, true, true, true, true, false),
            ("4-connected-details", 3, true, true, true, true, true),
            ("5-use", 4, true, true, true, true, false),
        ]
        for (name, page, watching, installed, signed, connected, details) in shots {
            m.caTrusted = connected
            m.wantsTrust = name == "2-key-chosen"
            m.page = page
            store.running = watching
            store.mode = watching ? "ask" : ""
            m.claudeInstalled = installed
            m.claudeSignedIn = signed
            m.connected = connected
            m.backup = connected ? "~/.zshrc.agent-door-20261211-101500.bak" : nil
            m.shellFile = "~/.zshrc"
            let view = GuideView(model: m, store: store, detailsOpen: details)
                .environment(\.colorScheme, .light)
            let host = NSHostingView(rootView: view)
            host.frame = NSRect(origin: .zero, size: GuideView.size)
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

// MARK: - Views

struct GuideView: View {
    static let size = NSSize(width: 640, height: 600)
    @ObservedObject var model: GuideModel
    @ObservedObject var store: Store
    @State var detailsOpen = false
    @Environment(\.colorScheme) private var scheme

    var body: some View {
        VStack(spacing: 0) {
            Hero(art: art)
                .frame(height: 220)
            VStack(alignment: .leading, spacing: 14) {
                content
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 36)
            .padding(.top, 22)
            .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
            footer
        }
        .frame(width: Self.size.width, height: Self.size.height)
        .background(Look.paper(scheme == .dark))
        .tint(Look.accent)
        .onReceive(Timer.publish(every: 2, on: .main, in: .common).autoconnect()) { _ in model.refresh() }
        .onChange(of: model.page) { _ in detailsOpen = false }
    }

    var art: Hero.Art {
        [.welcome, .key, .signIn, .connect, .use][model.page]
    }

    @ViewBuilder var content: some View {
        switch model.page {
        case 0: welcome
        case 1: key
        case 2: claude
        case 3: connect
        default: use
        }
    }

    // 1
    var welcome: some View {
        VStack(alignment: .leading, spacing: 14) {
            Title(t("Welcome to AgentDoor", "AgentDoor へようこそ"))
            Para(t("AgentDoor watches what AI assistants such as Claude Code send out of your Mac and what they read in. If a password or a key is about to leave, or a web page tries to trick the assistant, it stops and asks you first. Nothing leaves your Mac, and there is no account.",
                   "AgentDoor は、Claude Code などの AI アシスタントが、あなたの Mac から外へ送るものと、外から読み込むものを見張ります。パスワードや鍵が外に出そうなときや、ウェブページが AI をだまそうとしたときは、止める前にあなたに聞きます。見張った中身はこの Mac から出ません。登録も要りません。"))
            if store.running {
                Check(t("Watching. It starts by itself whenever AgentDoor is open.", "見張っています。AgentDoor を開いている間は、ひとりでに見張ります。"), ok: true)
            } else {
                Check(t("Not watching yet.", "まだ見張っていません。"), ok: false)
                Button(t("Start watching", "見張りを始める")) { store.start() }
                    .buttonStyle(PrimaryButton())
                if let e = store.error { Text(e).font(.callout).foregroundStyle(.red) }
            }
        }
    }

    // 2 (optional: "Not now" is the default)
    var key: some View {
        VStack(alignment: .leading, spacing: 12) {
            Title(t("Optional: check inside other apps' traffic too", "任意: ほかのアプリの通信の中身も確かめる"))
            if model.caTrusted {
                Check(t("Your Mac trusts AgentDoor's key.", "Mac が AgentDoor の鍵を信頼しています。"), ok: true)
                Para(t("You can take this back at any time.", "いつでも外せます。"))
                Button(t("Stop trusting the key", "信頼を外す")) { model.untrust() }.disabled(model.busy).buttonStyle(SecondaryButton())
            } else {
                Para(t("Watching Claude Code does not need this step. Most people can leave it as “Not now” and go on.",
                       "Claude Code を見張るのに、この手順は要りません。ふつうは「今はしない」のまま次へ進んでください。"))
                VStack(alignment: .leading, spacing: 8) {
                    Choice(on: !model.wantsTrust, title: t("Not now (recommended)", "今はしない（おすすめ）")) { model.wantsTrust = false }
                    Choice(on: model.wantsTrust, title: t("Also check inside other apps' traffic (for people who want to)", "ほかのアプリの通信の中身も確かめる（確かめたい人だけ）")) { model.wantsTrust = true }
                }
                if model.wantsTrust {
                    Para(t("Your Mac then trusts a key that AgentDoor made on this Mac. The key never leaves your Mac. When you press the button, your Mac asks for your password, because trusting a new key is an important change. AgentDoor never sees the password.",
                           "Mac に、AgentDoor がこの Mac の中で作った鍵を信頼させます。鍵は Mac の外に出ません。ボタンを押すと、Mac がパスワードを聞いてきます。信頼する鍵を増やすのは大事な変更なので、本人かどうかを Mac が確かめるためです。AgentDoor がパスワードを見ることはありません。"))
                    Button(t("Trust the key", "鍵を信頼する")) { model.trust() }
                        .buttonStyle(PrimaryButton()).disabled(model.busy)
                }
            }
            if let msg = model.message { Text(msg).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            Details(open: $detailsOpen) {
                Text(t("Adds the local CA (~/Library/Application Support/agent-door/ca.pem) to the login keychain and trusts it as a root for SSL only (never the System keychain). Undo removes the trust setting and the certificate. agent-door run (what Connect automatically uses) does not need it: it hands the CA to the agent it starts. While trusted, anyone who could read the CA key could impersonate websites to apps that use the macOS trust store.",
                       "ローカルの CA（~/Library/Application Support/agent-door/ca.pem）をログインのキーチェーンに入れ、SSL だけのルートとして信頼します（System のキーチェーンには入れません）。外すと、信頼の設定と証明書を消します。「自動でつなぐ」が使う agent-door run は、始める AI に CA を直接渡すので、この手順は要りません。信頼している間は、CA の鍵を読める人が、macOS の信頼を使うアプリに対してウェブサイトになりすませます。"))
                Text(t("Same from Terminal: agent-door ca --trust / agent-door ca --untrust", "ターミナルでは: agent-door ca --trust / agent-door ca --untrust"))
            }
        }
    }

    // 3
    var claude: some View {
        VStack(alignment: .leading, spacing: 12) {
            Title(t("Claude Code is ready", "Claude Code の準備"))
            Check(t("Claude Code is installed", "Claude Code が入っている"), ok: model.claudeInstalled)
            Check(t("You are signed in to Claude Code", "Claude Code にログインしている"), ok: model.claudeSignedIn)
            if model.claudeInstalled && model.claudeSignedIn {
                Para(t("All set. Go to the next step.", "準備はできています。次へ進んでください。"))
            } else {
                Para(t("Sign in once, step by step. This page checks again by itself.",
                       "一度だけ、次の順でログインします。済むと、この画面がひとりでに ✓ を付けます。"))
                HStack(alignment: .top, spacing: 10) {
                    StepCard(n: 1, art: .spotlight, text: t("Press ⌘ and Space, type “Terminal” and press Return.", "⌘ とスペースを押し、「ターミナル」と打って Return。"))
                    StepCard(n: 2, art: .typeClaude, text: t("Type claude and press Return.", "claude と打って Return。"))
                    StepCard(n: 3, art: .browser, text: t("The browser opens. Sign in and allow.", "ブラウザが開くので、ログインして許可。"))
                    StepCard(n: 4, art: .done, text: t("Come back here. ✓ appears.", "ここに戻ると ✓ が付きます。"))
                }
                if !model.claudeInstalled {
                    Button(t("How to install Claude Code", "Claude Code の入れ方を見る")) {
                        NSWorkspace.shared.open(URL(string: t("https://code.claude.com/docs/en/setup", "https://code.claude.com/docs/ja/setup"))!)
                    }
                    .buttonStyle(SecondaryButton())
                }
            }
        }
    }

    // 4
    var connect: some View {
        VStack(alignment: .leading, spacing: 12) {
            Title(t("Connect automatically", "自動でつなぐ"))
            if model.connected {
                Check(t("Connected. Claude Code now goes through AgentDoor.", "つながりました。Claude Code は AgentDoor を通ります。"), ok: true)
                Para(t("Close any Terminal windows that are open, and open a new one. You can undo this at any time.",
                       "開いているターミナルの窓は、一度閉じて開き直してください。いつでも元に戻せます。"))
                Button(t("Undo", "元に戻す")) { model.undo() }.disabled(model.busy).buttonStyle(SecondaryButton())
            } else {
                Para(t("One button sets it up: from then on, Claude Code started in Terminal goes through AgentDoor. A copy of the setting is saved first, and nothing else is changed.",
                       "ボタン 1 つで済みます。このあと、ターミナルで始めた Claude Code は、いつも AgentDoor を通るようになります。変える前に控えを取り、ほかの設定には触りません。"))
                Button(t("Connect automatically", "自動でつなぐ")) { model.connect() }
                    .buttonStyle(PrimaryButton()).disabled(model.busy || !model.shellSupported)
            }
            if let msg = model.message { Text(msg).font(.callout).foregroundStyle(.red).fixedSize(horizontal: false, vertical: true) }
            Details(open: $detailsOpen) {
                Text(t("Adds a marked block at the end of \(model.shellFile ?? "~/.zshrc") that defines a claude shell function running `agent-door run --ask -- claude` (plain claude if AgentDoor is removed). Lines outside the block are never changed; if the file already defines claude, nothing is written.",
                       "\(model.shellFile ?? "~/.zshrc") の末尾に、印で挟んだブロックを足します。中身は claude という関数で、`agent-door run --ask -- claude` を実行します（AgentDoor を消したときは、ふつうの claude が動きます）。ブロックの外は変えません。ファイルに claude の定義がすでにあれば、何も書きません。"))
                if let b = model.backup { Text(t("Copy: \(b)", "控え: \(b)")) }
                Text(t("Same from Terminal: agent-door connect / agent-door disconnect / agent-door doctor",
                       "ターミナルでは: agent-door connect / agent-door disconnect / agent-door doctor"))
            }
        }
    }

    // 5
    var use: some View {
        VStack(alignment: .leading, spacing: 12) {
            Title(t("Use Claude Code as usual", "いつもどおり使う"))
            Para(t("Open Terminal and type claude. That's all: AgentDoor watches in the background.",
                   "ターミナルを開いて claude と打つだけです。AgentDoor が後ろで見張ります。"))
            Para(t("When something risky happens, a window asks you: Block, Allow this session or Always allow. If you don't answer within a minute, it is blocked.",
                   "危ないことがあると、窓が出て「止める・今回は通す・いつも通す」を聞きます。1 分答えないと止めます。"))
            HStack(spacing: 18) {
                Legend(symbol: "gate", text: t("watching", "見張り中"))
                Legend(symbol: "exclamationmark.shield.fill", text: t("something serious was found — click to see", "重大なことが見つかった（押すと見られます）"))
                Legend(symbol: "shield.slash", text: t("not watching", "止まっている"))
            }
            Para(t("Open this guide again from the menu bar: Setup guide…", "このガイドは、メニューバーの「使い方ガイド…」からいつでも開けます。"))
        }
    }

    var footer: some View {
        HStack {
            Button(t("Back", "戻る")) { model.page -= 1 }
                .buttonStyle(SecondaryButton())
                .opacity(model.page == 0 ? 0 : 1).disabled(model.page == 0)
            Spacer()
            HStack(spacing: 7) {
                ForEach(0..<GuideModel.pageCount, id: \.self) { i in
                    Circle().fill(i == model.page ? Look.accent : Look.accent.opacity(0.25)).frame(width: 8, height: 8)
                }
            }
            Spacer()
            if model.page < GuideModel.pageCount - 1 {
                Button(t("Next", "次へ")) { model.page += 1 }.keyboardShortcut(.defaultAction).buttonStyle(PrimaryButton())
            } else {
                Button(t("Done", "閉じる")) { NSApp.keyWindow?.close() }.keyboardShortcut(.defaultAction).buttonStyle(PrimaryButton())
            }
        }
        .controlSize(.large)
        .padding(.horizontal, 28)
        .padding(.bottom, 22)
    }
}

struct Title: View {
    let s: String
    init(_ s: String) { self.s = s }
    var body: some View { Text(s).font(.system(size: 24, weight: .bold)) }
}

struct Para: View {
    let s: String
    init(_ s: String) { self.s = s }
    var body: some View {
        Text(s).font(.system(size: 14)).lineSpacing(3).fixedSize(horizontal: false, vertical: true)
    }
}

/// One of the key page's two choices, like a radio button.
struct Choice: View {
    let on: Bool
    let title: String
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            HStack(spacing: 8) {
                Image(systemName: on ? "largecircle.fill.circle" : "circle")
                    .font(.system(size: 17)).foregroundStyle(on ? Look.accent : Color.secondary)
                Text(title).font(.system(size: 14, weight: on ? .semibold : .regular))
            }
        }
        .buttonStyle(.plain)
    }
}

struct Check: View {
    let s: String
    let ok: Bool
    init(_ s: String, ok: Bool) { self.s = s; self.ok = ok }
    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: ok ? "checkmark.circle.fill" : "circle.dashed")
                .font(.system(size: 18, weight: .semibold))
                .foregroundStyle(ok ? Color.green : Color.secondary)
            Text(s).font(.system(size: 14, weight: .semibold))
        }
    }
}

/// The gate from the menu bar (macos/assets/menubar.png), or a stand-in.
func gateImage(size: CGFloat) -> some View {
    Group {
        if let img = Bundle.main.image(forResource: "menubar") {
            Image(nsImage: img).renderingMode(.template).resizable().aspectRatio(contentMode: .fit)
        } else {
            Image(systemName: "door.left.hand.open").resizable().aspectRatio(contentMode: .fit)
        }
    }
    .frame(width: size, height: size)
}

struct Legend: View {
    let symbol: String
    let text: String
    var body: some View {
        VStack(spacing: 4) {
            Group {
                if symbol == "gate" { gateImage(size: 20) } else { Image(systemName: symbol).font(.system(size: 20)) }
            }
            .frame(height: 22).foregroundStyle(Look.accent)
            Text(text).font(.system(size: 11)).multilineTextAlignment(.center).frame(width: 150)
        }
    }
}

/// "Details (for developers)", folded by default.
struct Details<Content: View>: View {
    @Binding var open: Bool
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Button {
                open.toggle()
            } label: {
                Label(t("Details (for developers)", "くわしく見る（開発者向け）"), systemImage: open ? "chevron.down" : "chevron.right")
                    .font(.system(size: 12))
            }
            .buttonStyle(.plain).foregroundStyle(.secondary)
            if open {
                VStack(alignment: .leading, spacing: 4) { content }
                    .font(.system(size: 11, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// One step with a small picture, for signing in.
struct StepCard: View {
    enum Art { case spotlight, typeClaude, browser, done }
    let n: Int
    let art: Art
    let text: String

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            ZStack {
                RoundedRectangle(cornerRadius: 10).fill(LinearGradient(colors: [Look.iconTop, Look.iconBottom], startPoint: .top, endPoint: .bottom))
                picture
            }
            .frame(height: 70)
            HStack(alignment: .top, spacing: 4) {
                Text("\(n)").font(.system(size: 12, weight: .bold)).foregroundStyle(.white)
                    .frame(width: 18, height: 18).background(Circle().fill(Look.accent))
                Text(text).font(.system(size: 11.5)).fixedSize(horizontal: false, vertical: true)
            }
        }
        .frame(maxWidth: .infinity, alignment: .topLeading)
    }

    @ViewBuilder var picture: some View {
        switch art {
        case .spotlight:
            VStack(spacing: 5) {
                HStack(spacing: 4) {
                    Image(systemName: "magnifyingglass")
                    Text(t("Terminal", "ターミナル")).font(.system(size: 11, weight: .medium))
                    Spacer()
                }
                .padding(.horizontal, 7).frame(width: 110, height: 22)
                .background(RoundedRectangle(cornerRadius: 7).fill(.white.opacity(0.95)))
                .foregroundStyle(.black)
                HStack(spacing: 3) { Key("⌘"); Text("+").foregroundStyle(.white).font(.system(size: 10, weight: .bold)); Key("space") }
            }
        case .typeClaude:
            Terminal(line: "› claude ⏎")
        case .browser:
            VStack(spacing: 0) {
                HStack(spacing: 3) { ForEach(0..<3, id: \.self) { _ in Circle().fill(.gray.opacity(0.5)).frame(width: 5, height: 5) }; Spacer() }
                    .padding(4).background(Color(white: 0.9))
                VStack(spacing: 4) {
                    Image(systemName: "person.crop.circle.fill").foregroundStyle(Look.iconBottom)
                    Text(t("Authorize", "許可する")).font(.system(size: 9, weight: .bold)).foregroundStyle(.white)
                        .padding(.horizontal, 8).padding(.vertical, 2).background(Capsule().fill(Look.accent))
                }
                .frame(maxWidth: .infinity, maxHeight: .infinity).background(.white)
            }
            .frame(width: 96, height: 56).clipShape(RoundedRectangle(cornerRadius: 6))
        case .done:
            Image(systemName: "checkmark.circle.fill").font(.system(size: 34)).foregroundStyle(.white)
        }
    }
}

struct Key: View {
    let s: String
    init(_ s: String) { self.s = s }
    var body: some View {
        Text(s).font(.system(size: 10, weight: .semibold)).foregroundStyle(.black)
            .padding(.horizontal, 6).padding(.vertical, 2)
            .background(RoundedRectangle(cornerRadius: 4).fill(.white))
    }
}

struct Terminal: View {
    let line: String
    var big = false
    var body: some View {
        VStack(alignment: .leading, spacing: big ? 10 : 5) {
            HStack(spacing: big ? 6 : 3) {
                ForEach([Color.red, .yellow, .green], id: \.self) { Circle().fill($0).frame(width: big ? 9 : 5, height: big ? 9 : 5) }
            }
            Text(line).font(.system(size: big ? 18 : 11, weight: .bold, design: .monospaced)).foregroundStyle(.white)
        }
        .padding(big ? 14 : 7)
        .frame(width: big ? 170 : 100, alignment: .leading)
        .background(RoundedRectangle(cornerRadius: big ? 14 : 7).fill(Color(white: 0.11)))
        .shadow(color: .black.opacity(0.3), radius: big ? 10 : 4, y: 4)
    }
}

/// The colored band at the top, with a big picture for the page.
struct Hero: View {
    enum Art { case welcome, key, signIn, connect, use }
    let art: Art

    var body: some View {
        ZStack {
            LinearGradient(colors: [Look.iconTop, Look.iconBottom], startPoint: .topLeading, endPoint: .bottomTrailing)
            RadialGradient(colors: [.white.opacity(0.28), .clear], center: .center, startRadius: 0, endRadius: 170)
            picture.padding(.top, 20)
        }
    }

    var icon: some View {
        Image(nsImage: NSApp.applicationIconImage).resizable().frame(width: 120, height: 120)
            .shadow(color: .black.opacity(0.3), radius: 12, y: 6)
    }

    var arrow: some View {
        HStack(spacing: 6) {
            ForEach(0..<5, id: \.self) { _ in Circle().fill(Look.mint).frame(width: 5, height: 5) }
            Image(systemName: "chevron.right").font(.system(size: 16, weight: .bold)).foregroundStyle(Look.mint)
        }
    }

    @ViewBuilder var picture: some View {
        switch art {
        case .welcome:
            HStack(spacing: 22) {
                Terminal(line: "› claude", big: true)
                arrow
                icon.frame(width: 120, height: 120)
                arrow
                Image(systemName: "globe").font(.system(size: 54, weight: .semibold)).foregroundStyle(.white)
            }
            .scaleEffect(0.85)
        case .key:
            ZStack {
                Circle().fill(.white.opacity(0.95)).frame(width: 130, height: 130)
                Image(systemName: "key.fill").font(.system(size: 60, weight: .semibold)).foregroundStyle(Look.iconBottom)
                Image(systemName: "lock.shield.fill").font(.system(size: 34)).foregroundStyle(.white, Look.iconTop)
                    .offset(x: 48, y: 44)
            }
        case .signIn:
            HStack(spacing: 22) {
                Terminal(line: "› claude", big: true)
                arrow
                ZStack {
                    Circle().fill(.white.opacity(0.95)).frame(width: 96, height: 96)
                    Image(systemName: "person.fill").font(.system(size: 44)).foregroundStyle(Look.iconBottom)
                    Image(systemName: "checkmark.circle.fill").font(.system(size: 28)).foregroundStyle(.white, .green)
                        .offset(x: 34, y: 32)
                }
            }
        case .connect:
            HStack(spacing: 22) {
                Terminal(line: "› claude", big: true)
                arrow
                icon
            }
        case .use:
            VStack(spacing: 10) {
                HStack(spacing: 14) {
                    ForEach(0..<3, id: \.self) { _ in RoundedRectangle(cornerRadius: 4).fill(.black.opacity(0.12)).frame(width: 24, height: 8) }
                    Spacer()
                    gateImage(size: 16)
                        .padding(4).background(RoundedRectangle(cornerRadius: 5).fill(Look.iconBottom.opacity(0.15)))
                        .foregroundStyle(.black)
                    Text("9:41").font(.system(size: 13, weight: .semibold)).foregroundStyle(.black)
                }
                .padding(.horizontal, 12).frame(width: 380, height: 30)
                .background(RoundedRectangle(cornerRadius: 9).fill(.white.opacity(0.92)))
                VStack(alignment: .leading, spacing: 6) {
                    Text(t("Claude Code tried to send something that looks like a password.", "Claude Code が、パスワードのような文字を外に送ろうとしました。"))
                        .font(.system(size: 12, weight: .semibold))
                    Text(t("Stop it?", "止めますか？")).font(.system(size: 12, weight: .bold))
                    HStack(spacing: 6) {
                        Text(t("Block", "止める")).padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Capsule().fill(Look.accent)).foregroundStyle(.white)
                        Text(t("Allow this session", "今回は通す")).padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Capsule().fill(.black.opacity(0.08)))
                        Text(t("Always allow", "いつも通す")).padding(.horizontal, 8).padding(.vertical, 3)
                            .background(Capsule().fill(.black.opacity(0.08)))
                    }
                    .font(.system(size: 11, weight: .semibold))
                }
                .foregroundStyle(.black)
                .padding(12)
                .background(RoundedRectangle(cornerRadius: 12).fill(.white))
                .shadow(color: .black.opacity(0.25), radius: 10, y: 4)
            }
        }
    }
}

/// The main button of a page: white text on the app's red, the same in every window state.
struct PrimaryButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 14, weight: .semibold))
            .foregroundStyle(.white)
            .padding(.horizontal, 18).padding(.vertical, 8)
            .background(Capsule().fill(Look.accent.opacity(configuration.isPressed ? 0.75 : (enabled ? 1 : 0.4))))
    }
}

/// Other buttons: the app's red on a light tint.
struct SecondaryButton: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 14, weight: .medium))
            .foregroundStyle(Look.accent)
            .padding(.horizontal, 16).padding(.vertical, 8)
            .background(Capsule().fill(Look.accent.opacity(configuration.isPressed ? 0.22 : 0.12)))
    }
}
