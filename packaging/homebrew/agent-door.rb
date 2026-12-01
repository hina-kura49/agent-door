# Homebrew formula for agent-door. Lives in the tap repository
# (github.com/hina-kura49/homebrew-tap, Formula/agent-door.rb); see README.md in
# this folder for the release steps.
class AgentDoor < Formula
  desc "Local firewall for AI coding agents: catches leaked secrets and prompt injection"
  homepage "https://github.com/hina-kura49/agent-door"
  url "https://github.com/hina-kura49/agent-door/archive/refs/tags/v0.3.0.tar.gz"
  sha256 "6f0f63cc5caa73685e9e8d76bd4a3b188f5320c7b1ecdf2c01cf31c630dc29a2"
  license "MIT"
  head "https://github.com/hina-kura49/agent-door.git", branch: "master"

  depends_on "rust" => :build
  depends_on :macos

  def install
    system "cargo", "install", *std_cargo_args
    # Menu bar app (needs the Xcode command line tools for swiftc).
    system "macos/build.sh", bin/"agent-door"
    prefix.install "macos/build/AgentDoor.app"
  end

  # `brew services start agent-door`: the proxy in ask mode, started at login.
  service do
    run [opt_bin/"agent-door", "serve", "--ask", "--notify"]
    keep_alive true
    log_path var/"log/agent-door.log"
    error_log_path var/"log/agent-door.log"
  end

  def caveats
    <<~EOS
      Create the local CA once:
        agent-door init

      Check-up of your agents, MCP servers and skills (reads files only):
        agent-door scan

      Use it per command (nothing else on your Mac is touched):
        agent-door run --ask -- claude

      Menu bar app (protection starts when it opens):
        open #{opt_prefix}/AgentDoor.app
      (or link it: ln -s #{opt_prefix}/AgentDoor.app /Applications/)

      Keep the proxy running in ask mode from login:
        brew services start agent-door
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/agent-door --version")
    ENV["HOME"] = testpath
    system bin/"agent-door", "init"
    assert_path_exists testpath/"Library/Application Support/agent-door/ca.pem"
  end
end
