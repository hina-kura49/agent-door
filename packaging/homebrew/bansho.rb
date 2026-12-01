# Homebrew formula for bansho. Lives in the tap repository
# (github.com/hina-kura49/homebrew-tap, Formula/bansho.rb); see README.md in
# this folder for the release steps.
class Bansho < Formula
  desc "Local firewall for AI coding agents: catches leaked secrets and prompt injection"
  homepage "https://github.com/hina-kura49/bansho"
  url "https://github.com/hina-kura49/bansho/archive/refs/tags/v0.2.0.tar.gz"
  sha256 "0223a4638a8d887289f87abb4416d6d9598eeaa6b4a365300034a07f1a71844c"
  license "MIT"
  head "https://github.com/hina-kura49/bansho.git", branch: "master"

  depends_on "rust" => :build
  depends_on :macos

  def install
    system "cargo", "install", *std_cargo_args
    # Menu bar app (needs the Xcode command line tools for swiftc).
    system "macos/build.sh", bin/"bansho"
    prefix.install "macos/build/Bansho.app"
  end

  # `brew services start bansho`: the proxy in ask mode, started at login.
  service do
    run [opt_bin/"bansho", "serve", "--ask", "--notify"]
    keep_alive true
    log_path var/"log/bansho.log"
    error_log_path var/"log/bansho.log"
  end

  def caveats
    <<~EOS
      Create the local CA once:
        bansho init

      Check-up of your agents, MCP servers and skills (reads files only):
        bansho scan

      Use it per command (nothing else on your Mac is touched):
        bansho run --ask -- claude

      Menu bar app (protection starts when it opens):
        open #{opt_prefix}/Bansho.app
      (or link it: ln -s #{opt_prefix}/Bansho.app /Applications/)

      Keep the proxy running in ask mode from login:
        brew services start bansho
    EOS
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/bansho --version")
    ENV["HOME"] = testpath
    system bin/"bansho", "init"
    assert_path_exists testpath/"Library/Application Support/bansho/ca.pem"
  end
end
