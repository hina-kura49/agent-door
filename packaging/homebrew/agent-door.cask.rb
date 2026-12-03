# Homebrew cask for agent-door: the signed and notarized AgentDoor.app from the
# GitHub release, with the agent-door command (bundled in the app) linked into
# the PATH. Lives in the tap repository (github.com/hina-kura49/homebrew-tap,
# Casks/agent-door.rb); see README.md in this folder for the release steps.
cask "agent-door" do
  version "0.5.0"
  sha256 "REPLACE_WITH_THE_SHA256_FROM_THE_RELEASE"

  url "https://github.com/hina-kura49/agent-door/releases/download/v#{version}/AgentDoor-#{version}-macOS.zip"
  name "AgentDoor"
  desc "Local firewall and push guard for AI coding agents"
  homepage "https://github.com/hina-kura49/agent-door"

  livecheck do
    url :url
    strategy :github_latest
  end

  depends_on macos: ">= :ventura"

  app "AgentDoor.app"
  binary "#{appdir}/AgentDoor.app/Contents/Resources/agent-door"

  uninstall quit: "io.github.hina-kura49.agent-door"

  zap trash: [
    "~/Library/Application Support/agent-door",
    "~/Library/Preferences/io.github.hina-kura49.agent-door.plist",
  ]

  caveats <<~EOS
    Open AgentDoor from Applications; protection starts when it opens.

    Watch every git push for AI signatures (takes over from ccblind if it was set up):
      agent-door guard install --global

    Before uninstalling, run `agent-door guard uninstall --global` so git stops
    using agent-door's hooks.
  EOS
end
