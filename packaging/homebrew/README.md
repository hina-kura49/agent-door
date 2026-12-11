# Releasing to Homebrew

agent-door is distributed through a personal tap, in two forms that install the
same `agent-door` command (install one or the other, not both):

```sh
brew install --cask hina-kura49/tap/agent-door   # recommended: signed, notarized AgentDoor.app + CLI
brew install hina-kura49/tap/agent-door          # builds from source (unsigned app), brew services
```

- `agent-door.cask.rb` → `Casks/agent-door.rb` in the tap. Installs the
  notarized `AgentDoor-<version>-macOS.zip` from the GitHub release and links
  the CLI bundled in the app (`Contents/Resources/agent-door`) into the PATH.
- `agent-door.rb` → `Formula/agent-door.rb` in the tap. Builds the CLI with
  cargo and the app with `macos/build.sh` (ad-hoc signed).

Steps for a release:

1. Bump `version` in `Cargo.toml` (and `Cargo.lock`), merge, tag `vX.Y.Z`, push the tag.
   `.github/workflows/release.yml` builds, signs, notarizes and smoke-tests the
   app, then creates the GitHub release with the zip, the DMG and their `.sha256`.
   The cask keeps using the zip (the DMG is for installing by hand).
2. Cask: set `version`, and `sha256` from `AgentDoor-X.Y.Z-macOS.zip.sha256`
   on the release.
3. Formula: set `url` and `sha256` of the source tarball:
   `curl -sL https://github.com/hina-kura49/agent-door/archive/refs/tags/vX.Y.Z.tar.gz | shasum -a 256`
4. Copy both files into the tap, push.
5. Check: `brew install --cask hina-kura49/tap/agent-door && agent-door --version`
   (and `brew install --build-from-source hina-kura49/tap/agent-door && brew test agent-door`
   on a machine without the cask).
