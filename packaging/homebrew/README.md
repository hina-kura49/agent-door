# Releasing to Homebrew

agent-door is distributed through a personal tap:

```sh
brew install hina-kura49/tap/agent-door
```

Steps for a release:

1. Bump `version` in `Cargo.toml`, commit, tag `vX.Y.Z`, push the tag.
2. Get the checksum of the GitHub source tarball:
   `curl -sL https://github.com/hina-kura49/agent-door/archive/refs/tags/vX.Y.Z.tar.gz | shasum -a 256`
3. Copy `agent-door.rb` to `Formula/agent-door.rb` in `github.com/hina-kura49/homebrew-tap`,
   update `url` and `sha256`, push.
4. Check: `brew install --build-from-source hina-kura49/tap/agent-door && brew test agent-door`.
