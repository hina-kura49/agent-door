# Releasing to Homebrew

bansho is distributed through a personal tap:

```sh
brew install hina-kura49/tap/bansho
```

Steps for a release:

1. Bump `version` in `Cargo.toml`, commit, tag `vX.Y.Z`, push the tag.
2. Get the checksum of the GitHub source tarball:
   `curl -sL https://github.com/hina-kura49/bansho/archive/refs/tags/vX.Y.Z.tar.gz | shasum -a 256`
3. Copy `bansho.rb` to `Formula/bansho.rb` in `github.com/hina-kura49/homebrew-tap`,
   update `url` and `sha256`, push.
4. Check: `brew install --build-from-source hina-kura49/tap/bansho && brew test bansho`.
