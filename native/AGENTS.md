# native/

Rules that differ from the root `AGENTS.md`:

- `cargo build --locked` and `cargo test --locked` from this directory; `Cargo.lock` is committed; the toolchain is
  pinned in `rust-toolchain.toml`.
- These are oracles: they decide what revokt must agree with and are never shipped. Changing an oracle's behaviour is a
  `spec` PR when it changes an equivalence class (spec §3.2, §9.2).
- `revokt-upki-shim` adds no crate beyond upki's graph; `cargo deny --manifest-path revokt-upki-shim/Cargo.toml --locked
  check` (native/deny.toml) passes before a change to it or to `Cargo.lock` is pushed.
- Every panic is caught at the FFI boundary (`catch_unwind`); a crash in an oracle never fails revokt's gate, it is
  reported upstream (spec §9.2).
- Go is not installed on the PR tier, and no CI job builds the Go oracles yet (`producer-oracle`, `zlint-oracle`, each its
  own module and pin): `native/producer-oracle/record-goldens.sh` builds them when it records their goldens, and `record-sct-goldens.sh` the first. Both
  modules declare `go 1.27.5`, so a recording needs Go 1.27.5 or later (GO-2026-7051, in the standard library, is
  fixed in 1.27.5 on the Go 1.27 line); raise the directive in both when a Go advisory needs a newer toolchain.
