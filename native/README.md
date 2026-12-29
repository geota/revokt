# native/

CI-only test oracles and the upki shim (spec §3, §9.2). **Nothing here is linked, bundled, published or reachable from
a published module** (CONTRIBUTING §3 "Oracles are tools, never shipped"); `verifyDependencyScopes` asserts it.

- `revokt-oracle`: Rust cdylib (Panama) and CLI over `clubcard-crlite`, `upki`, `rust-query-crlite`, `x509-parser`,
  the §9.2 TLV locator and `canonical_json`, with a `catch_unwind` shim. Today: the CLI subcommands `inspect`,
  `transcode`, `build-synthetic`, `gen-queries` and `goldens` over `clubcard-crlite 0.6.2`, which record the clubcard
  corpus goldens (docs/dev/corpus.md "Clubcard corpus"); `canonical-json`, `signed-payload` and `gen-numbers` over
  `canonical_json 0.7.0`, which `revokt-oracle/record-canonical-json.sh` records the canonical JSON goldens with
  (spec §7.1, §9). The cdylib (ABI version 1, #118) exports the same answers in process for the Panama binding:
  `revokt_oracle_x509` (3a), `revokt_oracle_locate` (3b) and `revokt_oracle_canonical_json`, each on one input given
  as a pointer and a length, under `catch_unwind`, with `revokt_oracle_free` for the buffer they return (`src/ffi.rs`).
  Each answers exactly what the CLI's pipe answers, from the same code (`tests/cli.rs` compares them); the binding is
  revokt-engine's `jvmOracle` compilation, run by `./gradlew :revokt-engine:jvmOracleTest -Prevokt.native`.
- `revokt-upki-shim`: Rust cdylib statically linking the `upki` crate (the git tag of the `upki` pin in
  `gradle/oracle-matrix.properties`, with an exact version check, and its `capi` feature for `ffi.rs`'s `upki_result`
  codes); exposes `revokt_upki_config_new/free` and `revokt_upki_check` over `RevocationCheckInput::new` +
  `Store::check`, for `revokt-engine-upki` (test-plan.md §9.3). With `capi` the library also exports upki's own
  `upki_*` functions, which the engine never binds. `deny.toml` is its cargo-deny configuration (advisories, bans,
  licences, and sources limited to crates.io and the upki tag), run by the nightly `native` job.
- `producer-oracle`: a Go CLI over Mozilla's `crlite/go/types` (`ParseCertificate`, `NewSerialFromCertificate`), run
  out of process over a pipe (spec §9.1). With the argument `sct` it is certificate-transparency-go's reading of a
  certificate's SCTs (spec §5.6).
- `zlint-oracle`: a Go CLI over zlint, recording the pinned zlint result of every D8-gap entry (spec §9.2). It is its
  own module so that zlint's zcrypto never moves the producer's pin.

The Rust crates are built by the nightly `native` job and the Go CLIs only by `native/producer-oracle/record-goldens.sh` and `record-sct-goldens.sh`;
none is built by `./gradlew check`. `./gradlew :revokt-engine-upki:check -Prevokt.native` builds the shim and
`revokt-oracle` itself (`cargo build --locked -p revokt-upki-shim`, `-p revokt-oracle`) before its tests: the
cross-engine suite (#142) transcodes with `revokt-oracle transcode` and takes `clubcard-crlite`'s statuses from
`revokt-oracle goldens`. `./gradlew :revokt-engine:jvmOracleTest -Prevokt.native` builds `revokt-oracle` the same way
before the Panama binding's tests.
