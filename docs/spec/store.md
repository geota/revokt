<!-- SPDX-FileCopyrightText: 2026 revokt contributors -->
<!-- SPDX-License-Identifier: Apache-2.0 -->

# The store and the storage seam (§6.5)

Normative: §6.5's store, which §6.5 and §3's seams point to, so a citation of §6.5's layout, Load, the order of an
install, prune, crash recovery or the seed-load rule, or of §3's `RevoktStorage`, means this file. Section numbers
here are the core's; "§3" for the storage seam and "§6.5" for the store mean this file; "above" and "below" mean this
file. The seed archive these rules load is [seed-archive.md](seed-archive.md).

**The storage seam** (§3; the seams' conventions there apply):

```kotlin
enum class NewerLayout { IN_MEMORY, REBUILD }   // jvmMain, beside JvmStorage; growable; what a store whose `store.version` is higher than this engine's gets (§6.5)
enum class OwnershipCheck { STRICT, OWNER_OR_GROUP }   // jvmMain, beside JvmStorage; growable
sealed class RevoktStorage {                                // [0.3] flat key space; the engine owns the layout (§6.5). Built only by inMemory(), JvmStorage.directory(…) and AndroidStorage's factories, never implemented by a consumer (upki takes a cache directory, Firefox its profile directory); its members below are internal: those of the `@RevoktInternalApi` interface StorageBackend it wraps, so a consumer cannot implement one, and revokt's own tests wrap a recording backend through the `@RevoktInternalApi` RevoktStorage.of(backend), in memory only when the backend is the in-memory one; the `@RevoktInternalApi` isInMemory is what revokt-jsse's V IN_MEMORY_STORE_WITH_FETCHING_SOURCE reads (`RevoktStorageTest`); one value serves one started instance at a time, a second start() on it in the process throwing (`RevoktStoreTest`). 0.2 has no storage(…) setter and runs on inMemory() (§11), so in 0.2 RevoktStorage is a @RevoktInternalApi interface
    internal fun read(name: String, maxBytes: Long = Long.MAX_VALUE): ByteArray?   // null = absent; a read that fails throws, never returns null; of a file longer than maxBytes, its first maxBytes + 1 bytes, which the caller's own size check refuses, so a file longer than its cap is malformed like any other damage; the engine passes a cap at every read (below, "Read caps"; `RevoktStorageContract`, `OversizedStoreFileTest`)
    internal fun write(name: String, bytes: ByteArray)              // atomic replace, durable (fsync) before return; visible to read() only when complete
    internal fun delete(name: String); internal fun names(): Set<String>     // keys: segments of [a-z0-9._-]{1,96} joined by '/', never '.' or '..', lowercase so that no two keys are one file on a case-insensitive file system (macOS, Windows) and no key is `.lock` there (`RevoktStorageContract`); no segment is `.lock`, and `store.version` is a key only as the whole key, so no key names a store nested inside this one (`StoreKeysTest`); a key resolving outside the root is rejected; delete() removes directories left empty; names() excludes the lock, temp files and every entry whose path is not a key (JvmStorage lists regular files only and follows no symbolic link below its root's real path, the root itself being the caller's choice: a link, or anything but a directory or a regular file, anywhere in a key's path makes it not a key, so names() skips it and read(), write() and delete() of it throw; `JvmStorageTest`; a directory below the root that holds a `.lock` is another store's root: names() does not enter it and lock()'s sweep deletes no temp file in it, so an outer store's rebuild or sweep never deletes an inner one's files, while lock()'s ownership check and directory fsync still visit it, so a planted `.lock` hides no directory from the check; in a key's path it is treated as a link, so read(), write() and delete() through it throw and an outer store never writes into an inner one, `StoreOpenTest`; read() asks a directory again only once its file key or modification time has changed, or while that time is under 10 s old, and every time where the file system gives no file key (Windows); write() and delete() ask every time, `StorageReadLockTest`)
    internal fun isEmpty(): Boolean                                 // §6.5 "empty": no key, and for JvmStorage no entry in its root but `.lock` and temp files, so a directory holding files that are not keys is not empty (`JvmStorageTest`)
    internal fun identity(): Any? = null                            // stable key for the per-process single-instance registry, read by start(), never by build(); JvmStorage: the root's file key (device and inode), or its real path where the file system has none, read after creating the root as lock() does, so a symbolic link, a bind mount or another spelling of the path meets the same entry, and a failure is STORE_UNREADABLE (`JvmStorageTest`, `StoreOpenTest`); inMemory(): the instance itself, so one in-memory value given to two instances throws at the second start() as one directory does, while the builder default and a fallback's store, each fresh, never meet another (`RevoktStorageTest`, `RevoktStoreTest`); null = not registered
    internal fun lock(): AutoCloseable                              // exclusive; acquired in start() and held to close(); bounded wait ≤ 1 s then the internal StoreLockedException (JvmStorage: FileChannel.tryLock on `.lock`, tried every 100 ms for 1 s; one channel per `.lock` file in one class loader, keyed on its file key (device and inode, as the JDK's own lock table; its path where the file system has none), so a second lock() there, through any path to the file, a hard link or a bind mount included, waits for the first to close and never opens `.lock` itself, whose close would drop the process's fcntl lock; a copy of revokt in another class loader (applications in one server that each bundle it) has a table of its own, so on a directory in use it gets STORE_LOCKED but drops the holder's fcntl lock, and another process can then take the store: one directory per copy of revokt, never shared; OverlappingFileLockException maps to it; lock() creates the root, resolves its real path once, checks ownership, and only then lstats `.lock`, creating it when absent, refuses anything but a regular file (a planted link or a FIFO is STORE_UNREADABLE within the bound), and opens it for reading and writing with no link followed, since a write-only open blocks on a FIFO; `.lock` is created rw------- and never deleted; any other failure in lock(), creating the root or `.lock`, the ownership check, the sweep or a directory fsync, is the internal StoreUnreadableException, STORE_UNREADABLE, handled as the ownership failure is; `JvmStorageLockTest`, its second-process tests over a child JVM); on it the instance runs on inMemory() for the life of the process with the STORE_LOCKED warning, its identity deregistered, and the lock is never tried again; never called per write
    companion object { @JvmStatic fun inMemory(): RevoktStorage } }   // methods are thread-safe for concurrent reads; every write() fsyncs the file, renames into place, then fsyncs the parent directory, new key or not (a rename over an existing name is otherwise not durable), and a write whose fsync, directory fsync or rename throws throws (on Windows, where a directory cannot be opened, the directory fsync is skipped); JvmStorage's lock(), once it holds the lock, deletes every temp file under its root and then fsyncs every directory under its root, the root included, and JvmStorage fsyncs the parent of every directory it creates, the root's included, so a key another process renamed into place before its parent's fsync is durable before a pointer names it (§6.5; test-plan.md (e), `JvmStorageTest`); delete() need not be durable; the lock lives under the reserved key `.lock`, which no path other than lock() ever opens, lists or deletes (names()/delete() exclude it), so within one class loader the POSIX fcntl lock cannot be dropped by a stray close; JvmStorage's ownership check, in lock(), compares the directory's unix:uid attribute with that of a probe file it creates under a temp name and deletes (the JVM has no getuid; a probe that cannot be deleted is STORE_UNREADABLE), and is skipped where the file system has no unix view; the root's mode is checked before the probe is written into it; every directory under the root, in lock()'s walk, must have the same uid and pass the same mode rule, checked as the walk enters it and so before the sweep deletes anything there, else STORE_UNREADABLE, so no one but the owner can swap a directory on a key's path for a link between a check and its use (`JvmStorageTest`, `JvmStorageLockTest`)
// jvmMain [0.3]: object JvmStorage { @JvmStatic @JvmOverloads fun directory(dir: java.nio.file.Path, ownership: OwnershipCheck = OwnershipCheck.STRICT, onNewerLayout: NewerLayout = NewerLayout.IN_MEMORY): RevoktStorage }   // Java sees (dir), (dir, ownership) and the full form, so a REBUILD caller spells out STRICT; does no I/O: start() creates the directory, through identity() and lock(), and close() releases it (`RevoktStorageTest`, `RevoktStoreTest`); every directory JvmStorage creates is rwx------ and every file rw-------; on POSIX the directory must be owned by the process uid and, under STRICT, not group/other-writable (OwnershipCheck.OWNER_OR_GROUP tolerates group-writable, the Kubernetes fsGroup case, documented in the README), else STORE_UNREADABLE and the instance runs on inMemory() for the life of the process (no read, no write, never chmod, never retried; the store lock is released and the identity deregistered, as for STORE_NEWER_LAYOUT, §6.5, and RevoktState.storageFallback = true; residuals: every start of such a process floors at its seed's watermark and syncs from its seed's `<ts>` each start (§7.1)); the lock is per directory while the layout is per channel, so two channels on one directory in two processes run the second in memory with STORE_LOCKED, and in one process the registry throws (use one directory per channel, and per copy of revokt); never share a directory across hosts (advisory fcntl over NFS); Windows: ATOMIC_MOVE over an open `current` is retried every 10 ms for up to 1 s, then the write throws (`JvmStorageTest`)
// revokt-android: AndroidStorage.noBackup(context, name) = JvmStorage.directory(context.noBackupFilesDir.toPath().resolve(name), STRICT, onNewerLayout = REBUILD) (one package owns its directory, so a higher store.version there can only be a Play rollback to an older binary, which must keep working: rebuilt from the seed with STORE_NEWER_LAYOUT); credential-encrypted, so unavailable before the first unlock: an instance started from a direct-boot-aware component gets STORE_UNREADABLE and runs on inMemory() until its process restarts; AndroidStorage.deviceProtected(context, name) is the recommended value for anything started before unlock (the data is public Mozilla data). Builder default: a fresh RevoktStorage.inMemory() at each build(), so two builds from one builder never share a store (the `storage` property is null until set; `RevoktBuilderTest`, `RevoktStoreTest`), meant for tests and 0.2; on AndroidPlatformTrust build() throws R STORAGE_UNSET unless storage was set, inMemory() included (an explicit inMemory() is a decision; the default would silently age the seed); on the JVM V IN_MEMORY_STORE_WITH_FETCHING_SOURCE warns, for the default and an explicit inMemory() alike (§4)
```

**The store** (§6.5).

**Layout over `RevoktStorage`'s key space.** Every key under `<dataset>/<channel>/` except `current` and
`updater.json` is named by the SHA-256 of its bytes, so a write there writes only the bytes its name promises and
nothing stored is ever changed into something else. **A file's name in a generation** is derived from its
§6.3-validated Remote Settings `attachment.filename`: the filename itself when it is at most 32 bytes (a C2SP filename:
1 to 32 bytes of `[A-Za-z0-9._-]`), otherwise its first 15 characters, `-` and the first 16 lowercase hex characters of
the SHA-256 of the filename's ASCII bytes (not `attachment.hash`), 32 characters in all, since §6.3 admits names of up
to 64 characters and C2SP up to 32. That name is the file's name in `index.bin` and `GenerationFiles.names`, derived
at load from the records; no key is named after an attachment. A seed's `attachments/<f>` entry keeps the attachment
filename f, is looked up by it ([seed-archive.md](seed-archive.md)) and is mapped by this rule at load. Two attachments that map to
one name fail the generation before any body is fetched: `SyncOutcome.FAILED` with `INDEX_INCONSISTENT`, and
`SEED_UNREADABLE` for a seed (`buildIndex` refuses it). 0.2's in-memory store keeps its generation directories with
`meta.json` until this layout replaces them in 0.3; no stored data depends on them. A dataset whose records carry no attachment (M2's `ONECRL`, [onecrl.md §2](onecrl.md#2-onecrl), and M3's `CT_LOGS`, [ct-logs.md](ct-logs.md)) has generation files,
`current` and `updater.json` only, with no blobs and no `index.bin`. Path segments for dataset and
channel are lowercase enum names with `-` for `_` (`ct-logs/all/`, `StoreLayoutTest`); persisted enum values are names, never ordinals:
- `store.version`: integer, `1` in 0.3, read before anything else, after the open's temp sweep (§3); the file holds
  ASCII decimal `[1-9][0-9]{0,8}` and nothing else, no newline (`StoreVersionTest`, `StoreVersionFuzzTest`); an empty
  store (its root holds no entry other than `.lock` and temp files) is initialised silently with `1`; a non-empty store
  with no `store.version` is not taken for a revokt store, since the root is the caller's directory: `STORE_UNREADABLE`,
  the instance runs in memory and the store is left untouched, as for one that does not parse or a read that throws
  (`StoreOpenTest`); a store with a **lower** version is rebuilt
  (`STORE_MIGRATED` warning, a planned migration, not a corruption alert, `storeFailures` unchanged; the rebuild deletes every key `names()` lists other than `store.version`, then writes `store.version`, then runs the start task as on an empty store, so no old-layout `current` or `updater.json` ever sits under the new version, and a rebuild that fails or is interrupted keeps the old version and runs again at the next start; a delete or write of the rebuild that throws is `STORE_UNREADABLE`; `StoreOpenTest`), never an error and never `NO_DATA` beyond what an
  empty store already implies; a **higher** version is `STORE_NEWER_LAYOUT` and follows the storage's `NewerLayout` (§3): `IN_MEMORY` (the `JvmStorage` default: a newer co-tenant's store is left untouched, the store lock taken by `start()` is released, the identity deregistered, and the instance runs on `inMemory()` for the life of the process, `RevoktState.storageFallback`, never retried, §3) or `REBUILD` (the `AndroidStorage` default: one package owns its directory and Android kills every process of the package on replace, so a higher version there is a rollback of the binary and is rebuilt exactly as a lower one); both arms `StoreOpenTest`, the fallback's in-memory install `CrliteRuntimeStoreTest`.
- `<dataset>/<channel>/blobs/<sha256>` (64 lowercase hex): every attachment, full or delta, under the SHA-256 its
  signed record gives, re-hashed against its key on every read. An install reuses a stored blob that re-hashes (and,
  [M2] for an `INTERMEDIATES` record, has its signed `size`) and rewrites one that does not with the verified bytes (`storeFailures++`), so a daily delta install writes only its new
  deltas and a bit-rotted blob is never decoded (`StoreLayoutTest`, `CrliteDeltaSyncTest`, `StoreModelTest`'s I6).
- `<dataset>/<channel>/generations/<sha256>` (64 lowercase hex): the **generation file**, one per generation, named by
  the SHA-256 of its own bytes and re-hashed against its name on every read (`GenerationFileTest`,
  `GenerationFileFuzzTest`). It is a JSON object in the engine's canonical encoding, read strictly, and only when its
  bytes are exactly the canonical encoding of what it decodes to (no other member, none twice, no whitespace, keys in
  order), so a change to the canonical encoder's output makes stored generation files unreadable and needs a
  `store.version` bump: `generationVersion` (`1`), `dataset`, `channel` (absent for a dataset with no channel, B156),
  `freshness`, `seedFormat` (present exactly for a seed's generation: one whose `freshness` is `SEED_SIGNED_TIME`, and
  [M2] a seed's `ONECRL` generation, whose `freshness` is `LAST_VERIFIED_POLL`, [onecrl.md §2](onecrl.md#2-onecrl)), `signature` (lowercase hex of the
  raw r‖s pair that verified, any non-empty even length, §7.1), `signerLeafSha256` (lowercase hex), and `records`, the
  verified collection payload `{"data": every channel's records sorted by id, tombstones removed, "last_modified":
  "<ts>"}`, whose canonical serialisation is the signed bytes (the seed's `records.json`). The rest is derived from
  `records` and the channel at load and never stored: the placed filters and their names, each blob's hash
  (`attachment.hash`), `generationId` (`"<ts>/<last placed record id>"`), `sourceTimestampMillis` (`<ts>`) and
  `format` (the full filter's encoding, read from its blob; each filter is read in its own, so a channel may mix
  encodings, as Firefox's cert_storage and upki allow). A `channel` mismatch, or a `generationVersion` this binary does
  not read, is no generation. Identical inputs give identical bytes and so the same name: an install of a generation
  already stored writes no new file, while a collection re-signed under one `<ts>`, or a seed and a sync of one `<ts>`,
  gives another file. **The size cap** is the configured `maxJsonBytes` plus 64 KiB, checked before the write and at
  every read. An install whose file is over it is `FAILED` with `STORE_FAILED` before the file is written,
  `storeFailures++`, logged at `WARN` naming `maxJsonBytes`, and retried under backoff until the cap is raised; the cap
  at read is the reading process's, so a file written under a higher cap than a later process's is a failed load
  there. A `_since` changeset is merged over the served generation's `records`; the whole collection, fetched with no
  `_since`, is verified as served.
- `<dataset>/<channel>/current`: the pointer `{"live": <name>, "previous": <name>}`, each a generation file's name,
  read strictly: a JSON object of `live` and an optional `previous` and no other member, anything else being
  malformed. It is written last in an install, only to a generation this process has loaded back, and it is the one
  write that makes a generation live. A damaged name fails the strict read or names a key that no stored file hashes
  to, so the pointer has no checksum of its own; an intact but stale `current` (restored from a backup, or a write the
  storage acknowledged and lost) serves its older generation until the next install, under the floor of §7.1.
  `previous` is only ever a generation that passes Load's steps 1 to 3 (below), so recovery never falls to one that
  cannot load; a candidate that does not counts a store failure. **The new `previous` is the first candidate other
  than the new `live` that passes of: the generation the engine served before the install, then the old `live`, then
  the old `previous`**, each read once (why served first: [core-rationale.md §6.5](../design/core-rationale.md#65-store-persistence-and-seeds)). When an install flips beside a
  malformed pointer, its only candidate is the generation the engine served; a fresh loader has no `previous`
  (`InstallTest`, `CrliteDeltaBaseTest`, `StoreModelTest`'s I1 and I2).
- `<dataset>/<channel>/updater.json`: **the rollback watermark is per dataset and channel, stored once outside the per-source map** (while a generation is live the floor is the higher of the watermark and the live generation's timestamp, §7.1, so a malformed file, whose dataset-level members are read as absent and count a store failure, reopens no rollback; with no generation loaded, none stored or every stored one absent or malformed and never a read that threw, the watermark is not read, and the install sets it to its `<ts>`) together with `seedInstalledAtMillis` (written with the watermark when the seed install flips the pointer) and a dataset-level `datasetLastAttemptAtMillis` (written at the end of every sync whatever its outcome, except a sync whose read of
  `updater.json` threw, which writes nothing; the §8 `STALE` gate; the loader evaluates the gate when it writes this file and carries the boolean in the published `DataState`, internal field, so handshakes read the snapshot only, never the store) and, [M2] for a `LAST_VERIFIED_POLL` dataset, a dataset-level `datasetVerifiedPollAtMillis` (written by every install and every `UNCHANGED` whose changeset verified the generation `current` names as `live`, [intermediates.md](intermediates.md) "Freshness", as the local time, and by a seed's install as the seed's signed `<ts>`, [onecrl.md §2](onecrl.md#2-onecrl); a verified poll also stamps its source's `lastVerifiedAtMillis` with that time; a load reads it as the age of the pointer's `live` only while the configured source's `lastVerifiedLastModified` is that generation's signed `<ts>` and its `lastVerifiedAtMillis` is the poll time, and otherwise ages a generation from its signed `<ts>`, B169), and a dataset-level `datasetLastSuccessAtMillis` (written in that same write by every `INSTALLED` or `UNCHANGED` sync, a seed re-check's included, and by `SKIPPED` with `ROLLBACK_REFUSED`, which the schedule also counts as a sync that did not fail, and by no other; §5.1's due-time gate; `SyncGateTest`) (while a generation is live, a changeset installs only if its timestamp passes the dataset watermark, whichever source delivered it, so a relabelled `sourceId` on a private mirror cannot start a fresh watermark and roll back); the per-source map is keyed by a **stable source id** (not the URL, so overriding a
  base URL keeps the cursor): `lastVerifiedLastModified` (the cursor; `_since` is the served generation's own `<ts>`, §7.1),
  `lastVerifiedAtMillis`, `lastAttemptAtMillis`, `backoffUntilMillis` (clamped to now + `MAX_BACKOFF` on write and again on read, so a clock that was far ahead at write time cannot leave a years-long backoff),
  `consecutiveFailures`; written atomically. [M2] The source has one backoff and one `consecutiveFailures` (§7.1
  "Datasets in one sync"): a sync writes the same `backoffUntilMillis` and `consecutiveFailures` into the source's
  entry of every dataset's `updater.json`, and the next sync reads the latest backoff and the highest count any of them
  holds, so a file a crash left behind never shortens a backoff (B156). A sync whose read of `updater.json` throws
  writes nothing to it: no attempt is recorded, `consecutiveFailures` does not rise and no backoff is written;
  `storeFailures` is the only persisted signal (the sync still returns `STORE_FAILED`). **The cursor, `lastVerified*`
  and the watermark advance only after the pointer flip of a successful install**, or in a repair at that install's
  `<ts>`; a failure-path write (`consecutiveFailures`, `backoffUntilMillis`) leaves those three untouched. `UNCHANGED`
  against the served generation, when the file's cursor or watermark is behind `<ts>`, rewrites it as the install of
  `<ts>` does, from a changeset that verified (no `If-None-Match` is sent then, §7.1; repairing a crash between flip
  and write; `StoreCrashTest` row 4); otherwise `UNCHANGED` writes only the
  attempt fields, the `consecutiveFailures` reset and the backoff headers' effect (§7.1). The
  delta base and parent are the served generation's file, read through Load at each sync, never this file;
  when it does not load, the sync fetches the whole collection, `storeFailures++`.

**Load** (one function for the `start()` recovery chain, an install's load-back and the adopt scan). To load the
generation `H`:
1. read `generations/H`, check the size cap, re-hash it against `H` and parse it, with this dataset and channel and a
   `generationVersion` this binary reads;
2. schema-check `records` for the channel (`CrliteSchema`, capped at `MAX_CHANGESET_RECORDS`) and place the filters
   (`buildIndex`'s placement, [seed-archive.md](seed-archive.md)); [M2] an `INTERMEDIATES` generation's steps 2 to 4
   are [intermediates.md](intermediates.md)'s, and an `ONECRL` generation's step 2 checks `records` under
   [onecrl.md §2](onecrl.md#2-onecrl)'s record rules, with no cap but the size cap, its steps 3 and 4 being void; [M3] a `CT_LOGS` generation's step 2 checks
   them under [ct-logs.md](ct-logs.md) "Records", its steps 3 and 4 being void too;
3. read each placed filter's blob, check that it has its record's `attachment.size` and re-hash it against
   `attachment.hash`;
4. rebuild `index.bin` with `buildIndex` (≤ 1 MiB, §3.2) and build `GenerationFiles` under the derived names, from
   the very bytes step 3 re-hashed and with those hashes, so only `index.bin` is hashed again; a blob changed after
   step 3 is refused by the next load's step 3 (`StoreLoadTest`, `GenerationFilesCheckedTest`). At
   `start()` `buildIndex` reads each placed filter's coverage alone, the first field after the 2-byte prefix in v3
   and v4 (§6.3), under §6.3's rules for it, which gives the index the whole decode gives for every filter that decodes
   (`BuildIndexTest`, `ClubcardCoverageFuzzTest`); `prepare` is then the one decode of each filter, and a filter whose
   coverage reads but whose rest does not decode fails the `prepare` (`StoreLoadTest`). A
   stored generation with a filter in a format the engine does not list fails its load before `prepare` (§3.2,
   `StoreLoadTest`), as it fails an install. The adopt scan decodes every
   filter whole (rule (b), below), and an install keeps the index it built from its own whole decodes.

**Read caps.** Every store read has a cap, applied while reading: a generation file its size cap, a blob its record's
signed `attachment.size`, which it must also have exactly, a CRLSet CRX `maxCrxBytes`, `current` and `updater.json` `MAX_JSON_BYTES`, `store.version`
its 9 digits. A longer file is malformed, or for a blob a mismatch, so what follows a damaged file (`previous`, the
seed, a rewrite of the blob) is still tried (`OversizedStoreFileTest`).

Any failure is a failed load, counted once (`storeFailures++`; `StoreLoadTest`); why steps 1 and 3:
[core-rationale.md §6.5](../design/core-rationale.md#65-store-persistence-and-seeds). **The store is trusted at the OS level**: a load does not re-verify the signature (the seed
is verified, since it ships inside the artifact, and so is a generation the adopt scan adopts, below); `JvmStorage`
enforces ownership and owner-only write permission on POSIX, a temp file sits in its key's directory, named by the key's last segment, `~` and
32 random hex digits; `~` is outside the key alphabet, so no temp name is a key and `names()` never lists one; no symbolic link below the store's real root is
followed, and one in a key's path fails closed (§3), and only the lock holder reads or writes the store.
**Order of an install** (an *install* anywhere in this document means this whole sequence): the bodies, **one at a
time** (for each placed attachment a stored blob that re-hashes is reused; otherwise the body is fetched, or read from
the seed archive, hashed against its signed record, written and dropped) → build `index.bin` (≤ 1 MiB, §3.2; every
placed filter decoded whole, so one that does not decode fails a sync with `FILTER_UNREADABLE` and a seed with
`SEED_UNREADABLE` before the generation file is written, `CrliteSyncFailureTest`, `SeedLoaderTest`) → the
format check (on every placed filter, the full and each delta, each in its own encoding; a filter whose encoding the
engine does not list fails the install, `FAILED` with `FORMAT_UNSUPPORTED`, §3.2, the previous generation stays live,
and nothing is offered to `prepare`) → write the generation file (the cap first; not written again when its key holds a
file that re-hashes) → load it back (Load's steps 1 and 3, keeping the `index.bin` just built, which derives from the
same records and the same re-hashed bytes) → `prepared = engine.prepare(files)` (validates and decodes into a
generation no evaluation can read yet, the install's only decode of the filters, while the `index.bin` build before it
decodes each for its coverage; a throw, or a generation of another id, is `SyncOutcome.FAILED` with `ENGINE_FAILED`,
`storeFailures++`, and the published snapshot is untouched; the same holds for every
`prepare`, the seed's and the `start()` recovery chain's included, where a failure is the corresponding load failure,
`SEED_UNREADABLE` for the seed; the loader never queries the prepared state: test-plan.md §9.3's engine probes check
each engine's answers in CI instead) → read `prepared.coverageEndMillis` (a non-fatal throw is null; a fatal one fails
the install, stays fatal and is never a refused candidate) → a seed's `ONECRL` writes (onecrl.md §2) → publish the
generation snapshot that holds `prepared` under its id (`generationEpoch++`; this one write is the install's commit: an
evaluation reads the old generation, coverage and epoch or the new ones, never a mix, `OneGenerationTest`). A failure
before evaluations can read that snapshot closes `prepared` and leaves the old snapshot served; one after it, a throw
on the publish's own way out included, leaves the new one served and never closes it (spec §3.2 "Ownership"): a throw
of the publish or the flip leaves the pointer as it was, one of the `updater.json` write leaves it flipped
(`InstallTest`). The install's result keeps the first fatal error it met: a later one, or a throw of discarding
`prepared` or of logging that, does not replace it, and one met while discarding `prepared` is the install's failure
(`INTERNAL_ERROR`; `InstallFatalTest`) → flip the pointer → write `updater.json` → prune (below) (`InstallTest`, its
order trace). **A failed install deletes nothing**, and the next attempt reuses its blobs and generation file by name
(a changeset retried under backoff is the common case). What it wrote new, and no stored generation named before, is
named by no pointer unless only the `updater.json` write failed, after the flip; the next prune deletes what stays
unnamed. A blob it shares with the live generation stays named by that one (`InstallTest`, `StoreCrashTest`).
**A late archive fault**: a
seed's install writes each body as its blob once it matches its signed size and SHA-256, before the archive has been
read to its end and closed. This is safe, since a blob's name is the hash of its bytes and only the pointer makes a
generation live. An archive that then faults is `SEED_UNREADABLE` and writes no generation file, `current` or
`updater.json`; the blobs already written stay. Each is either one no generation file names, or one a stored generation
names that was missing or malformed, now holding the bytes its name promises. So a late fault may make a stored signed
generation loadable again, an older one `current` names or a newer one a later load may adopt under rule (b)'s own
checks (below), but it never makes a new generation live. A malformed blob rewritten this way is one store failure,
counted once by that load whether or not the archive then faults, since the repair leaves no later load a fault to
find; writing a missing one counts nothing of its own. Blobs no generation file names go at the next prune, which `start()` never runs,
so a seed-only instance keeps them until a re-check installs; the same archive faulting again reuses them and writes
nothing (`SeedLateFaultTest`, `CrliteRuntimeAdoptTest`; B176). The loader keeps the name of
the served generation beside the snapshot. **The re-flip**: a sync whose verified `<ts>` is the served
generation's (`UNCHANGED`) while `current` does not name that generation as `live` (a flip that failed after
the publish, or a pointer that does not read) flips `current` to `{live: the served file, previous: per the candidate
rule above}`, once the served file and its blobs pass Load's steps 1 to 3, with no fetch, no `prepare` and no publish;
a `current` whose `live` is newer than the served generation and passes Load's steps 1 and 2 (one the start task fell
back from) is left as it is, so a re-flip never moves the pointer back (`CrliteSyncFailureTest`).
Else the **heal-install** installs the collection as served, reusing every stored blob and file that re-hashes
(Firefox re-imports a full changeset alike, Appendix A); its publish keeps the served `generationId`. Both are store
repairs that stay `UNCHANGED` (the served generation does not change) and write `updater.json` as the install of that
`<ts>` does (cursor, `lastVerified*` and watermark at `<ts>`), and heal flips: no prune follows
(`CrliteSyncFailureTest`'s re-flip cases assert `UNCHANGED`; `CrliteDeltaBaseTest`, `StoreModelTest`'s I2). A repair
that fails is `FAILED` with its failure, as an install's is. A sync-time `prepare()` throw increments `storeFailures`
and is `SyncOutcome.FAILED` with `ENGINE_FAILED` (cursor and watermark do not advance, so the same changeset is retried
under backoff); a store write or pointer-flip failure during an install is `FAILED` with `STORE_FAILED`
(`storeFailures++`). Decision step 7 queries only the generation its snapshot holds, and nothing when it holds none;
`CrliteQueryResult.NO_DATA` from that generation is reported as `ENGINE_ERROR(ENGINE)`, never as nothing, so an
injected engine's fault is visible, not silent (in `DEFAULT` it allows, loudly). **Every loader task catches
`Throwable`**: an `OutOfMemoryError` during an install is `SyncOutcome.FAILED` for that sync, `storeFailures++`;
nothing escapes the loader thread.
**Prune** keeps the generation files the pointer names, every generation file newer than its `live` that passes
Load's steps 1 and 2 (an install interrupted before its flip, when an older one installed afterwards with no
generation loaded, §7.1), and the blobs those files name; it deletes every other key under `generations/` and
`blobs/`, generation files first (the reverse of the write order, so that while deletes keep their order every
generation file on disk names only blobs on disk). It runs only as the last step of an `INSTALLED` sync install (the
air-gapped `sync()` of a replaced seed included, §4) whose pointer read `Found` before the install, with every
generation it named passing Load's steps 1 and 2; never after a failed install, after a flip that healed a malformed
pointer, after any seed load at `start()`, or at `start()` itself, where the only unnamed keys are those an
interrupted install left for the next sync to reuse. It deletes nothing, with `storeFailures++` and a `WARN`, unless
the pointer then reads back as the install's `live` with every generation it names passing Load's steps 1 and 2, and
nothing, likewise, when any read it makes throws (`names()`, `current`, or any generation file, a newer one's included),
since every read comes before its first delete, while a file that reads and fails Load's steps 1 and 2 stays
deletable; a blob that fails its re-hash does not stop it, since its name is known and kept, and the next install
rewrites it (`StoreLoadTest`; `StoreModelTest`'s I2, I7 and I8, its throw at the n-th storage operation landing on
prune's reads). So
nothing is deleted beside a pointer, or a pointed generation, that does not read (DIVERGENCES T2). Deletes need no
durability: a key a crash brings back is named by no pointer and goes at the next prune. One loader dispatcher runs
every install, the seed load and prune, so no prune falls between an install's first write and its flip; the engine
never reads the store after `prepare` (§6.4: no mmap), so deleting a served generation's keys cannot break serving.
**Crash recovery at `start()`**: `live` → `previous` → seed (per the §5.1 rule and the seed-load rule, below) →
nothing, each failure counted once (`StoreCrashTest`, one test per crash point; `StoreModelTest`'s I1). The chain decides on Load's step 1, each candidate's `<ts>` against the seed's, and
loads in full only the generation it serves, falling down the chain when that load, or the `prepare` after it, fails
(a filter that does not decode past its coverage, `StoreLoadTest`); a fatal error (spec §5.5) of either ends the store
step and the start attempt with it instead: no later candidate, seed or part is tried, nothing more is written, and a
`prepare` failure is still counted (`FirstFatalStepTest`); a stored generation older
than the seed is therefore not decoded at `start()`, and damage to it is counted only when the seed's install reads
it as a `previous` candidate. A blob or generation file is durable before the pointer names it, and only prune
deletes, so a `current` that reads names a generation whose file and blobs are on disk; only damage breaks that, and
the load then falls down the chain. A seed's `ONECRL` writes (spec §4) are not atomic together on disk: after a write
that fails, as a file write does under `close()`'s interrupt, or a crash, what is left is some leading part of them, the
last of which may be visible although it was reported failed. The next start recovers from it by the rules of this
section, for each dataset: the chain above from the pointer, rule (b)'s adoption of an unpointed generation newer than
the seed, or the seed's install. A pointed generation not older than the seed is served with nothing written (rule
(a)), so its `updater.json` may be absent or older until a sync writes it (`OneCrlSeedInterruptTest`). Install-time
memory peak
≤ 3× resident + one body, and beside it each replaced generation an evaluation still running has read, which stays in
memory until the last such evaluation ends; decoded immutable filters are shared across generations by
`GenerationFiles.sha256(name)`; decoding uses bulk
`ByteBuffer.asLongBuffer().get(LongArray)`. Allocation budgets per decoder: filter ≤ len + 1 MiB +
entries × 128 B; JSON ≤ 20·len + 64 KiB on any input, asserted on every fuzz and replay input, and ≤ 4·len + 64 KiB on
Remote Settings data, asserted on named fixtures (a committed CRLite-shaped changeset, and the pinned corpus's real
Remote Settings changeset in the corpus tier; why two JSON bounds: [core-rationale.md §6.5](../design/core-rationale.md#65-store-persistence-and-seeds)); DER ≤ 2·len + 64 KiB, each input measured on its second decode on the same thread
(the parser keeps no state across calls, so the second decode carries every buffer it uses; `DerAllocationTest`); asserted in the §9.1
replay by `com.sun.management.ThreadMXBean.getThreadAllocatedBytes` deltas (HotSpot), after one warm-up decode, on the same thread,
of a fixed small document that contains every value kind (for example `{"a":[0,-1.5e3,18446744073709551616,"é😀\u00e9\ud83d\ude00",true,false,null,{}]}`, covering exponents, negative and beyond-`Long` numbers, multi-byte UTF-8 and `\u` escapes with a surrogate pair), and of one fixed rejected input such as `[`
(the error path loads its own classes), so that per-process class loading does not count; every buffer a decoder keeps across calls counts toward its budget. The
transient worst case is therefore about 20 × `MAX_JSON_BYTES` (80 MiB at the default cap) for a changeset, which is
decoded before its signature can be checked (the signature is over the canonical form of the decoded records) and is
accepted: every loader task catches `Throwable`, an `OutOfMemoryError` included (above); a seed's `records.json` is verified as raw bytes
(the seed verifier hashes the file unchanged) **before** it is decoded: the signature over the file and the x5u chain to
the pinned content-signature root (signatures, names and every check except validity periods) pass first, and validity
periods are then checked at the decoded `<ts>` (§7.2), so only JSON signed under Mozilla's root is decoded inside
`start()`. The budgets are measured on HotSpot only; ART is not asserted.


**Seed-load rule** (the seed always leaves a live generation behind; `SeedLoaderTest`, `SeedLoaderStoreTest`,
`SeedAdoptTest`). The store is read first: a read that throws fails the load with nothing written (`STORE_FAILED`); a
malformed `updater.json` reads as absent. Each store fault is counted once, where it is found. A seed load at
`start()` never prunes and never deletes. At `sync()`'s seed re-check (§4) every `updater.json` the load writes
records the attempt, and its install prunes as a sync install does (`CrliteRuntimeSeedSyncTest`).
- **(a) A trustworthy pointer**: `current` reads, its `live` passes Load's steps 1 and 2, and, when it is not older
  than the seed's `<ts>`, it loads. When the served generation is not older than the seed, the seed is
  skipped and nothing is written; at `sync()`'s re-check, only the attempt and the success (`CrliteRuntimeSeedSyncTest`, `SyncGateTest`). Otherwise
  the seed installs.
- **(b) Anything else** (no pointer, a malformed one, or a `live` that does not load): **the adopt scan**. Every key
  under `generations/` whose last segment is 64 lowercase hex characters goes through Load's step 1, and a file that
  fails it counts one store failure, unless the same start already counted it (a `live` or `previous` the chain failed
  to load is passed over, never counted twice). The candidates are the files whose `<ts>` is newer than the seed's and not older
  than the served generation, the `previous` the chain fell back to apart (it stays
  served, and the scan passes over it without counting it); from the newest down, ties broken by name, each runs Load's steps 2 to 4, every filter decoded whole rather than read for its
  coverage alone, so no generation `prepare` would refuse is adopted (`SeedAdoptTest`), and,
  when its `signerLeafSha256` is the SHA-256 of the seed's verified leaf, its `signature` must verify over the
  canonical serialisation of its `records` (a generation signed by another leaf is trusted at the OS level, as every
  stored generation is). The first that passes is adopted in the install's order, at `start()` and at `sync()`'s
  re-check alike: it is served first (Load, `prepare`, publish), and only then is `current` flipped to
  `{live: <it>, previous: per the candidate rule, the generation served before first}` and `updater.json` written from
  the record read (an absent or malformed one replaced) with its watermark raised to max(the stored watermark, the
  adopted `<ts>`); nothing else is written, and the seed is not installed. A serve that fails counts one store failure
  and writes nothing, so the store never names a generation the engine refused: at `start()` the scan goes on to the
  next candidate, then to the seed, and the refused generation is no `previous` of that start's flips and installs
  nor its chain's fallback, its file kept; at the re-check the load fails and the next re-check runs rule (b) again.
  `close()`'s cancellation is read between the adoptee's `prepare` and its publish, as an install's is (§5.1 outcome
  (i)): seen there, nothing is published or written and no further candidate is tried. The flip refuses a target that
  no longer reads through Load's steps 1 and 2, before either write. A fatal error of the serve at `start()` ends the
  store step and the start attempt with it (`SeedAdoptTest`, `CrliteRuntimeAdoptTest`, `CrliteRuntimeSeedSyncTest`,
  `OneCrlSeedTest`). Each candidate that fails counts one
  store failure; a file not newer than the seed is not counted. With none to adopt, a generation the engine serves
  that is newer than the seed (or, for the `previous` the chain fell back to, not older) is kept and the seed skipped. Otherwise the seed installs, reusing every stored blob that
  re-hashes, and its flip heals the pointer (`SeedAdoptTest`, `CrliteRuntimeStartTest`, `StoreModelTest`'s I10).
  At the re-check the generation the engine serves is no
  candidate: when it is not older than the seed and passes Load's steps 1 to 3, `current` is re-flipped to it as the
  sync's re-flip does, with no `prepare`, `UNCHANGED`; an equal one that fails them is installed over by the seed
  (`CrliteRuntimeSeedSyncTest`).
- A seed's install writes `updater.json` in its own write with `seedInstalledAtMillis` and the watermark: beside a
  loaded generation (a trustworthy pointer, or one the engine serves) the higher of the stored watermark and the seed's
  `<ts>`; with none loaded the seed's `<ts>`, lowered if the stored one was higher, as Firefox's floor after a dump
  import is the dump's timestamp (§7.1).
