# Ciphra Architecture

This document describes the system as it exists (v0), plus the
constraints that shaped it. Decisions with alternatives worth recording
live in [docs/adr/](docs/adr/).

## Crate layout

| Crate | Role | Depends on |
|---|---|---|
| `ciphra-storage` | Durable ordered key-value store: WAL + in-memory BTree | — |
| `ciphra-crypto` | Primitives (SHA-256, HMAC, HKDF, PBKDF2, ChaCha20-Poly1305), key hierarchy | — |
| `ciphra-sql` | Lexer, recursive-descent parser, AST | — |
| `ciphra-engine` | Catalog, row codec, executor; the only place plaintext and ciphertext meet | storage, crypto, sql |
| `ciphra-net` | Remote-storage protocol: blind server + client (ADR-0003) | storage, crypto |
| `ciphra-server` | Server binary — stores sealed bytes; holds only the transport identity | net, storage, crypto |
| `ciphra` | CLI / REPL binary | engine, migrate |
| `ciphra-ffi` | C ABI over the engine (`cdylib`/`staticlib`); the core language drivers link against | engine |
| `ciphra-migrate` | Translate a MySQL (`mysqldump`) file into Ciphra-dialect SQL | — |
| `ciphra-testutil` | Test-only temp-dir helper | — |

`ciphra-server` depends on `ciphra-crypto` only for the transport
identity used by the handshake. It never receives the database
passphrase and never derives a data key, so it cannot decrypt stored
rows. The three foundation crates are deliberately independent of each
other; `ciphra-engine` is the composition point. This keeps the trusted
computing base explicit: anything that can see plaintext lives in
`ciphra-engine` and `ciphra-crypto`.

## Storage engine (v0)

A single write-ahead log plus an in-memory `BTreeMap`.

- Record: `crc32(payload) | len | payload`; a payload is one put/delete
  or a *batch* of them (`Storage::commit`), which is how the engine
  writes every SQL statement: one WAL record, one fsync, and — because
  the whole batch sits under one checksum — all-or-nothing replay.
  A mutation that returned `Ok` is durable.
- On open the log is replayed; a checksum failure or truncated record
  marks the torn tail from a crash, which is cut off.
- `compact()` rewrites the log to the live state via tmp-file + rename.

Chosen for correctness-first simplicity: the API (`put`/`get`/`delete`/
`scan_prefix`) is the contract; memtable+SSTable/LSM layering, MVCC and
concurrent access replace the internals later without touching callers.

## Cryptography

### Key hierarchy

```
passphrase ── Argon2id(salt, m, t, p) ─────────────► MasterKey   (memory only)
              (PBKDF2-HMAC-SHA256 for pre-Argon2 databases)
MasterKey  ── HKDF-SHA256("catalog")               ──► catalog key
MasterKey  ── HKDF-SHA256("table:<name>")          ──► per-table key
MasterKey  ── HKDF-SHA256("canary")                ──► canary key
MasterKey  ── HMAC(HKDF("tag:table-name"), name)   ──► opaque table tag (16 bytes)
```

- The salt and KDF parameters are recorded as a plaintext entry inside
  the WAL (they are not secret; tampering only yields BadPassphrase
  because the canary stops decrypting). An existing database always
  opens with the parameters it was created with; legacy sidecar
  `ciphra.keyparams` files are migrated on open. Argon2id defaults:
  19 MiB, t=2, p=1 (OWASP).
- A sealed canary value is checked on open so a wrong passphrase fails
  fast and loudly, instead of surfacing as "corrupt data" later.

### Key rotation

`Engine::rotate_to` (CLI: `--rotate-passphrase`) re-encrypts the whole
database under a new passphrase and KDF: everything derived from the
master key changes — sealed values, table tags, index value tags — so
the keyspace is rebuilt into a scratch WAL, which then replaces the
live one with a single atomic rename. A crash before the rename leaves
the old database untouched (the scratch directory is swept on the next
open); a crash after it leaves the new database complete. Keeping the
KDF parameters inside the WAL is what makes the database a single file
and the swap atomic.

### Audit chain

Every mutating statement appends a sealed entry to a hash chain:
`root_i = SHA-256(entry_i)` where the entry contains the previous root,
a sequence number, a timestamp, the statement kind, the opaque table
tag and a digest over the statement's sealed writes. The entry commits
in the *same atomic batch* as the data it describes, so history and
data cannot disagree. Entries contain no user plaintext — a published
root cannot be used to brute-force secret content.

What it adds on top of AEAD: per-value encryption already stops
*modification*, but an attacker with file access could still delete
whole WAL records or roll the entire file back to an older valid state.
The chain makes both evident: `.audit verify` recomputes the chain from
genesis (catching deletion, reordering and splicing), and comparing
`.audit root` against an externally recorded `(seq, root)` pair catches
whole-file rollback — the one check that inherently needs a reference
point outside the attacker's reach. Key rotation carries the chain
across (roots are over plaintext entries, so re-sealing preserves them)
and records itself as a ROTATE entry.

The on-disk log is a linear hash chain, and a Merkle tree is computed
over the same entry leaves (domain-separated: `0x00 ∥ entry` for leaves,
`0x01 ∥ left ∥ right` for nodes, so a leaf can never be reinterpreted as
a node). This adds structure above the chain without changing any
on-disk entry: `.audit prove <n>` produces an O(log n) inclusion proof —
the sibling hashes from entry *n*'s leaf up to the Merkle root — and
`verify_inclusion` checks it with only the entry and the root, no
database or passphrase. A lone node at an odd level is promoted
unchanged.

**Signed roots (post-quantum).** `.audit sign` signs the current
`(seq, root)` with ML-DSA-65 (FIPS 204). The signing key is derived
deterministically from the passphrase (`derive_seed` → ML-DSA keygen),
so it is reproducible and never stored; the public key is published
once. This upgrades rollback detection from "compare against a value you
recorded" to "verify a signature anyone can check" — the verifier needs
only the public key, not the passphrase or the database, and a quantum
adversary still cannot forge a signature over a rolled-back root. The
message is domain-separated (`"ciphra/audit-root/v1" ∥ seq ∥ root ∥
merkle_root`), so one signature authenticates both the linear head
(whole-history rollback) and the Merkle root (individual inclusion
proofs).

### Sealing

Envelope: `nonce (12, random per seal) | ciphertext | tag (16)` using
ChaCha20-Poly1305 (RFC 8439). The AAD is the full storage key of the
object (e.g. `r\0users\0<rowid>`), which binds every ciphertext to its
location: an attacker who can edit the files cannot swap row 5 into row
7, move a row between tables, or replay an old catalog entry without
the tag check failing.

What is sealed: every stored value — rows, table schemas (including
the table name and column names), and row-id sequences. Each sealed
object is opened with an AAD of `storage key ∥ generation`, and the
generation itself lives in a sealed sidecar.

Nonces are 96-bit random per seal (from the kernel CSPRNG), so a table
key is safe up to roughly the birthday bound — on the order of 2³² seals
per key before the collision probability becomes non-negligible. Key
rotation resets this. Very large single tables that approach that many
row writes under one key are the case to watch; a per-key seal counter
(or XChaCha's 192-bit nonce) would remove the bound and is the planned
hardening if it becomes a practical concern.

### Table tags

Storage keys cannot contain random nonces (lookups must be repeatable),
so tables are addressed by a deterministic keyed tag:
`HMAC-SHA256(master-derived tag key, table name)`, truncated to 16
bytes. Without the master key a tag reveals nothing about the name; the
only leakage is equality (the same table always maps to the same tag
within one database). The real name is recovered by decrypting the
catalog record, which is how `.tables` works.

### Queryable encryption: three mechanisms, three leakage profiles

| Mechanism | Serves | On-disk leakage |
|---|---|---|
| Forward-private SSE (PK + `CREATE INDEX`) | `WHERE col = x` | keyword equality of inserts; past search tokens do not match future labels |
| Sealed range blob + FH-ORE tokens | `< <= > >= =` comparisons | blob size; ORE bucket occupancy (equal-frequency) and randomized tokens |
| Full scan (always available) | everything else | none |

Legacy deterministic value tags remain readable for databases written
before forward-private SSE. New writes use keyed BLAKE3 labels derived
from a per-keyword counter.

The sealed range index is one sorted `(value, row id)` list per column,
kept entirely inside a single ciphertext. Because the ordering lives
*inside* the envelope, disk shows nothing an OPE/ORE scheme would leak
— no order, no equality. The price is honest too: every mutation of the
column re-seals the whole blob (O(n) write amplification), which is the
right trade for small-to-medium tables; chunked sealed pages are the
planned upgrade for large ones. Queries pay one blob decrypt and then
fetch only matching rows. Indexes of both kinds are opt-in per column,
never created silently.

### Transport security (hybrid post-quantum)

Remote connections (`ciphra-server` ↔ `ciphra --remote`) open with a
hybrid handshake and are encrypted thereafter. Three shared secrets are
mixed so the channel holds if *any* one primitive survives:

- **dh_e** — ephemeral×ephemeral X25519: forward secrecy.
- **dh_s** — client-ephemeral × server-static X25519: authenticates the
  server (only the holder of the pinned static key derives it). The
  server prints this static key; clients pin it with `--server-key`.
  Without a pin the channel is still encrypted and post-quantum but
  unauthenticated (MITM-exposed) — and says so.
- **ss_pq** — ML-KEM-768 (FIPS 203): post-quantum confidentiality,
  defeating harvest-now-decrypt-later.

`channel_key = SHA3-256("ciphra/transport/v2" ∥ dh_e ∥ dh_s ∥ ss_pq ∥
transcript ∥ server_static_public)`. An all-zero X25519 result or a
non-canonical ML-KEM encapsulation key aborts the handshake. Each
direction then seals frames with ChaCha20-Poly1305 under its own subkey
and a monotonic counter nonce, so reordering or replay fails
authentication. The static transport key authenticates the server but
**cannot decrypt stored data** — it is unrelated to the
passphrase-derived data keys, so the server stays blind (ADR-0003).

When the server is started with an access token, the client must present
that token after the handshake and before any storage opcode. Binding
off loopback without a token is refused. The token is not a data key.

Each sealed object has a generation stored in a separate sealed sidecar
and included in the object's AAD. Replaying an older envelope of the
same key fails to open. The audit head commits to the set of live
generations, and opening a database recomputes that commitment.

Remote mutations carry the storage epoch the client last observed. A
stale epoch is rejected, so two clients cannot silently overwrite each
other's commit.

Honesty note on ML-KEM and ML-DSA: both are implemented from the clean
FIPS 203 / FIPS 204 formulations. Internal checks still pin the NTT
against a schoolbook convolution. In addition, `cargo test` checks one
NIST ACVP vector each for ML-KEM-768 keygen and encapsulation and for
ML-DSA-65 keygen and deterministic signing. That is a sample, not the
full ACVP set.

### Replication (log shipping)

A follower opens the same sealed transport and sends one `SUBSCRIBE`
opcode. The leader, holding its state lock, does two things atomically:
captures a snapshot of every sealed pair at the current commit sequence,
and registers the follower's channel. Because both happen under one
lock, no commit can slip into the gap — the first live batch a follower
sees is always `snapshot_seq + 1`, with no loss and no duplication.

The follower then applies the snapshot as a state replace (local keys
absent from it are deleted) and, from there, applies each streamed batch
in commit order, mirroring the leader's sequence number. Every mutation
on the leader — `PUT`, `DELETE`, `COMMIT` — is broadcast to subscribers
as the same sealed batch bytes it just committed; a subscriber whose
channel has closed is dropped on the next broadcast. A replica re-emits
what it applies, so replicas can be chained.

Crucially the entire stream is ciphertext: snapshots and batches are the
same sealed bytes the storage engine holds, framed and then sealed again
by the transport. A replica is exactly as blind as the leader — it
mirrors sealed rows it cannot read and rejects client writes, so its
only writer is the leader's stream. This is log shipping, not consensus:
there is one writer (the leader) and no automatic failover yet.

### Why hand-written primitives?

The core is dependency-free by policy (see ADR-0002): for an encrypted
database, "audit the supply chain" should mean "read this repo". All
primitives are implemented from the primary specs and verified against
official test vectors (NIST for SHA-256; RFC 4231, 5869, 7914, 8439).
ChaCha20 was chosen over AES specifically because a straightforward
software implementation has no secret-indexed table lookups, i.e. no
cache-timing side channel.

Because `ciphra-crypto`'s public API is the crypto boundary — every
layer above it depends only on that API — swapping the *implementation*
is a localized change. An opt-in `audited` Cargo feature (forwarded by
every dependent crate) is the seam for building against audited
third-party crates instead of the from-scratch primitives, behind the
same API either way. It **fails closed**: enabling it without providing
the backend is a `compile_error!`, never a silent fallback to unaudited
code. The design, the exact crate mapping and the implementation recipe
are in [ADR-0004](docs/adr/0004-audited-crypto-backend.md); the binding
itself is deferred because this build environment blocks the package
registry (the same constraint behind ADR-0002).

## Threat model (v0) — read this honestly

Protected against:

- **Disk theft / file read**: all values are ciphertext; without the
  passphrase nothing decrypts.
- **File tampering**: any bit flip, row swap, cross-table replay or
  truncation of a value fails AEAD verification. WAL corruption is
  additionally caught by CRC (integrity of *storage*, not secrecy).
- **Wrong-key confusion**: canary check refuses to open.
- **History tampering**: deleting/reordering audit entries breaks the
  chain; rolling the whole file back is caught by comparing the current
  audit root against one recorded externally.

NOT protected against (yet — see ROADMAP):

- **Metadata leakage**: row count, row sizes, table count and write
  patterns are visible. Names (tables and columns) and values are not:
  since format v2 no user-produced plaintext appears on disk.
- **A compromised host at runtime**: the master key lives in process
  memory while the engine is open. Memory-safety of Rust helps; it is
  not a defense against root. Long-lived key holders (`MasterKey`,
  `CipherKey`, transport secrets) are zeroized on drop, but this is
  best-effort defense in depth — Rust may still leave copies the
  compiler spilled or moved, and the passphrase itself is the caller's
  to manage. It shrinks the window; it is not a defense against root.
- **Passphrase quality**: Argon2id makes brute force memory-expensive;
  it cannot save a truly weak passphrase.
- **Side channels beyond cache timing**: no claims yet.

## SQL engine (v0)

Dialect: `CREATE TABLE` (INT/TEXT/VECTOR(dim), `ENCRYPTED` column
marker), `INSERT`
(multi-row, optional column list), `SELECT` (projection, compound
`WHERE` with `AND`/`OR`/`NOT`/parentheses/`IS [NOT] NULL`, `ORDER BY
... ASC|DESC`, `LIMIT ... OFFSET`), `UPDATE ... SET`, `DELETE`,
`DROP TABLE`. Predicates follow SQL three-valued logic: comparisons
with NULL are *unknown* and filter the row out, and Kleene rules apply
through AND/OR/NOT. Execution is a straight scan-filter-sort-project
over `scan_prefix` — no planner yet, by design: the planner earns its
complexity only once secondary indexes exist.

`BEGIN`/`COMMIT`/`ROLLBACK` group statements into one transaction. It is
a write overlay inside `Store`: while a transaction is open, writes
buffer in memory (`None` = pending delete, `Some(bytes)` = pending put)
and every read layers the overlay over the backend, so a transaction
sees its own uncommitted writes. `COMMIT` flushes the overlay as one
atomic WAL batch (all-or-nothing across a crash, like a single
statement); `ROLLBACK` — or closing the engine mid-transaction — drops
it. The audit head is snapshotted at `BEGIN` and restored on rollback,
since buffered statements advance the cached head as they run. This is
local ACID only; cross-node distributed commit is a non-goal (the model
is single-writer log shipping).

Vector columns hold fixed-dimension f32 embeddings written as
`[0.1, -2, 0.5]` literals. They have no order: comparisons, plain
`ORDER BY` and all index kinds are rejected with a pointed error;
`ORDER BY col NEAREST TO [..] LIMIT k` runs an exact brute-force cosine
scan over decrypted candidate rows (nearest first, NULLs last). Exact
search over sealed rows adds no leakage beyond the query itself; a
sealed ANN structure for large corpora is the planned upgrade.

The `ENCRYPTED` marker is accepted and recorded in the schema today
(all rows are sealed regardless); it reserves the syntax for per-column
queryable-encryption levels, which will need it.

## Key storage layout

```
\x00canary                  sealed wrong-passphrase detector
z\x00<tag16><col>           sealed range-index blob (sorted values + row ids)
\x00catalog\x00<tag16>      sealed schema (incl. the real table name)
\x00seq\x00<tag16>          sealed next row id (u64)
r\x00<tag16><id BE>         sealed row (big-endian id keeps key order = insert order)
x\x00<tag16><col><vtag16><id BE>  legacy DET equality-index entry
f\x00<tag16><col><label16>      forward-private SSE equality entry
c\x00<tag16><col><kwtag16>      sealed per-keyword SSE counter
o\x00<tag16><col><token32>      frequency-hiding ORE range token
```

`<tag16>` is the opaque table tag described above — no plaintext table
names appear in keys. New equality indexes write a fresh BLAKE3 SSE
label per insert; the per-keyword counter is sealed. Legacy `<vtag16>`
DET entries remain readable. `WHERE col = x` never materializes the
value on disk. PRIMARY KEY additionally enforces uniqueness.

Leakage, stated plainly: SSE still reveals which inserts share a
keyword, but a search at counter `c` cannot be linked to a later insert
at `c+1`. FH-ORE tokens are randomized, so equal range-indexed values
do not share a ciphertext. Indexes stay opt-in per column and never
created silently. `INSERT` validates a whole batch (types, arity, PK)
before writing anything, and every statement commits as one atomic WAL
record — rows, index entries and sequence together. Readers still treat
a dangling index entry as absent, as defense in depth.
