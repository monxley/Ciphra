//! Ciphra execution engine.
//!
//! Ties the layers together: SQL statements from `ciphra-sql` are
//! executed against `ciphra-storage`, with every row sealed by
//! `ciphra-crypto` before it touches disk.
//!
//! Encryption model: each table gets its own ChaCha20-Poly1305 key
//! derived from the master key (`HKDF(master, "table:<name>")`). Whole
//! rows are encrypted; the AAD binds each ciphertext to its table and
//! row id, so encrypted rows cannot be moved or replayed across
//! tables/rows without detection. Plaintext row data never reaches the
//! storage layer.
//!
//! Tables are identified inside storage keys by an opaque 16-byte
//! keyed tag (`HMAC(master-derived key, name)`), never by name — the
//! name itself lives only inside the sealed schema record. With that,
//! no plaintext produced by the user (values, column names, table
//! names) appears anywhere on disk.
//!
//! Key layout inside storage (every value is sealed):
//!
//! ```text
//! \x00canary                        -> sealed marker to detect a wrong passphrase
//! \x00keyparams                     -> plaintext KDF parameters + salt (not secret)
//! \x00catalog\x00<tag16>            -> sealed TableSchema (incl. the real name)
//! \x00seq\x00<tag16>                -> sealed next row id (u64 LE)
//! r\x00<tag16><id BE>               -> sealed row
//! x\x00<tag16><col BE2><vtag16><id BE> -> legacy DET equality-index entry
//! f\x00<tag16><col BE2><label16>     -> forward-private SSE equality entry
//! c\x00<tag16><col BE2><kwtag16>     -> sealed per-keyword SSE counter
//! o\x00<tag16><col BE2><token32>     -> frequency-hiding ORE range token
//! ```
//!
//! Equality indexes use forward-private dynamic SSE: each insert draws a
//! fresh BLAKE3 label from a per-keyword counter, so a newly inserted
//! row cannot be linked to a past equality query. Legacy DET tags
//! (`x\x00…`) remain readable for databases written before this format.
//! Range indexes keep the sealed sorted blob and additionally publish
//! FH-ORE tokens (equal-frequency buckets, randomized order tokens).
//!
//! Every statement commits as a single WAL batch record under one
//! checksum: one fsync per statement (group commit) and all-or-nothing
//! crash recovery — a torn statement is dropped whole, never applied
//! partially. Readers still tolerate a dangling index entry (treated
//! as absent) as defense in depth for databases written before batch
//! records. `BEGIN` / `COMMIT` / `ROLLBACK` buffer writes in the engine
//! and flush them as one atomic batch.

mod codec;
mod completeness;
mod padding;

pub use completeness::CompletenessProof;

use std::cell::RefCell;
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

pub use ciphra_sql::{ColumnDef, DataType};
pub use codec::TableSchema;

use ciphra_crypto::{CipherKey, CryptoError, MasterKey};
use ciphra_net::RemoteStorage;
use ciphra_sql::{
    AggArg, AggFunc, Assignment, CmpOp, Expr, HavingExpr, HavingTerm, Limit, Literal, OrderBy,
    ParseError, Projection, SelectItem, Statement,
};
use ciphra_storage::{Batch, Storage, StorageError};

/// Where sealed bytes live: a local WAL, or a remote storage server
/// that — per ADR-0003 — never holds keys and cannot decrypt anything
/// it stores. All reads return owned bytes so both backends share one
/// engine code path.
enum Backend {
    Local(Storage),
    Remote(RemoteStorage),
    /// Lock released; the handle is about to be replaced.
    Closed,
}

/// Sealed-byte storage with an optional transaction overlay. When a
/// transaction is open, writes buffer in `overlay` (`None` = pending
/// delete, `Some(bytes)` = pending put) and reads see them layered over
/// the backend — read-your-writes — until `commit_transaction` flushes
/// them as one atomic batch or `rollback_transaction` drops them. The
/// engine's read/write call sites are unchanged: the overlay is applied
/// transparently here.
struct Store {
    backend: Backend,
    overlay: Option<BTreeMap<Vec<u8>, Option<Vec<u8>>>>,
}

impl Store {
    fn local(storage: Storage) -> Self {
        Store {
            backend: Backend::Local(storage),
            overlay: None,
        }
    }

    fn remote(remote: RemoteStorage) -> Self {
        Store {
            backend: Backend::Remote(remote),
            overlay: None,
        }
    }

    fn in_transaction(&self) -> bool {
        self.overlay.is_some()
    }

    /// Open a transaction: subsequent writes buffer instead of hitting
    /// the backend.
    fn begin(&mut self) {
        self.overlay = Some(BTreeMap::new());
    }

    /// Flush the buffered writes as one atomic backend commit and close
    /// the transaction.
    fn commit_transaction(&mut self) -> Result<()> {
        if let Some(overlay) = self.overlay.take() {
            let mut batch = Batch::new();
            for (key, value) in overlay {
                match value {
                    Some(v) => batch.put(&key, &v),
                    None => batch.delete(&key),
                }
            }
            if !batch.is_empty() {
                self.backend_commit(batch)?;
            }
        }
        Ok(())
    }

    /// Drop the buffered writes and close the transaction.
    fn rollback_transaction(&mut self) {
        self.overlay = None;
    }

    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        if let Some(overlay) = &self.overlay
            && let Some(value) = overlay.get(key)
        {
            return Ok(value.clone());
        }
        self.backend_get(key)
    }

    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> =
            self.backend_scan(prefix)?.into_iter().collect();
        if let Some(overlay) = &self.overlay {
            for (key, value) in overlay {
                if key.starts_with(prefix) {
                    match value {
                        Some(v) => {
                            merged.insert(key.clone(), v.clone());
                        }
                        None => {
                            merged.remove(key);
                        }
                    }
                }
            }
        }
        Ok(merged.into_iter().collect())
    }

    fn put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        if let Some(overlay) = &mut self.overlay {
            overlay.insert(key.to_vec(), Some(value.to_vec()));
            return Ok(());
        }
        self.backend_put(key, value)
    }

    fn commit(&mut self, batch: Batch) -> Result<()> {
        if let Some(overlay) = &mut self.overlay {
            for (is_delete, key, value) in batch.entries() {
                overlay.insert(
                    key.to_vec(),
                    if is_delete {
                        None
                    } else {
                        Some(value.to_vec())
                    },
                );
            }
            return Ok(());
        }
        self.backend_commit(batch)
    }

    fn dump(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        // Backups run outside a transaction, but apply any overlay for a
        // consistent snapshot regardless.
        let mut merged: BTreeMap<Vec<u8>, Vec<u8>> = self.backend_dump()?.into_iter().collect();
        if let Some(overlay) = &self.overlay {
            for (key, value) in overlay {
                match value {
                    Some(v) => {
                        merged.insert(key.clone(), v.clone());
                    }
                    None => {
                        merged.remove(key);
                    }
                }
            }
        }
        Ok(merged.into_iter().collect())
    }

    // -- backend passthroughs (no overlay) --------------------------------

    fn release(&mut self) {
        self.backend = Backend::Closed;
        self.overlay = None;
    }

    fn closed() -> EngineError {
        EngineError::Schema("database handle is closed".into())
    }

    fn backend_get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        match &self.backend {
            Backend::Local(s) => Ok(s.get(key).map(<[u8]>::to_vec)),
            Backend::Remote(r) => Ok(r.get(key)?),
            Backend::Closed => Err(Self::closed()),
        }
    }

    fn backend_scan(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        match &self.backend {
            Backend::Local(s) => Ok(s
                .scan_prefix(prefix)
                .map(|(k, v)| (k.to_vec(), v.to_vec()))
                .collect()),
            Backend::Remote(r) => Ok(r.scan_prefix(prefix)?),
            Backend::Closed => Err(Self::closed()),
        }
    }

    fn backend_put(&mut self, key: &[u8], value: &[u8]) -> Result<()> {
        match &mut self.backend {
            Backend::Local(s) => s.put(key, value)?,
            Backend::Remote(r) => r.put(key, value)?,
            Backend::Closed => return Err(Self::closed()),
        }
        Ok(())
    }

    fn backend_commit(&mut self, batch: Batch) -> Result<()> {
        match &mut self.backend {
            Backend::Local(s) => s.commit(batch)?,
            Backend::Remote(r) => r.commit(&batch)?,
            Backend::Closed => return Err(Self::closed()),
        }
        Ok(())
    }

    fn backend_dump(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>> {
        match &self.backend {
            Backend::Local(s) => Ok(s.dump()),
            Backend::Remote(r) => Ok(r.dump()?),
            Backend::Closed => Err(Self::closed()),
        }
    }
}

/// Legacy sidecar file holding KDF parameters; still read (and migrated
/// into the WAL) for databases created before the in-WAL record.
const KEYPARAMS_FILE: &str = "ciphra.keyparams";
/// Storage key of the (plaintext) KDF parameters record. Not secret —
/// it must be readable before any key exists; tampering with it only
/// yields BadPassphrase, since the canary no longer decrypts.
const KEYPARAMS_KEY: &[u8] = b"\x00keyparams";
/// Scratch directory used while rebuilding the database during key
/// rotation; safe to delete whenever no rotation is running.
const ROTATE_TMP_DIR: &str = ".rotate-tmp";
/// Prefix of sealed range-index blobs: `z\x00<tag16><col u16 BE>`.
const RANGE_PREFIX: &[u8] = b"z\x00";
/// Generation sidecars. The current generation of an object is sealed
/// here and bound into that object's AAD, so an older envelope of the
/// same key no longer opens.
const GEN_PREFIX: &[u8] = b"g\x00";
/// Prefix of forward-private SSE equality entries: `f\x00<tag16><col><label16>`.
const SSE_PREFIX: &[u8] = b"f\x00";
/// Prefix of sealed SSE keyword counters: `c\x00<tag16><col><kwtag16>`.
const SSE_COUNTER_PREFIX: &[u8] = b"c\x00";
/// Prefix of FH-ORE range tokens: `o\x00<tag16><col><token32>`.
const ORE_PREFIX: &[u8] = b"o\x00";
/// Prefix of sealed audit-chain entries: `a\x00<seq u64 BE>`.
const AUDIT_PREFIX: &[u8] = b"a\x00";
/// Storage key of the sealed audit head: `seq u64 LE | root (32)`.
const AUDIT_HEAD_KEY: &[u8] = b"\x00audit";
/// Fixed size of a serialized audit entry (see [`AuditEntry`]).
const AUDIT_ENTRY_LEN: usize = 8 + 8 + 1 + 16 + 32 + 32;
/// HKDF context for the deterministic ML-DSA audit-signing seed.
const AUDIT_SIGNING_CONTEXT: &str = "audit-signing";
/// Domain-separation prefix for the signed audit-root message.
const AUDIT_ROOT_MESSAGE_TAG: &[u8] = b"ciphra/audit-root/v1";

/// An ML-DSA signature over an audit root, plus everything needed to
/// verify it. Self-contained and safe to publish.
///
/// Commits to both the linear chain head (`root`) and the Merkle root
/// (`merkle_root`) over the same entries, so a single published,
/// post-quantum signature authenticates both whole-history rollback
/// detection and individual [inclusion proofs](Engine::audit_inclusion_proof).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedAuditRoot {
    /// Number of entries the roots commit to.
    pub seq: u64,
    /// The audit root (linear chain head hash).
    pub root: [u8; 32],
    /// The Merkle root over all entries (for inclusion proofs).
    pub merkle_root: [u8; 32],
    /// ML-DSA public key (derived from the passphrase; publish once).
    pub public_key: Vec<u8>,
    /// ML-DSA signature over `(tag ∥ seq ∥ root ∥ merkle_root)`.
    pub signature: Vec<u8>,
}

/// The canonical message signed for an audit root: a domain-separation
/// tag, the sequence number, the linear chain head and the Merkle root.
fn audit_root_message(seq: u64, root: &[u8; 32], merkle_root: &[u8; 32]) -> Vec<u8> {
    let mut msg = Vec::with_capacity(AUDIT_ROOT_MESSAGE_TAG.len() + 8 + 32 + 32);
    msg.extend_from_slice(AUDIT_ROOT_MESSAGE_TAG);
    msg.extend_from_slice(&seq.to_le_bytes());
    msg.extend_from_slice(root);
    msg.extend_from_slice(merkle_root);
    msg
}

/// A Merkle inclusion proof: the sibling hashes on the path from one
/// entry's leaf up to the Merkle root. Verifiable against a (signed)
/// root with only the entry — O(log n) in the number of entries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MerkleProof {
    /// Position of the proved entry (equals its `seq`).
    pub index: u64,
    /// Total number of entries the tree was built over.
    pub total: u64,
    /// Sibling hashes from the leaf level upward.
    pub siblings: Vec<[u8; 32]>,
}

/// Leaf hash of an audit entry, domain-separated from internal nodes so
/// a leaf can never be reinterpreted as a node (second-preimage safety).
fn merkle_leaf(entry_bytes: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + entry_bytes.len());
    buf.push(0x00);
    buf.extend_from_slice(entry_bytes);
    ciphra_crypto::sha256(&buf)
}

/// Internal Merkle node hash over its two children.
fn merkle_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 1 + 64];
    buf[0] = 0x01;
    buf[1..33].copy_from_slice(left);
    buf[33..].copy_from_slice(right);
    ciphra_crypto::sha256(&buf)
}

/// The Merkle root over `leaves`. A lone (odd) node is promoted to the
/// next level unchanged. Empty input yields a fixed empty-tree root.
fn merkle_levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        let mut i = 0;
        while i < cur.len() {
            if i + 1 < cur.len() {
                next.push(merkle_node(&cur[i], &cur[i + 1]));
                i += 2;
            } else {
                next.push(cur[i]); // promote the lone node
                i += 1;
            }
        }
        levels.push(next);
    }
    levels
}

fn merkle_root_of(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => ciphra_crypto::sha256(b"ciphra/merkle/empty/v1"),
        _ => *merkle_levels(leaves).last().unwrap().first().unwrap(),
    }
}

/// Statement kinds recorded in the audit chain.
pub mod audit_kind {
    pub const CREATE_TABLE: u8 = 1;
    pub const DROP_TABLE: u8 = 2;
    pub const CREATE_INDEX: u8 = 3;
    pub const DROP_INDEX: u8 = 4;
    pub const INSERT: u8 = 5;
    pub const UPDATE: u8 = 6;
    pub const DELETE: u8 = 7;
    pub const ROTATE: u8 = 8;
}
/// v1 layout: `magic | iterations u32 LE | salt` (PBKDF2 implied).
const KEYPARAMS_MAGIC_V1: &[u8; 8] = b"CIPHRA\x00\x01";
/// v2 layout: `magic | kdf u8 | params | salt` where kdf 1 = PBKDF2
/// (`iterations u32`), kdf 2 = Argon2id (`m_kib u32 | passes u32 |
/// lanes u32`), all LE.
const KEYPARAMS_MAGIC_V2: &[u8; 8] = b"CIPHRA\x00\x02";
/// One decoded audit-chain entry.
///
/// Deliberately contains no user plaintext: the table is identified by
/// its opaque tag and the writes by a digest over the *sealed* bytes,
/// so a published root cannot be used to brute-force secret content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditEntry {
    pub seq: u64,
    /// Seconds since the Unix epoch.
    pub time: u64,
    pub kind: u8,
    /// Opaque table tag; zeros for statements without a single table.
    pub table_tag: [u8; 16],
    /// SHA-256 over the committed (sealed) writes of the statement.
    pub writes_digest: [u8; 32],
    /// The chain root this entry extends.
    pub prev_root: [u8; 32],
}

impl AuditEntry {
    fn encode(&self) -> [u8; AUDIT_ENTRY_LEN] {
        let mut out = [0u8; AUDIT_ENTRY_LEN];
        out[..8].copy_from_slice(&self.seq.to_le_bytes());
        out[8..16].copy_from_slice(&self.time.to_le_bytes());
        out[16] = self.kind;
        out[17..33].copy_from_slice(&self.table_tag);
        out[33..65].copy_from_slice(&self.writes_digest);
        out[65..97].copy_from_slice(&self.prev_root);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() != AUDIT_ENTRY_LEN {
            return Err(EngineError::Corrupt("bad audit entry".into()));
        }
        Ok(AuditEntry {
            seq: u64::from_le_bytes(bytes[..8].try_into().unwrap()),
            time: u64::from_le_bytes(bytes[8..16].try_into().unwrap()),
            kind: bytes[16],
            table_tag: bytes[17..33].try_into().unwrap(),
            writes_digest: bytes[33..65].try_into().unwrap(),
            prev_root: bytes[65..97].try_into().unwrap(),
        })
    }

    /// The chain root after this entry.
    fn root(&self) -> [u8; 32] {
        ciphra_crypto::sha256(&self.encode())
    }
}

const KDF_PBKDF2: u8 = 1;
const KDF_ARGON2ID: u8 = 2;
const CANARY_KEY: &[u8] = b"\x00canary";
const CANARY_PLAINTEXT: &[u8] = b"ciphra-canary-v1";
const CATALOG_PREFIX: &[u8] = b"\x00catalog\x00";
const TABLE_TAG_LEN: usize = 16;

/// A single value in a row.
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Null,
    Int(i64),
    Real(f64),
    Text(String),
    Vector(Vec<f32>),
}

impl std::fmt::Display for Value {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Value::Null => write!(f, "NULL"),
            Value::Int(n) => write!(f, "{n}"),
            Value::Real(x) => write!(f, "{x}"),
            Value::Text(s) => write!(f, "{s}"),
            Value::Vector(v) => {
                write!(f, "[")?;
                for (i, x) in v.iter().enumerate() {
                    if i > 0 {
                        write!(f, ", ")?;
                    }
                    write!(f, "{x}")?;
                }
                write!(f, "]")
            }
        }
    }
}

#[derive(Debug)]
pub enum EngineError {
    Parse(ParseError),
    Storage(StorageError),
    Crypto(CryptoError),
    /// The passphrase does not match the one this database was created with.
    BadPassphrase,
    /// Schema-level problem: unknown table/column, duplicate table, etc.
    Schema(String),
    /// Constraint violation: duplicate or NULL primary key.
    Constraint(String),
    /// The audit chain failed verification: history was tampered with.
    Audit(String),
    /// A query completeness proof failed verification.
    Completeness(String),
    /// Value/type mismatch.
    Type(String),
    Corrupt(String),
    Io(std::io::Error),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            EngineError::Parse(e) => write!(f, "{e}"),
            EngineError::Storage(e) => write!(f, "{e}"),
            EngineError::Crypto(e) => write!(f, "crypto error: {e}"),
            EngineError::BadPassphrase => write!(f, "wrong passphrase for this database"),
            EngineError::Schema(msg) => write!(f, "schema error: {msg}"),
            EngineError::Constraint(msg) => write!(f, "constraint violation: {msg}"),
            EngineError::Audit(msg) => write!(f, "audit chain violation: {msg}"),
            EngineError::Completeness(msg) => write!(f, "completeness proof failed: {msg}"),
            EngineError::Type(msg) => write!(f, "type error: {msg}"),
            EngineError::Corrupt(msg) => write!(f, "corrupt data: {msg}"),
            EngineError::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<ParseError> for EngineError {
    fn from(e: ParseError) -> Self {
        EngineError::Parse(e)
    }
}
impl From<StorageError> for EngineError {
    fn from(e: StorageError) -> Self {
        EngineError::Storage(e)
    }
}
impl From<CryptoError> for EngineError {
    fn from(e: CryptoError) -> Self {
        EngineError::Crypto(e)
    }
}
impl From<std::io::Error> for EngineError {
    fn from(e: std::io::Error) -> Self {
        EngineError::Io(e)
    }
}

pub type Result<T> = std::result::Result<T, EngineError>;

/// How the master key is derived from the passphrase. Recorded in
/// `ciphra.keyparams` when a database is created; existing databases
/// always open with the parameters they were created with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KdfParams {
    /// PBKDF2-HMAC-SHA256 — legacy, kept for older databases.
    Pbkdf2 { iterations: u32 },
    /// Argon2id — memory-hard, the default.
    Argon2id {
        memory_kib: u32,
        passes: u32,
        lanes: u32,
    },
}

impl KdfParams {
    /// The recommended default for new databases.
    pub fn recommended() -> Self {
        KdfParams::Argon2id {
            memory_kib: ciphra_crypto::DEFAULT_ARGON2_MEMORY_KIB,
            passes: ciphra_crypto::DEFAULT_ARGON2_PASSES,
            lanes: ciphra_crypto::DEFAULT_ARGON2_LANES,
        }
    }

    fn derive(self, passphrase: &str, salt: &[u8]) -> MasterKey {
        match self {
            KdfParams::Pbkdf2 { iterations } => {
                MasterKey::derive_from_passphrase(passphrase, salt, iterations)
            }
            KdfParams::Argon2id {
                memory_kib,
                passes,
                lanes,
            } => MasterKey::derive_argon2id(passphrase, salt, memory_kib, passes, lanes),
        }
    }
}

/// Result of executing one statement.
#[derive(Debug, PartialEq)]
pub enum QueryResult {
    Created(String),
    Dropped(String),
    IndexCreated {
        table: String,
        column: String,
        range: bool,
    },
    IndexDropped {
        table: String,
        column: String,
        range: bool,
    },
    Inserted(usize),
    Updated(usize),
    Deleted(usize),
    Rows {
        columns: Vec<String>,
        rows: Vec<Vec<Value>>,
    },
    /// `BEGIN` opened a transaction.
    Begin,
    /// `COMMIT` committed the open transaction.
    Committed,
    /// `ROLLBACK` discarded the open transaction.
    RolledBack,
}

/// An open Ciphra database.
pub struct Engine {
    store: Store,
    master: MasterKey,
    /// Data directory for local databases; `None` when remote.
    dir: Option<PathBuf>,
    /// Cached audit head: (next sequence number, current chain root).
    audit_head: (u64, [u8; 32]),
    /// Audit head snapshot taken at `BEGIN`, restored on `ROLLBACK`
    /// (audit entries advance the cached head as buffered statements run).
    txn_audit_head: Option<(u64, [u8; 32])>,
    /// In-memory query telemetry for the index advisor. Never persisted:
    /// it describes *which columns are queried*, which is itself
    /// sensitive, so it lives only for the process's lifetime.
    advisor: RefCell<Advisor>,
    /// Per-keyword SSE counters incremented during the current statement
    /// (the WAL batch is not visible to reads until commit).
    sse_pending: RefCell<BTreeMap<Vec<u8>, u64>>,
    /// Completeness proof produced by the most recent SELECT.
    last_proof: RefCell<Option<CompletenessProof>>,
    /// Padded sealed-batch length observed by the last index/scan fetch.
    last_padded_len: RefCell<usize>,
}

/// Per-column query telemetry: how a column has been used in `WHERE`.
#[derive(Default, Clone)]
struct ColStat {
    /// Equality predicates seen (`col = …`).
    eq: u64,
    /// Range predicates seen (`col <|<=|>|>= …`).
    range: u64,
    /// Rows examined by full scans of queries that filtered on this
    /// column — a cost proxy: a filter that keeps forcing big scans is a
    /// stronger index candidate than one over a tiny table.
    scan_rows: u64,
}

/// Accumulated query telemetry, keyed by `(table, column)`.
#[derive(Default)]
struct Advisor {
    queries: u64,
    stats: BTreeMap<(String, String), ColStat>,
}

/// One index recommendation from [`Engine::advise`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IndexAdvice {
    pub table: String,
    pub column: String,
    /// `true` for a range index (`CREATE RANGE INDEX`), else an equality
    /// index (`CREATE INDEX`).
    pub range: bool,
    /// How many predicates of the relevant class were observed.
    pub predicates: u64,
    /// Rows scanned by queries that filtered on this column.
    pub scan_rows: u64,
    /// The DDL statement that would create the suggested index.
    pub statement: String,
}

impl Engine {
    /// Open (or create) a database in `dir` with the recommended KDF
    /// ([`KdfParams::recommended`], Argon2id).
    ///
    /// On first open a random salt and the KDF parameters are recorded
    /// inside the WAL (they are not secret) and a sealed canary is
    /// stored; subsequent opens verify the canary and fail with
    /// [`EngineError::BadPassphrase`] on a mismatch.
    pub fn open(dir: impl AsRef<Path>, passphrase: &str) -> Result<Self> {
        Self::open_with_kdf(dir, passphrase, KdfParams::recommended())
    }

    /// Open with an explicit PBKDF2 work factor for a database being
    /// created. Kept for compatibility and fast test setups; new code
    /// should prefer [`Engine::open`] or [`Engine::open_with_kdf`].
    pub fn open_with_iterations(
        dir: impl AsRef<Path>,
        passphrase: &str,
        iterations: u32,
    ) -> Result<Self> {
        Self::open_with_kdf(dir, passphrase, KdfParams::Pbkdf2 { iterations })
    }

    /// Like [`Engine::open`], with explicit KDF parameters for a
    /// database being created. An existing database always uses the
    /// parameters recorded at creation time.
    pub fn open_with_kdf(dir: impl AsRef<Path>, passphrase: &str, kdf: KdfParams) -> Result<Self> {
        let dir = dir.as_ref().to_path_buf();
        std::fs::create_dir_all(&dir)?;

        // A leftover rotation directory means a rotation was interrupted
        // before its atomic rename — the current WAL is still authoritative.
        let leftover = dir.join(ROTATE_TMP_DIR);
        if leftover.exists() {
            let _ = std::fs::remove_dir_all(&leftover);
        }

        let mut store = Store::local(Storage::open(&dir)?);

        // Databases created before the in-WAL keyparams record migrate
        // from the legacy sidecar file on open (local databases only).
        let params_path = dir.join(KEYPARAMS_FILE);
        if store.get(KEYPARAMS_KEY)?.is_none() && params_path.exists() {
            let (kdf, salt) = read_keyparams(&std::fs::read(&params_path)?)?;
            store.put(KEYPARAMS_KEY, &encode_keyparams(kdf, &salt))?;
        }

        Self::open_store(store, Some(dir), passphrase, kdf)
    }

    /// Connect to a `ciphra-server` and open the database it stores.
    ///
    /// The connection runs a hybrid X25519+ML-KEM handshake and is
    /// encrypted thereafter; `pinned` is the server's static transport
    /// key (authenticate against it; `None` trusts on first use). The
    /// server holds sealed bytes only (ADR-0003): the passphrase, every
    /// derived key and all plaintext stay on this side of the wire.
    pub fn open_remote(addr: &str, passphrase: &str, pinned: Option<[u8; 32]>) -> Result<Self> {
        Self::open_remote_with_kdf(addr, passphrase, pinned, None, KdfParams::recommended())
    }

    /// [`Engine::open_remote`] with explicit KDF parameters for a
    /// database being created on the server.
    pub fn open_remote_with_kdf(
        addr: &str,
        passphrase: &str,
        pinned: Option<[u8; 32]>,
        access_token: Option<&[u8]>,
        kdf: KdfParams,
    ) -> Result<Self> {
        let remote =
            RemoteStorage::connect(addr, pinned, access_token).map_err(StorageError::Io)?;
        Self::open_store(Store::remote(remote), None, passphrase, kdf)
    }

    /// Shared tail of every open path: resolve KDF parameters, derive
    /// the master key, check the canary, load the audit head.
    fn open_store(
        mut store: Store,
        dir: Option<PathBuf>,
        passphrase: &str,
        kdf: KdfParams,
    ) -> Result<Self> {
        let (kdf, salt) = match store.get(KEYPARAMS_KEY)? {
            Some(record) => read_keyparams(&record)?,
            None => {
                let salt = ciphra_crypto::random_salt().to_vec();
                store.put(KEYPARAMS_KEY, &encode_keyparams(kdf, &salt))?;
                (kdf, salt)
            }
        };

        check_kdf(kdf, &salt)?;
        let master = kdf.derive(passphrase, &salt);

        let canary_key = master.derive_key("canary");
        match store.get(CANARY_KEY)? {
            Some(sealed) => {
                open_with_generation(&store, &master, &canary_key, CANARY_KEY, &sealed)
                    .map_err(|_| EngineError::BadPassphrase)?;
            }
            None => {
                put_generated(
                    &mut store,
                    &master,
                    &canary_key,
                    CANARY_KEY,
                    CANARY_PLAINTEXT,
                )?;
            }
        }

        // Load the audit head; a fresh database starts at the genesis
        // root (all zeros) with sequence 0.
        let audit_key = master.derive_key("audit");
        let audit_head = match store.get(AUDIT_HEAD_KEY)? {
            None => (0, [0u8; 32]),
            Some(sealed) => {
                let plain =
                    open_with_generation(&store, &master, &audit_key, AUDIT_HEAD_KEY, &sealed)?;
                if plain.len() != 8 + 32 + 32 {
                    return Err(EngineError::Corrupt("bad audit head".into()));
                }
                (
                    u64::from_le_bytes(plain[..8].try_into().unwrap()),
                    plain[8..40].try_into().unwrap(),
                )
            }
        };

        let engine = Engine {
            store,
            master,
            dir,
            audit_head,
            txn_audit_head: None,
            advisor: RefCell::new(Advisor::default()),
            sse_pending: RefCell::new(BTreeMap::new()),
            last_proof: RefCell::new(None),
            last_padded_len: RefCell::new(0),
        };
        // A database whose history does not recompute is not opened.
        // Whole-file rollback still needs an externally stored root.
        engine.audit_verify()?;
        Ok(engine)
    }

    /// Write a consistent, sealed snapshot of the database to `path`.
    ///
    /// The snapshot is a complete single-file database (same format as
    /// the live WAL, compacted): everything in it is sealed, and it
    /// carries the audit chain, so its integrity can be verified after
    /// restore. Record the current [`Engine::audit_root`] alongside the
    /// backup to be able to prove the restored copy is this exact state.
    pub fn backup_to(&self, path: impl AsRef<Path>) -> Result<()> {
        let pairs = self.store.dump()?;
        Storage::write_snapshot(path.as_ref(), &pairs)?;
        Ok(())
    }

    /// Restore a snapshot produced by [`Engine::backup_to`] into `dir`
    /// and open it. Refuses to overwrite an existing database.
    pub fn restore_from(
        snapshot: impl AsRef<Path>,
        dir: impl AsRef<Path>,
        passphrase: &str,
    ) -> Result<Self> {
        let dir = dir.as_ref();
        std::fs::create_dir_all(dir)?;
        let wal = dir.join(ciphra_storage::WAL_FILE);
        if wal.exists() {
            return Err(EngineError::Io(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("{} already contains a database", dir.display()),
            )));
        }
        std::fs::copy(snapshot.as_ref(), &wal)?;
        if let Ok(dir_handle) = std::fs::File::open(dir) {
            let _ = dir_handle.sync_all();
        }
        // Opening verifies the passphrase (canary); verifying the audit
        // chain proves the snapshot's history is intact.
        let engine = Engine::open(dir, passphrase)?;
        engine.audit_verify()?;
        Ok(engine)
    }

    /// The current audit head: how many statements the chain covers and
    /// the root that commits to all of them. Safe to publish or store
    /// externally — comparing it later detects history rollback.
    pub fn audit_root(&self) -> (u64, [u8; 32]) {
        self.audit_head
    }

    /// Recompute the audit chain from genesis and check every link.
    ///
    /// Verifies: entries decrypt (authentic, in-place), sequence numbers
    /// are contiguous from 0, each entry extends the previous root, and
    /// the final root matches the stored head. Returns the decoded
    /// entries so callers can also check an externally recorded
    /// `(seq, root)` pair against history.
    pub fn audit_verify(&self) -> Result<Vec<AuditEntry>> {
        let audit_key = self.master.derive_key("audit");
        let mut entries = Vec::new();
        let mut root = [0u8; 32];
        for (key, sealed) in self.store.scan_prefix(AUDIT_PREFIX)? {
            let plain = self
                .open_record(&audit_key, &key, &sealed)
                .map_err(|_| EngineError::Audit("audit entry failed authentication".into()))?;
            let entry = AuditEntry::decode(&plain)?;
            if entry.seq != entries.len() as u64 {
                return Err(EngineError::Audit(format!(
                    "audit chain has a gap: expected seq {}, found {}",
                    entries.len(),
                    entry.seq
                )));
            }
            if entry.prev_root != root {
                return Err(EngineError::Audit(format!(
                    "audit entry {} does not extend the previous root",
                    entry.seq
                )));
            }
            root = entry.root();
            entries.push(entry);
        }
        if (entries.len() as u64, root) != self.audit_head {
            return Err(EngineError::Audit(
                "audit head does not match the recomputed chain".into(),
            ));
        }
        self.verify_generation_commitment()?;
        Ok(entries)
    }

    /// Hash of every generation sidecar, in key order. Stored inside the
    /// sealed audit head so a rolled-back object generation fails verify
    /// even when the linear chain itself is untouched.
    fn generation_commitment(&self, pending: &Batch) -> Result<[u8; 32]> {
        let mut gens: BTreeMap<Vec<u8>, u64> = BTreeMap::new();
        for (key, sealed) in self.store.scan_prefix(GEN_PREFIX)? {
            gens.insert(key.clone(), open_generation(&self.master, &key, &sealed)?);
        }
        for (is_delete, key, value) in pending.entries() {
            if !key.starts_with(GEN_PREFIX) {
                continue;
            }
            if is_delete {
                gens.remove(key);
            } else {
                gens.insert(key.to_vec(), open_generation(&self.master, key, value)?);
            }
        }
        // The audit head stores this commitment, so its own generation
        // cannot be an input: sealing the head would change the hash
        // after the hash had already been written into it.
        gens.remove(&generation_key(AUDIT_HEAD_KEY));
        let mut hasher = ciphra_crypto::Sha256::new();
        for (key, generation) in &gens {
            hasher.update(&(key.len() as u64).to_le_bytes());
            hasher.update(key);
            hasher.update(&generation.to_le_bytes());
        }
        Ok(hasher.finalize())
    }

    fn verify_generation_commitment(&self) -> Result<()> {
        let Some(sealed) = self.store.get(AUDIT_HEAD_KEY)? else {
            if self.audit_head.0 == 0 {
                return Ok(());
            }
            return Err(EngineError::Audit("audit head is missing".into()));
        };
        let audit_key = self.master.derive_key("audit");
        let plain = self.open_record(&audit_key, AUDIT_HEAD_KEY, &sealed)?;
        if plain.len() != 8 + 32 + 32 {
            return Err(EngineError::Corrupt("bad audit head".into()));
        }
        let stored: [u8; 32] = plain[40..].try_into().unwrap();
        let actual = self.generation_commitment(&Batch::new())?;
        if stored != actual {
            return Err(EngineError::Audit(
                "live object generations do not match the audit head".into(),
            ));
        }
        Ok(())
    }

    /// The ML-DSA public key for this database's audit-root signatures.
    ///
    /// Deterministically derived from the passphrase (never stored), so
    /// publishing it once lets anyone verify every future signed root
    /// offline — with post-quantum security (FIPS 204).
    pub fn audit_signing_public_key(&self) -> Vec<u8> {
        let seed = self.master.derive_seed(AUDIT_SIGNING_CONTEXT);
        ciphra_crypto::mldsa_keypair_from_seed(&seed).0
    }

    /// The Merkle root over all audit entries — the commitment that
    /// [inclusion proofs](Self::audit_inclusion_proof) verify against.
    /// Recomputes and validates the chain, so it fails if history was
    /// tampered with.
    pub fn audit_merkle_root(&self) -> Result<[u8; 32]> {
        let leaves = self.audit_leaves()?;
        Ok(merkle_root_of(&leaves))
    }

    /// Leaf hashes of every audit entry, in order.
    fn audit_leaves(&self) -> Result<Vec<[u8; 32]>> {
        Ok(self
            .audit_verify()?
            .iter()
            .map(|e| merkle_leaf(&e.encode()))
            .collect())
    }

    /// Sign the current audit root with ML-DSA. The result is
    /// self-contained: `(seq, root, merkle_root)`, the public key and the
    /// signature. Publish it, and any later rollback of the database
    /// becomes detectable by anyone — no passphrase needed to verify, and
    /// no quantum computer can forge it. The signed Merkle root also lets
    /// anyone check individual inclusion proofs.
    pub fn sign_audit_root(&self) -> Result<SignedAuditRoot> {
        let (seq, root) = self.audit_head;
        let merkle_root = self.audit_merkle_root()?;
        let seed = self.master.derive_seed(AUDIT_SIGNING_CONTEXT);
        let (public_key, secret_key) = ciphra_crypto::mldsa_keypair_from_seed(&seed);
        let signature =
            ciphra_crypto::mldsa_sign(&secret_key, &audit_root_message(seq, &root, &merkle_root));
        Ok(SignedAuditRoot {
            seq,
            root,
            merkle_root,
            public_key,
            signature,
        })
    }

    /// Verify a [`SignedAuditRoot`] against a published public key. This
    /// is a pure function — it needs neither the database nor the
    /// passphrase, so an external auditor can run it with only the public
    /// key, the claimed roots and the signature.
    pub fn verify_audit_root(signed: &SignedAuditRoot, public_key: &[u8]) -> bool {
        ciphra_crypto::mldsa_verify(
            public_key,
            &audit_root_message(signed.seq, &signed.root, &signed.merkle_root),
            &signed.signature,
        )
    }

    /// Build a Merkle inclusion proof for the audit entry at `index`.
    /// Returns the entry, its proof, and the Merkle root the proof leads
    /// to. Together with a [`SignedAuditRoot`] whose `merkle_root`
    /// matches, this is a compact, publicly verifiable receipt that the
    /// statement is recorded in history.
    pub fn audit_inclusion_proof(&self, index: u64) -> Result<(AuditEntry, MerkleProof, [u8; 32])> {
        let entries = self.audit_verify()?;
        let idx = index as usize;
        if idx >= entries.len() {
            return Err(EngineError::Audit(format!(
                "no audit entry at index {index} (chain has {} entries)",
                entries.len()
            )));
        }
        let leaves: Vec<[u8; 32]> = entries.iter().map(|e| merkle_leaf(&e.encode())).collect();
        let levels = merkle_levels(&leaves);
        let root = *levels.last().unwrap().first().unwrap();

        let mut siblings = Vec::new();
        let mut pos = idx;
        for level in &levels[..levels.len() - 1] {
            if pos % 2 == 1 {
                siblings.push(level[pos - 1]);
            } else if pos + 1 < level.len() {
                siblings.push(level[pos + 1]);
            }
            pos /= 2;
        }
        let proof = MerkleProof {
            index,
            total: entries.len() as u64,
            siblings,
        };
        Ok((entries[idx].clone(), proof, root))
    }

    /// Verify a Merkle inclusion proof for `entry` against `root`. Pure:
    /// an external auditor runs it with only the entry, the proof and a
    /// (signed) Merkle root — no database, no passphrase.
    pub fn verify_inclusion(entry: &AuditEntry, proof: &MerkleProof, root: &[u8; 32]) -> bool {
        if proof.index != entry.seq || proof.index >= proof.total {
            return false;
        }
        let mut hash = merkle_leaf(&entry.encode());
        let mut pos = proof.index;
        let mut size = proof.total;
        let mut siblings = proof.siblings.iter();
        while size > 1 {
            if pos % 2 == 1 {
                let Some(sib) = siblings.next() else {
                    return false;
                };
                hash = merkle_node(sib, &hash);
            } else if pos + 1 < size {
                let Some(sib) = siblings.next() else {
                    return false;
                };
                hash = merkle_node(&hash, sib);
            }
            // else: promoted lone node — carried up unchanged.
            pos /= 2;
            size = size.div_ceil(2);
        }
        siblings.next().is_none() && &hash == root
    }

    /// Re-encrypt the whole database under a new passphrase (and KDF).
    ///
    /// Everything derived from the master key changes: sealed values,
    /// table tags, index value tags — so the entire keyspace is rebuilt
    /// into a scratch WAL, which then replaces the live one with a
    /// single atomic rename. A crash before the rename leaves the old
    /// database untouched (the scratch directory is cleaned up on the
    /// next open); a crash after it leaves the new database complete.
    pub fn rotate_to(&mut self, new_passphrase: &str, kdf: KdfParams) -> Result<()> {
        // Rotation rebuilds the WAL file and swaps it atomically — a
        // filesystem operation, so it runs where the file lives.
        let Some(dir) = self.dir.clone() else {
            return Err(EngineError::Schema(
                "key rotation runs on the host that owns the database file; \
                 open the data directory locally to rotate"
                    .into(),
            ));
        };
        // Snapshot everything through the current master key.
        let mut snapshot = Vec::new();
        for name in self.tables()? {
            let schema = self.expect_schema(&name)?;
            let table_key = self.table_key(&name);
            let seq = self.load_seq(&name, &table_key)?;
            let mut rows = Vec::new();
            for (key, sealed) in self.store.scan_prefix(&self.row_prefix(&name))? {
                rows.push((
                    rowid_from_key(&key),
                    codec::decode_row(&self.open_record(&table_key, &key, &sealed)?)?,
                ));
            }
            snapshot.push((schema, seq, rows));
        }

        // Rebuild into a scratch database under the new master.
        let tmp = dir.join(ROTATE_TMP_DIR);
        if tmp.exists() {
            std::fs::remove_dir_all(&tmp)?;
        }
        let mut fresh = Engine::open_with_kdf(&tmp, new_passphrase, kdf)?;
        for (schema, seq, rows) in snapshot {
            // One batch (one fsync) per table.
            let mut writes = Batch::new();
            fresh.add_schema(&mut writes, &schema)?;
            let table_key = fresh.table_key(&schema.name);
            fresh.add_seq(&mut writes, &schema.name, &table_key, seq)?;
            let maintained = maintained_columns(&schema);
            for (rowid, row) in &rows {
                let key = fresh.row_key(&schema.name, *rowid);
                fresh.seal_record(&mut writes, &table_key, &key, &codec::encode_row(row))?;
                for &col in &maintained {
                    if row[col] != Value::Null {
                        fresh.add_index_entry(
                            &mut writes,
                            &schema.name,
                            &table_key,
                            col,
                            &row[col],
                            *rowid,
                        )?;
                    }
                }
            }
            for col in range_indexed_columns(&schema) {
                let mut entries: Vec<(Value, u64)> = rows
                    .iter()
                    .filter(|(_, row)| row[col] != Value::Null)
                    .map(|(rowid, row)| (row[col].clone(), *rowid))
                    .collect();
                sort_range_entries(&mut entries);
                fresh.add_range_blob(&mut writes, &schema.name, &table_key, col, &entries)?;
            }
            fresh.store.commit(writes)?;
        }

        // Carry the audit chain across, re-sealed under the new audit
        // key (chain roots are over plaintext entries, so they remain
        // valid), then record the rotation itself as the next entry.
        let old_audit = self.master.derive_key("audit");
        let new_audit = fresh.master.derive_key("audit");
        let mut audit_writes = Batch::new();
        for (key, sealed) in self.store.scan_prefix(AUDIT_PREFIX)? {
            let plain = self.open_record(&old_audit, &key, &sealed)?;
            fresh.seal_record(&mut audit_writes, &new_audit, &key, &plain)?;
        }
        fresh.store.commit(audit_writes)?;
        fresh.audit_head = self.audit_head;
        fresh.commit_with_audit(audit_kind::ROTATE, [0u8; 16], [0u8; 32], Batch::new())?;
        drop(fresh);

        // The atomic switch, then cleanup of everything now stale.
        std::fs::rename(
            tmp.join(ciphra_storage::WAL_FILE),
            dir.join(ciphra_storage::WAL_FILE),
        )?;
        if let Ok(dir_handle) = std::fs::File::open(&dir) {
            let _ = dir_handle.sync_all();
        }
        let _ = std::fs::remove_dir_all(&tmp);
        let _ = std::fs::remove_file(dir.join(KEYPARAMS_FILE));

        // Drop this handle's directory lock before reopening the replaced WAL.
        self.store.release();
        *self = Engine::open(&dir, new_passphrase)?;
        Ok(())
    }

    /// Parse and execute a string of `;`-separated SQL statements,
    /// returning one result per statement.
    pub fn execute(&mut self, sql: &str) -> Result<Vec<QueryResult>> {
        let statements = ciphra_sql::parse_statements(sql)?;
        let mut results = Vec::with_capacity(statements.len());
        for statement in statements {
            results.push(self.execute_statement(statement)?);
        }
        Ok(results)
    }

    /// Completeness proof produced by the most recent SELECT, if any.
    pub fn last_completeness_proof(&self) -> Option<CompletenessProof> {
        self.last_proof.borrow().clone()
    }

    /// Padded sealed-batch length observed by the most recent row fetch.
    pub fn last_volume_padded_len(&self) -> usize {
        *self.last_padded_len.borrow()
    }

    /// Verify the last SELECT's completeness proof. Tampered or
    /// omitted-row proofs return [`EngineError::Completeness`].
    pub fn verify_last_completeness(&self) -> Result<()> {
        match self.last_proof.borrow().as_ref() {
            Some(proof) if proof.verify() => Ok(()),
            Some(_) => Err(EngineError::Completeness(
                "query completeness proof rejected".into(),
            )),
            None => Err(EngineError::Completeness(
                "no completeness proof for the last statement".into(),
            )),
        }
    }

    /// List the names of all tables, alphabetically.
    ///
    /// Names only exist inside sealed catalog records, so this decrypts
    /// each schema rather than reading storage keys.
    pub fn tables(&self) -> Result<Vec<String>> {
        let catalog_key = self.master.derive_key("catalog");
        let mut names = Vec::new();
        for (key, sealed) in self.store.scan_prefix(CATALOG_PREFIX)? {
            let plain = self.open_record(&catalog_key, &key, &sealed)?;
            names.push(codec::decode_schema(&plain)?.name);
        }
        names.sort();
        Ok(names)
    }

    /// Fetch the schema of `table`, if it exists.
    pub fn schema(&self, table: &str) -> Result<Option<TableSchema>> {
        let key = self.catalog_key(table);
        match self.store.get(&key)? {
            None => Ok(None),
            Some(sealed) => {
                let plain = self.open_record(&self.master.derive_key("catalog"), &key, &sealed)?;
                Ok(Some(codec::decode_schema(&plain)?))
            }
        }
    }

    fn execute_statement(&mut self, statement: Statement) -> Result<QueryResult> {
        self.sse_pending.borrow_mut().clear();
        match statement {
            Statement::CreateTable { name, columns } => self.create_table(name, columns),
            Statement::DropTable { name } => self.drop_table(&name),
            Statement::CreateIndex {
                table,
                column,
                range: false,
            } => self.create_index(&table, &column),
            Statement::CreateIndex {
                table,
                column,
                range: true,
            } => self.create_range_index(&table, &column),
            Statement::DropIndex {
                table,
                column,
                range: false,
            } => self.drop_index(&table, &column),
            Statement::DropIndex {
                table,
                column,
                range: true,
            } => self.drop_range_index(&table, &column),
            Statement::Insert {
                table,
                columns,
                rows,
            } => self.insert(&table, columns, rows),
            Statement::Select {
                columns,
                table,
                predicate,
                group_by,
                having,
                order_by,
                limit,
            } => self.select(
                &table, columns, predicate, group_by, having, order_by, limit,
            ),
            Statement::Update {
                table,
                assignments,
                predicate,
            } => self.update(&table, assignments, predicate),
            Statement::Delete { table, predicate } => self.delete(&table, predicate),
            Statement::Explain(inner) => self.explain(*inner),
            Statement::Begin => self.begin_transaction(),
            Statement::Commit => self.commit_transaction(),
            Statement::Rollback => self.rollback_transaction(),
        }
    }

    /// Open a transaction: buffer subsequent writes and snapshot the
    /// audit head so `ROLLBACK` can restore it.
    fn begin_transaction(&mut self) -> Result<QueryResult> {
        if self.store.in_transaction() {
            return Err(EngineError::Schema("a transaction is already open".into()));
        }
        self.txn_audit_head = Some(self.audit_head);
        self.store.begin();
        Ok(QueryResult::Begin)
    }

    /// Commit the open transaction: flush its buffered writes as one
    /// atomic backend commit.
    fn commit_transaction(&mut self) -> Result<QueryResult> {
        if !self.store.in_transaction() {
            return Err(EngineError::Schema("no transaction is open".into()));
        }
        self.store.commit_transaction()?;
        self.txn_audit_head = None;
        Ok(QueryResult::Committed)
    }

    /// Roll back the open transaction: drop its buffered writes and
    /// restore the audit head to where `BEGIN` found it.
    fn rollback_transaction(&mut self) -> Result<QueryResult> {
        if !self.store.in_transaction() {
            return Err(EngineError::Schema("no transaction is open".into()));
        }
        self.store.rollback_transaction();
        if let Some(head) = self.txn_audit_head.take() {
            self.audit_head = head;
        }
        Ok(QueryResult::RolledBack)
    }

    /// Describe how a statement would be executed, without running it.
    fn explain(&self, inner: Statement) -> Result<QueryResult> {
        let (action, table, predicate, order_by, limit) = match &inner {
            Statement::Select {
                table,
                predicate,
                order_by,
                limit,
                ..
            } => (
                "SELECT",
                table,
                predicate,
                order_by.as_ref(),
                limit.as_ref(),
            ),
            Statement::Update {
                table, predicate, ..
            } => ("UPDATE", table, predicate, None, None),
            Statement::Delete { table, predicate } => ("DELETE", table, predicate, None, None),
            _ => {
                return Err(EngineError::Schema(
                    "EXPLAIN supports SELECT, UPDATE and DELETE".into(),
                ));
            }
        };
        let schema = self.expect_schema(table)?;
        let compiled = predicate
            .clone()
            .map(|p| compile_expr(&schema, p))
            .transpose()?;

        let mut steps = Vec::new();
        match compiled.as_ref().and_then(|f| indexed_eq_value(f, &schema)) {
            Some((col, _)) => {
                let kind = if schema.columns[col].primary_key {
                    "primary key"
                } else {
                    "secondary index"
                };
                steps.push(format!(
                    "{action}: {kind} lookup on {}.{}",
                    schema.name, schema.columns[col].name
                ));
            }
            None => match compiled
                .as_ref()
                .and_then(|f| range_indexed_pred(f, &schema))
            {
                Some((col, op, _)) => steps.push(format!(
                    "{action}: sealed range-index scan on {}.{} ({op})",
                    schema.name, schema.columns[col].name
                )),
                None => steps.push(format!("{action}: full scan of {}", schema.name)),
            },
        }
        if let Some(predicate) = predicate {
            steps.push(format!("filter: {predicate}"));
        }
        if let Some(ob) = order_by {
            match &ob.nearest_to {
                Some(_) => steps.push(format!(
                    "brute-force cosine scan: nearest to query vector on {}",
                    ob.column
                )),
                None => steps.push(format!(
                    "sort by {}{}",
                    ob.column,
                    if ob.descending { " DESC" } else { "" }
                )),
            }
        }
        if let Some(l) = limit {
            steps.push(format!("limit {} offset {}", l.count, l.offset));
        }
        Ok(QueryResult::Rows {
            columns: vec!["plan".into()],
            rows: steps.into_iter().map(|s| vec![Value::Text(s)]).collect(),
        })
    }

    fn create_table(&mut self, name: String, columns: Vec<ColumnDef>) -> Result<QueryResult> {
        if self.schema(&name)?.is_some() {
            return Err(EngineError::Schema(format!(
                "table {name:?} already exists"
            )));
        }
        let mut seen = std::collections::HashSet::new();
        for col in &columns {
            if !seen.insert(col.name.as_str()) {
                return Err(EngineError::Schema(format!(
                    "duplicate column {:?} in table {name:?}",
                    col.name
                )));
            }
        }
        if columns.iter().filter(|c| c.primary_key).count() > 1 {
            return Err(EngineError::Schema(format!(
                "table {name:?} declares more than one PRIMARY KEY column"
            )));
        }
        if let Some(col) = columns
            .iter()
            .find(|c| c.primary_key && matches!(c.ty, DataType::Vector(_)))
        {
            return Err(EngineError::Schema(format!(
                "vector column {:?} cannot be a PRIMARY KEY",
                col.name
            )));
        }
        let schema = TableSchema {
            name: name.clone(),
            columns,
        };
        let mut batch = Batch::new();
        self.add_schema(&mut batch, &schema)?;
        let tag = self.table_tag(&name);
        self.commit_audited(audit_kind::CREATE_TABLE, tag, batch)?;
        Ok(QueryResult::Created(name))
    }

    fn create_index(&mut self, table: &str, column: &str) -> Result<QueryResult> {
        let mut schema = self.expect_schema(table)?;
        let col = schema.column_index(column).ok_or_else(|| {
            EngineError::Schema(format!("unknown column {column:?} in table {table:?}"))
        })?;
        if schema.columns[col].primary_key {
            return Err(EngineError::Schema(format!(
                "column {column:?} is already indexed by PRIMARY KEY"
            )));
        }
        if schema.columns[col].indexed {
            return Err(EngineError::Schema(format!(
                "column {column:?} of table {table:?} is already indexed"
            )));
        }
        if matches!(schema.columns[col].ty, DataType::Vector(_)) {
            return Err(EngineError::Schema(format!(
                "vector column {column:?} cannot carry an equality index"
            )));
        }
        // Backfill entries for existing rows and flip the schema flag in
        // one committed batch: the index either exists fully or not at all.
        let table_key = self.table_key(table);
        let mut batch = Batch::new();
        for (key, sealed) in self.store.scan_prefix(&self.row_prefix(table))? {
            let row = codec::decode_row(&self.open_record(&table_key, &key, &sealed)?)?;
            if row[col] != Value::Null {
                self.add_index_entry(
                    &mut batch,
                    table,
                    &table_key,
                    col,
                    &row[col],
                    rowid_from_key(&key),
                )?;
            }
        }
        schema.columns[col].indexed = true;
        self.add_schema(&mut batch, &schema)?;
        self.commit_audited(audit_kind::CREATE_INDEX, self.table_tag(table), batch)?;
        Ok(QueryResult::IndexCreated {
            table: table.to_string(),
            column: column.to_string(),
            range: false,
        })
    }

    fn drop_index(&mut self, table: &str, column: &str) -> Result<QueryResult> {
        let mut schema = self.expect_schema(table)?;
        let col = schema.column_index(column).ok_or_else(|| {
            EngineError::Schema(format!("unknown column {column:?} in table {table:?}"))
        })?;
        if !schema.columns[col].indexed {
            return Err(EngineError::Schema(format!(
                "column {column:?} of table {table:?} is not indexed \
                 (a PRIMARY KEY index cannot be dropped)"
            )));
        }
        let mut batch = Batch::new();
        for prefix in [
            self.index_column_prefix(table, col),
            self.sse_column_prefix(table, col),
            self.sse_counter_prefix(table, col),
        ] {
            for (key, _) in self.store.scan_prefix(&prefix)? {
                self.delete_record(&mut batch, &key)?;
            }
        }
        schema.columns[col].indexed = false;
        self.add_schema(&mut batch, &schema)?;
        self.commit_audited(audit_kind::DROP_INDEX, self.table_tag(table), batch)?;
        Ok(QueryResult::IndexDropped {
            table: table.to_string(),
            column: column.to_string(),
            range: false,
        })
    }

    fn create_range_index(&mut self, table: &str, column: &str) -> Result<QueryResult> {
        let mut schema = self.expect_schema(table)?;
        let col = schema.column_index(column).ok_or_else(|| {
            EngineError::Schema(format!("unknown column {column:?} in table {table:?}"))
        })?;
        if schema.columns[col].range_indexed {
            return Err(EngineError::Schema(format!(
                "column {column:?} of table {table:?} already has a range index"
            )));
        }
        if matches!(schema.columns[col].ty, DataType::Vector(_)) {
            return Err(EngineError::Schema(format!(
                "vector column {column:?} has no order; a range index cannot serve it"
            )));
        }
        // Build the sorted blob from existing rows and persist it with
        // the schema flag in one committed batch.
        let table_key = self.table_key(table);
        let mut entries: Vec<(Value, u64)> = Vec::new();
        for (key, sealed) in self.store.scan_prefix(&self.row_prefix(table))? {
            let row = codec::decode_row(&self.open_record(&table_key, &key, &sealed)?)?;
            if row[col] != Value::Null {
                entries.push((row[col].clone(), rowid_from_key(&key)));
            }
        }
        sort_range_entries(&mut entries);
        let mut batch = Batch::new();
        self.add_range_blob(&mut batch, table, &table_key, col, &entries)?;
        schema.columns[col].range_indexed = true;
        self.add_schema(&mut batch, &schema)?;
        self.commit_audited(audit_kind::CREATE_INDEX, self.table_tag(table), batch)?;
        Ok(QueryResult::IndexCreated {
            table: table.to_string(),
            column: column.to_string(),
            range: true,
        })
    }

    fn drop_range_index(&mut self, table: &str, column: &str) -> Result<QueryResult> {
        let mut schema = self.expect_schema(table)?;
        let col = schema.column_index(column).ok_or_else(|| {
            EngineError::Schema(format!("unknown column {column:?} in table {table:?}"))
        })?;
        if !schema.columns[col].range_indexed {
            return Err(EngineError::Schema(format!(
                "column {column:?} of table {table:?} has no range index"
            )));
        }
        let mut batch = Batch::new();
        self.delete_record(&mut batch, &self.range_index_key(table, col))?;
        for (key, _) in self
            .store
            .scan_prefix(&self.ore_column_prefix(table, col))?
        {
            self.delete_record(&mut batch, &key)?;
        }
        schema.columns[col].range_indexed = false;
        self.add_schema(&mut batch, &schema)?;
        self.commit_audited(audit_kind::DROP_INDEX, self.table_tag(table), batch)?;
        Ok(QueryResult::IndexDropped {
            table: table.to_string(),
            column: column.to_string(),
            range: true,
        })
    }

    fn drop_table(&mut self, name: &str) -> Result<QueryResult> {
        self.expect_schema(name)?;
        let mut batch = Batch::new();
        for prefix in [
            self.row_prefix(name),
            self.index_prefix(name),
            self.range_prefix(name),
            self.sse_table_prefix(name),
            self.sse_counter_table_prefix(name),
            self.ore_table_prefix(name),
        ] {
            for (key, _) in self.store.scan_prefix(&prefix)? {
                self.delete_record(&mut batch, &key)?;
            }
        }
        self.delete_record(&mut batch, &self.seq_key(name))?;
        self.delete_record(&mut batch, &self.catalog_key(name))?;
        self.commit_audited(audit_kind::DROP_TABLE, self.table_tag(name), batch)?;
        Ok(QueryResult::Dropped(name.to_string()))
    }

    fn insert(
        &mut self,
        table: &str,
        columns: Option<Vec<String>>,
        rows: Vec<Vec<Literal>>,
    ) -> Result<QueryResult> {
        let schema = self.expect_schema(table)?;

        // Map the provided column order onto schema positions.
        let positions: Vec<usize> = match &columns {
            None => (0..schema.columns.len()).collect(),
            Some(names) => names
                .iter()
                .map(|n| {
                    schema.column_index(n).ok_or_else(|| {
                        EngineError::Schema(format!("unknown column {n:?} in table {table:?}"))
                    })
                })
                .collect::<Result<_>>()?,
        };

        let table_key = self.table_key(table);
        let pk = pk_column(&schema);
        let maintained = maintained_columns(&schema);

        // Validate the whole batch — types, arity and the primary key —
        // before writing anything, so a rejected INSERT statement never
        // leaves some of its rows behind.
        let mut batch: Vec<Vec<Value>> = Vec::with_capacity(rows.len());
        let mut batch_pk_prefixes = std::collections::HashSet::new();
        for literals in rows {
            if literals.len() != positions.len() {
                return Err(EngineError::Type(format!(
                    "expected {} values, got {}",
                    positions.len(),
                    literals.len()
                )));
            }
            let mut row = vec![Value::Null; schema.columns.len()];
            for (pos, literal) in positions.iter().zip(literals) {
                row[*pos] = coerce(literal, &schema.columns[*pos])?;
            }
            if let Some(pk_idx) = pk {
                let value = &row[pk_idx];
                if *value == Value::Null {
                    return Err(EngineError::Constraint(format!(
                        "primary key {:?} cannot be NULL",
                        schema.columns[pk_idx].name
                    )));
                }
                let duplicate = !batch_pk_prefixes
                    .insert(self.pk_uniqueness_token(table, pk_idx, value))
                    || !self
                        .index_rowids(table, &table_key, pk_idx, value)?
                        .is_empty();
                if duplicate {
                    return Err(EngineError::Constraint(format!(
                        "duplicate value for primary key {:?}",
                        schema.columns[pk_idx].name
                    )));
                }
            }
            batch.push(row);
        }

        // One WAL record and one fsync for the whole statement: rows,
        // index entries and the sequence land atomically together.
        let mut next_id = self.load_seq(table, &table_key)?;
        let count = batch.len();
        let inserted_rows = batch;
        let mut writes = Batch::new();
        for row in &inserted_rows {
            let key = self.row_key(table, next_id);
            self.seal_record(&mut writes, &table_key, &key, &codec::encode_row(row))?;
            for &col in &maintained {
                if row[col] != Value::Null {
                    self.add_index_entry(&mut writes, table, &table_key, col, &row[col], next_id)?;
                }
            }
            next_id += 1;
        }
        self.add_seq(&mut writes, table, &table_key, next_id)?;
        for col in range_indexed_columns(&schema) {
            let mut entries = self.load_range_index(table, &table_key, col)?;
            let first_id = next_id - count as u64;
            for (offset, row) in inserted_rows.iter().enumerate() {
                if row[col] != Value::Null {
                    entries.push((row[col].clone(), first_id + offset as u64));
                }
            }
            sort_range_entries(&mut entries);
            self.add_range_blob(&mut writes, table, &table_key, col, &entries)?;
        }
        self.commit_audited(audit_kind::INSERT, self.table_tag(table), writes)?;
        Ok(QueryResult::Inserted(count))
    }

    #[allow(clippy::too_many_arguments)] // one per SELECT clause; a struct would not read clearer
    fn select(
        &mut self,
        table: &str,
        projection: Projection,
        predicate: Option<Expr>,
        group_by: Vec<String>,
        having: Option<HavingExpr>,
        order_by: Option<OrderBy>,
        limit: Option<Limit>,
    ) -> Result<QueryResult> {
        let schema = self.expect_schema(table)?;
        let filter = predicate.map(|p| compile_expr(&schema, p)).transpose()?;

        // Aggregate / GROUP BY / HAVING queries take a separate path:
        // collect the filtered rows, then fold them into groups.
        if let Projection::Items(items) = &projection {
            if order_by.is_some() {
                return Err(EngineError::Schema(
                    "ORDER BY is not yet supported with aggregates or GROUP BY".into(),
                ));
            }
            let table_key = self.table_key(table);
            let mut rows = Vec::new();
            for (_, row) in self.candidate_rows(table, &schema, filter.as_ref(), &table_key)? {
                if let Some(filter) = &filter
                    && !filter.matches(&row)?
                {
                    continue;
                }
                rows.push(row);
            }
            return aggregate(&schema, table, items, &group_by, having, rows, limit);
        }

        let output: Vec<usize> = match &projection {
            Projection::All => (0..schema.columns.len()).collect(),
            Projection::Columns(names) => names
                .iter()
                .map(|n| {
                    schema.column_index(n).ok_or_else(|| {
                        EngineError::Schema(format!("unknown column {n:?} in table {table:?}"))
                    })
                })
                .collect::<Result<_>>()?,
            Projection::Items(_) => unreachable!("handled above"),
        };
        let column_names: Vec<String> = output
            .iter()
            .map(|&i| schema.columns[i].name.clone())
            .collect();

        let sort_index = order_by
            .as_ref()
            .map(|ob| {
                schema.column_index(&ob.column).ok_or_else(|| {
                    EngineError::Schema(format!(
                        "unknown column {:?} in table {table:?}",
                        ob.column
                    ))
                })
            })
            .transpose()?;

        let table_key = self.table_key(table);
        let mut rows = Vec::new();
        let mut matched_ids = Vec::new();
        for (key, row) in self.candidate_rows(table, &schema, filter.as_ref(), &table_key)? {
            if let Some(filter) = &filter
                && !filter.matches(&row)?
            {
                continue;
            }
            matched_ids.push(rowid_from_key(&key));
            rows.push(row);
        }
        self.record_select_proof(table, &schema, filter.as_ref(), &table_key, &matched_ids)?;

        // Sort whole rows first so ORDER BY works on unprojected columns.
        if let (Some(index), Some(ob)) = (sort_index, &order_by) {
            let is_vector = matches!(schema.columns[index].ty, DataType::Vector(_));
            match &ob.nearest_to {
                Some(query) => {
                    if !is_vector {
                        return Err(EngineError::Type(format!(
                            "NEAREST TO requires a VECTOR column; {:?} is not one",
                            ob.column
                        )));
                    }
                    // Brute-force cosine scan: exact, over decrypted rows.
                    let mut keyed: Vec<(f32, Vec<Value>)> = rows
                        .into_iter()
                        .map(|row| {
                            let distance = match &row[index] {
                                Value::Vector(v) => cosine_distance(v, query),
                                _ => f32::INFINITY, // NULLs sort last
                            };
                            (distance, row)
                        })
                        .collect();
                    keyed.sort_by(|a, b| a.0.total_cmp(&b.0));
                    rows = keyed.into_iter().map(|(_, row)| row).collect();
                }
                None => {
                    if is_vector {
                        return Err(EngineError::Type(format!(
                            "vector column {:?} has no order; use ORDER BY {} NEAREST TO [..]",
                            ob.column, ob.column
                        )));
                    }
                    rows.sort_by(|a, b| {
                        let ord = compare_values(&a[index], &b[index]);
                        if ob.descending { ord.reverse() } else { ord }
                    });
                }
            }
        }

        let rows: Vec<Vec<Value>> = match limit {
            Some(Limit { count, offset }) => rows
                .into_iter()
                .skip(offset as usize)
                .take(count as usize)
                .map(|row| output.iter().map(|&i| row[i].clone()).collect())
                .collect(),
            None => rows
                .into_iter()
                .map(|row| output.iter().map(|&i| row[i].clone()).collect())
                .collect(),
        };
        Ok(QueryResult::Rows {
            columns: column_names,
            rows,
        })
    }

    fn update(
        &mut self,
        table: &str,
        assignments: Vec<Assignment>,
        predicate: Option<Expr>,
    ) -> Result<QueryResult> {
        let schema = self.expect_schema(table)?;
        let filter = predicate.map(|p| compile_expr(&schema, p)).transpose()?;

        // Resolve `SET` targets to (index, typed value) against the schema.
        let mut resolved: Vec<(usize, Value)> = Vec::with_capacity(assignments.len());
        let mut seen = std::collections::HashSet::new();
        for assignment in assignments {
            let index = schema.column_index(&assignment.column).ok_or_else(|| {
                EngineError::Schema(format!(
                    "unknown column {:?} in table {table:?}",
                    assignment.column
                ))
            })?;
            if !seen.insert(index) {
                return Err(EngineError::Schema(format!(
                    "column {:?} assigned twice",
                    assignment.column
                )));
            }
            resolved.push((index, coerce(assignment.value, &schema.columns[index])?));
        }

        let table_key = self.table_key(table);
        let pk = pk_column(&schema);
        // The value a PK column is being set to, if any. Assignments are
        // literals, so every matched row would receive the same value.
        let new_pk: Option<&Value> = pk.and_then(|pk_idx| {
            resolved
                .iter()
                .find(|(index, _)| *index == pk_idx)
                .map(|(_, value)| value)
        });

        let mut changed: Vec<(Vec<u8>, Vec<Value>, Vec<Value>)> = Vec::new();
        for (key, row) in self.candidate_rows(table, &schema, filter.as_ref(), &table_key)? {
            let matches = match &filter {
                Some(filter) => filter.matches(&row)?,
                None => true,
            };
            if matches {
                let mut new_row = row.clone();
                for (index, value) in &resolved {
                    new_row[*index] = value.clone();
                }
                changed.push((key, row, new_row));
            }
        }

        // Validate a PK reassignment fully before writing anything.
        if let (Some(pk_idx), Some(new_pk)) = (pk, new_pk) {
            if *new_pk == Value::Null {
                return Err(EngineError::Constraint(format!(
                    "primary key {:?} cannot be NULL",
                    schema.columns[pk_idx].name
                )));
            }
            if changed.len() > 1 {
                return Err(EngineError::Constraint(format!(
                    "UPDATE would assign the same primary key to {} rows",
                    changed.len()
                )));
            }
            if let Some((key, _, _)) = changed.first() {
                let holders = self.index_rowids(table, &table_key, pk_idx, new_pk)?;
                if holders.iter().any(|&id| id != rowid_from_key(key)) {
                    return Err(EngineError::Constraint(format!(
                        "duplicate value for primary key {:?}",
                        schema.columns[pk_idx].name
                    )));
                }
            }
        }

        let maintained = maintained_columns(&schema);
        let count = changed.len();
        let mut writes = Batch::new();
        for (key, old_row, new_row) in &changed {
            let rowid = rowid_from_key(key);
            for &col in &maintained {
                if old_row[col] != new_row[col] {
                    if old_row[col] != Value::Null {
                        self.remove_index_entry(
                            &mut writes,
                            table,
                            &table_key,
                            col,
                            &old_row[col],
                            rowid,
                        )?;
                    }
                    if new_row[col] != Value::Null {
                        self.add_index_entry(
                            &mut writes,
                            table,
                            &table_key,
                            col,
                            &new_row[col],
                            rowid,
                        )?;
                    }
                }
            }
            self.seal_record(&mut writes, &table_key, key, &codec::encode_row(new_row))?;
        }
        for col in range_indexed_columns(&schema) {
            if changed.iter().all(|(_, o, n)| o[col] == n[col]) {
                continue;
            }
            let mut entries = self.load_range_index(table, &table_key, col)?;
            for (key, old_row, new_row) in &changed {
                if old_row[col] == new_row[col] {
                    continue;
                }
                let rowid = rowid_from_key(key);
                entries.retain(|(v, id)| !(*id == rowid && *v == old_row[col]));
                if new_row[col] != Value::Null {
                    entries.push((new_row[col].clone(), rowid));
                }
            }
            sort_range_entries(&mut entries);
            self.add_range_blob(&mut writes, table, &table_key, col, &entries)?;
        }
        self.commit_audited(audit_kind::UPDATE, self.table_tag(table), writes)?;
        Ok(QueryResult::Updated(count))
    }

    fn delete(&mut self, table: &str, predicate: Option<Expr>) -> Result<QueryResult> {
        let schema = self.expect_schema(table)?;
        let filter = predicate.map(|p| compile_expr(&schema, p)).transpose()?;
        let table_key = self.table_key(table);

        let maintained = maintained_columns(&schema);
        let mut doomed: Vec<(Vec<u8>, Vec<Value>)> = Vec::new();
        for (key, row) in self.candidate_rows(table, &schema, filter.as_ref(), &table_key)? {
            let matches = match &filter {
                Some(filter) => filter.matches(&row)?,
                None => true,
            };
            if matches {
                doomed.push((key, row));
            }
        }
        let count = doomed.len();
        let mut writes = Batch::new();
        for (key, row) in &doomed {
            let rowid = rowid_from_key(key);
            for &col in &maintained {
                if row[col] != Value::Null {
                    self.remove_index_entry(&mut writes, table, &table_key, col, &row[col], rowid)?;
                }
            }
            self.delete_record(&mut writes, key)?;
        }
        for col in range_indexed_columns(&schema) {
            if doomed.iter().all(|(_, row)| row[col] == Value::Null) {
                continue;
            }
            let mut entries = self.load_range_index(table, &table_key, col)?;
            for (key, row) in &doomed {
                let rowid = rowid_from_key(key);
                entries.retain(|(v, id)| !(*id == rowid && *v == row[col]));
            }
            self.add_range_blob(&mut writes, table, &table_key, col, &entries)?;
        }
        self.commit_audited(audit_kind::DELETE, self.table_tag(table), writes)?;
        Ok(QueryResult::Deleted(count))
    }

    // -- helpers -------------------------------------------------------

    fn expect_schema(&self, table: &str) -> Result<TableSchema> {
        self.schema(table)?
            .ok_or_else(|| EngineError::Schema(format!("no such table: {table:?}")))
    }

    fn table_key(&self, table: &str) -> CipherKey {
        self.master.derive_key(&format!("table:{table}"))
    }

    fn generation_cipher(&self) -> CipherKey {
        self.master.derive_key("generation")
    }

    fn current_generation(&self, object_key: &[u8]) -> Result<u64> {
        read_generation(&self.store, &self.master, object_key)
    }

    /// Seal `plain` under the next generation of `object_key` and record
    /// that generation in the same batch.
    fn seal_record(
        &self,
        batch: &mut Batch,
        cipher: &CipherKey,
        object_key: &[u8],
        plain: &[u8],
    ) -> Result<()> {
        let mut next = self.current_generation(object_key)?;
        for (is_delete, key, value) in batch.entries() {
            if key == generation_key(object_key).as_slice() {
                if is_delete {
                    next = 0;
                } else {
                    next = open_generation(&self.master, key, value)?;
                }
            }
        }
        next = next.saturating_add(1);
        let sealed = cipher.seal(plain, &aad_with_generation(object_key, next));
        batch.put(object_key, &sealed);
        let gkey = generation_key(object_key);
        let gsealed = self.generation_cipher().seal(&next.to_le_bytes(), &gkey);
        batch.put(&gkey, &gsealed);
        Ok(())
    }

    fn open_record(&self, cipher: &CipherKey, object_key: &[u8], sealed: &[u8]) -> Result<Vec<u8>> {
        let generation = self.current_generation(object_key)?;
        if generation == 0 {
            return Err(EngineError::Corrupt(
                "sealed object has no generation".into(),
            ));
        }
        cipher
            .open(sealed, &aad_with_generation(object_key, generation))
            .map_err(EngineError::from)
    }

    /// Delete an object and advance its generation so the previous
    /// envelope cannot be dropped back onto the same key.
    fn delete_record(&self, batch: &mut Batch, object_key: &[u8]) -> Result<()> {
        let mut next = self.current_generation(object_key)?;
        next = next.saturating_add(1);
        batch.delete(object_key);
        let gkey = generation_key(object_key);
        let gsealed = self.generation_cipher().seal(&next.to_le_bytes(), &gkey);
        batch.put(&gkey, &gsealed);
        Ok(())
    }

    /// Opaque identifier for a table inside storage keys. Deterministic
    /// (lookups must be repeatable) but reveals nothing about the name.
    fn table_tag(&self, table: &str) -> [u8; TABLE_TAG_LEN] {
        let full = self.master.keyed_tag("table-name", table.as_bytes());
        full[..TABLE_TAG_LEN].try_into().unwrap()
    }

    fn catalog_key(&self, table: &str) -> Vec<u8> {
        let mut key = CATALOG_PREFIX.to_vec();
        key.extend_from_slice(&self.table_tag(table));
        key
    }

    fn seq_key(&self, table: &str) -> Vec<u8> {
        let mut key = b"\x00seq\x00".to_vec();
        key.extend_from_slice(&self.table_tag(table));
        key
    }

    fn row_prefix(&self, table: &str) -> Vec<u8> {
        let mut prefix = b"r\x00".to_vec();
        prefix.extend_from_slice(&self.table_tag(table));
        prefix
    }

    fn index_prefix(&self, table: &str) -> Vec<u8> {
        let mut prefix = b"x\x00".to_vec();
        prefix.extend_from_slice(&self.table_tag(table));
        prefix
    }

    /// Prefix of all index entries for one column of a table.
    fn index_column_prefix(&self, table: &str, col: usize) -> Vec<u8> {
        let mut prefix = self.index_prefix(table);
        prefix.extend_from_slice(&(col as u16).to_be_bytes());
        prefix
    }

    /// Prefix of the legacy DET index entries for one column *value*.
    /// Kept so databases written before forward-private SSE still open.
    fn index_value_prefix(&self, table: &str, col: usize, value: &Value) -> Vec<u8> {
        let encoded = codec::encode_row(std::slice::from_ref(value));
        let value_tag = self
            .master
            .keyed_tag(&format!("index:{table}:{col}"), &encoded);
        let mut prefix = self.index_column_prefix(table, col);
        prefix.extend_from_slice(&value_tag[..TABLE_TAG_LEN]);
        prefix
    }

    fn sse_prf_key(&self, table: &str, col: usize) -> [u8; 32] {
        self.master.derive_seed(&format!("sse:{table}:{col}"))
    }

    fn ore_prf_key(&self, table: &str, col: usize) -> [u8; 32] {
        self.master.derive_seed(&format!("fh-ore:{table}:{col}"))
    }

    fn encoded_value(value: &Value) -> Vec<u8> {
        codec::encode_row(std::slice::from_ref(value))
    }

    /// In-memory uniqueness token for a primary-key value (never stored).
    fn pk_uniqueness_token(&self, table: &str, col: usize, value: &Value) -> Vec<u8> {
        ciphra_crypto::sse::keyword_tag(&self.sse_prf_key(table, col), &Self::encoded_value(value))
            .to_vec()
    }

    fn sse_table_prefix(&self, table: &str) -> Vec<u8> {
        let mut prefix = SSE_PREFIX.to_vec();
        prefix.extend_from_slice(&self.table_tag(table));
        prefix
    }

    fn sse_counter_table_prefix(&self, table: &str) -> Vec<u8> {
        let mut prefix = SSE_COUNTER_PREFIX.to_vec();
        prefix.extend_from_slice(&self.table_tag(table));
        prefix
    }

    fn ore_table_prefix(&self, table: &str) -> Vec<u8> {
        let mut prefix = ORE_PREFIX.to_vec();
        prefix.extend_from_slice(&self.table_tag(table));
        prefix
    }

    fn sse_column_prefix(&self, table: &str, col: usize) -> Vec<u8> {
        let mut prefix = SSE_PREFIX.to_vec();
        prefix.extend_from_slice(&self.table_tag(table));
        prefix.extend_from_slice(&(col as u16).to_be_bytes());
        prefix
    }

    fn sse_counter_prefix(&self, table: &str, col: usize) -> Vec<u8> {
        let mut prefix = SSE_COUNTER_PREFIX.to_vec();
        prefix.extend_from_slice(&self.table_tag(table));
        prefix.extend_from_slice(&(col as u16).to_be_bytes());
        prefix
    }

    fn sse_counter_key(&self, table: &str, col: usize, value: &Value) -> Vec<u8> {
        let tag = ciphra_crypto::sse::keyword_tag(
            &self.sse_prf_key(table, col),
            &Self::encoded_value(value),
        );
        let mut key = self.sse_counter_prefix(table, col);
        key.extend_from_slice(&tag);
        key
    }

    fn sse_entry_key(&self, table: &str, col: usize, label: &[u8; 16]) -> Vec<u8> {
        let mut key = self.sse_column_prefix(table, col);
        key.extend_from_slice(label);
        key
    }

    fn load_sse_counter(
        &self,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        value: &Value,
    ) -> Result<u64> {
        let key = self.sse_counter_key(table, col, value);
        if let Some(pending) = self.sse_pending.borrow().get(&key) {
            return Ok(*pending);
        }
        match self.store.get(&key)? {
            None => Ok(0),
            Some(sealed) => {
                let plain = self.open_record(table_key, &key, &sealed)?;
                let bytes: [u8; 8] = plain
                    .as_slice()
                    .try_into()
                    .map_err(|_| EngineError::Corrupt("bad SSE counter".into()))?;
                Ok(u64::from_le_bytes(bytes))
            }
        }
    }

    fn store_sse_counter(
        &self,
        batch: &mut Batch,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        value: &Value,
        counter: u64,
    ) -> Result<()> {
        let key = self.sse_counter_key(table, col, value);
        self.seal_record(batch, table_key, &key, &counter.to_le_bytes())?;
        self.sse_pending.borrow_mut().insert(key, counter);
        Ok(())
    }

    /// Row ids holding `value` in column `col`. Forward-private SSE is
    /// consulted first; legacy DET tags are merged in so pre-upgrade
    /// databases keep answering equality lookups.
    fn index_rowids(
        &self,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        value: &Value,
    ) -> Result<Vec<u64>> {
        let mut rowids = self.sse_rowids(table, table_key, col, value)?;
        let prefix = self.index_value_prefix(table, col, value);
        for (key, sealed) in self.store.scan_prefix(&prefix)? {
            self.open_record(table_key, &key, &sealed)?;
            let id = rowid_from_key(&key);
            if !rowids.contains(&id) {
                rowids.push(id);
            }
        }
        rowids.sort_unstable();
        Ok(rowids)
    }

    fn sse_rowids(
        &self,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        value: &Value,
    ) -> Result<Vec<u64>> {
        let counter = self.load_sse_counter(table, table_key, col, value)?;
        let encoded = Self::encoded_value(value);
        let prf = self.sse_prf_key(table, col);
        let mut rowids = Vec::new();
        for c in 1..=counter {
            let label = ciphra_crypto::sse::insert_label(&prf, &encoded, c);
            let key = self.sse_entry_key(table, col, &label);
            if let Some(sealed) = self.store.get(&key)? {
                let plain = self.open_record(table_key, &key, &sealed)?;
                let bytes: [u8; 8] = plain
                    .as_slice()
                    .try_into()
                    .map_err(|_| EngineError::Corrupt("bad SSE entry".into()))?;
                rowids.push(u64::from_le_bytes(bytes));
            }
        }
        Ok(rowids)
    }

    fn sse_slots(
        &self,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        value: &Value,
    ) -> Result<Vec<completeness::EqualitySlot>> {
        let counter = self.load_sse_counter(table, table_key, col, value)?;
        let encoded = Self::encoded_value(value);
        let prf = self.sse_prf_key(table, col);
        let mut slots = Vec::new();
        for c in 1..=counter {
            let label = ciphra_crypto::sse::insert_label(&prf, &encoded, c);
            let key = self.sse_entry_key(table, col, &label);
            let rowid = match self.store.get(&key)? {
                Some(sealed) => {
                    let plain = self.open_record(table_key, &key, &sealed)?;
                    let bytes: [u8; 8] = plain
                        .as_slice()
                        .try_into()
                        .map_err(|_| EngineError::Corrupt("bad SSE entry".into()))?;
                    Some(u64::from_le_bytes(bytes))
                }
                None => None,
            };
            slots.push(completeness::EqualitySlot {
                counter: c,
                label,
                rowid,
            });
        }
        Ok(slots)
    }

    fn range_prefix(&self, table: &str) -> Vec<u8> {
        let mut prefix = RANGE_PREFIX.to_vec();
        prefix.extend_from_slice(&self.table_tag(table));
        prefix
    }

    /// Key of the sealed range-index blob for one column.
    fn range_index_key(&self, table: &str, col: usize) -> Vec<u8> {
        let mut key = self.range_prefix(table);
        key.extend_from_slice(&(col as u16).to_be_bytes());
        key
    }

    /// Decrypt and decode a column's range blob (empty if absent).
    fn load_range_index(
        &self,
        table: &str,
        table_key: &CipherKey,
        col: usize,
    ) -> Result<Vec<(Value, u64)>> {
        let key = self.range_index_key(table, col);
        match self.store.get(&key)? {
            None => Ok(Vec::new()),
            Some(sealed) => codec::decode_range_blob(&self.open_record(table_key, &key, &sealed)?),
        }
    }

    /// Seal a sorted range blob into the batch and refresh FH-ORE tokens.
    fn add_range_blob(
        &self,
        batch: &mut Batch,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        entries: &[(Value, u64)],
    ) -> Result<()> {
        let key = self.range_index_key(table, col);
        self.seal_record(batch, table_key, &key, &codec::encode_range_blob(entries))?;
        self.rewrite_ore_tokens(batch, table, table_key, col, entries)
    }

    fn ore_column_prefix(&self, table: &str, col: usize) -> Vec<u8> {
        let mut prefix = ORE_PREFIX.to_vec();
        prefix.extend_from_slice(&self.table_tag(table));
        prefix.extend_from_slice(&(col as u16).to_be_bytes());
        prefix
    }

    /// Replace every FH-ORE token for this column with a fresh
    /// equal-frequency assignment. Tokens are randomized, so equal
    /// values never share a ciphertext.
    fn rewrite_ore_tokens(
        &self,
        batch: &mut Batch,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        entries: &[(Value, u64)],
    ) -> Result<()> {
        for (key, _) in self
            .store
            .scan_prefix(&self.ore_column_prefix(table, col))?
        {
            self.delete_record(batch, &key)?;
        }
        let n = entries.len();
        let ore_key = self.ore_prf_key(table, col);
        for (rank, (value, rowid)) in entries.iter().enumerate() {
            let encoded = Self::encoded_value(value);
            let bucket = ciphra_crypto::ore::bucket_for_rank(rank, n);
            let token = ciphra_crypto::ore::seal_token(&ore_key, bucket, &encoded);
            let mut key = self.ore_column_prefix(table, col);
            key.extend_from_slice(&token);
            let mut payload = encoded;
            payload.extend_from_slice(&rowid.to_le_bytes());
            self.seal_record(batch, table_key, &key, &payload)?;
        }
        Ok(())
    }

    fn add_index_entry(
        &self,
        batch: &mut Batch,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        value: &Value,
        rowid: u64,
    ) -> Result<()> {
        let next = self.load_sse_counter(table, table_key, col, value)? + 1;
        let label = ciphra_crypto::sse::insert_label(
            &self.sse_prf_key(table, col),
            &Self::encoded_value(value),
            next,
        );
        let key = self.sse_entry_key(table, col, &label);
        self.seal_record(batch, table_key, &key, &rowid.to_le_bytes())?;
        self.store_sse_counter(batch, table, table_key, col, value, next)
    }

    fn remove_index_entry(
        &self,
        batch: &mut Batch,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        value: &Value,
        rowid: u64,
    ) -> Result<()> {
        let counter = self.load_sse_counter(table, table_key, col, value)?;
        let encoded = Self::encoded_value(value);
        let prf = self.sse_prf_key(table, col);
        for c in 1..=counter {
            let label = ciphra_crypto::sse::insert_label(&prf, &encoded, c);
            let key = self.sse_entry_key(table, col, &label);
            if let Some(sealed) = self.store.get(&key)? {
                let plain = self.open_record(table_key, &key, &sealed)?;
                if plain.as_slice() == rowid.to_le_bytes() {
                    self.delete_record(batch, &key)?;
                    break;
                }
            }
        }
        // Legacy DET entry, if this database still has one.
        let mut legacy = self.index_value_prefix(table, col, value);
        legacy.extend_from_slice(&rowid.to_be_bytes());
        if self.store.get(&legacy)?.is_some() {
            self.delete_record(batch, &legacy)?;
        }
        Ok(())
    }

    /// Fetch the rows a filtered operation must consider. When the
    /// predicate pins an indexed column to a value (an `col = literal`
    /// conjunct on the primary key or a `CREATE INDEX` column), this is
    /// an index lookup instead of a full scan. Callers still apply the
    /// complete predicate to what is returned.
    /// Record one query's predicate usage for the index advisor.
    /// `scanned` is the number of rows a full scan examined (0 for an
    /// index path). Columns are de-duplicated within a query.
    fn record_query(&self, table: &str, filter: &CompiledExpr, scanned: u64) {
        let mut eq = std::collections::HashSet::new();
        let mut range = std::collections::HashSet::new();
        collect_predicates(filter, &mut eq, &mut range);
        if eq.is_empty() && range.is_empty() {
            return;
        }
        let mut advisor = self.advisor.borrow_mut();
        advisor.queries += 1;
        for col in eq {
            let stat = advisor.stats.entry((table.to_string(), col)).or_default();
            stat.eq += 1;
            stat.scan_rows += scanned;
        }
        for col in range {
            let stat = advisor.stats.entry((table.to_string(), col)).or_default();
            stat.range += 1;
            stat.scan_rows += scanned;
        }
    }

    /// Index recommendations from the query telemetry gathered this
    /// session: columns filtered by equality without an index, or by
    /// range without a range index. Ranked by scan cost then frequency.
    /// Pure advice — it creates nothing.
    pub fn advise(&self) -> Result<Vec<IndexAdvice>> {
        let advisor = self.advisor.borrow();
        let mut out = Vec::new();
        for ((table, column), stat) in &advisor.stats {
            let Some(schema) = self.schema(table)? else {
                continue; // table dropped since it was queried
            };
            let Some(ci) = schema.column_index(column) else {
                continue;
            };
            let col = &schema.columns[ci];
            if stat.eq > 0 && !col.indexed && !col.primary_key {
                out.push(IndexAdvice {
                    table: table.clone(),
                    column: column.clone(),
                    range: false,
                    predicates: stat.eq,
                    scan_rows: stat.scan_rows,
                    statement: format!("CREATE INDEX ON {table} ({column})"),
                });
            }
            if stat.range > 0 && !col.range_indexed {
                out.push(IndexAdvice {
                    table: table.clone(),
                    column: column.clone(),
                    range: true,
                    predicates: stat.range,
                    scan_rows: stat.scan_rows,
                    statement: format!("CREATE RANGE INDEX ON {table} ({column})"),
                });
            }
        }
        out.sort_by(|a, b| {
            b.scan_rows
                .cmp(&a.scan_rows)
                .then(b.predicates.cmp(&a.predicates))
                .then(a.table.cmp(&b.table))
                .then(a.column.cmp(&b.column))
        });
        Ok(out)
    }

    /// Number of predicate-bearing queries observed since the last reset.
    pub fn advisor_query_count(&self) -> u64 {
        self.advisor.borrow().queries
    }

    /// Forget all collected query telemetry.
    pub fn advisor_reset(&self) {
        *self.advisor.borrow_mut() = Advisor::default();
    }

    fn candidate_rows(
        &self,
        table: &str,
        schema: &TableSchema,
        filter: Option<&CompiledExpr>,
        table_key: &CipherKey,
    ) -> Result<Vec<(Vec<u8>, Vec<Value>)>> {
        if let Some(filter) = filter
            && let Some((col, value)) = indexed_eq_value(filter, schema)
        {
            let mut fetched = Vec::new();
            for rowid in self.index_rowids(table, table_key, col, value)? {
                let key = self.row_key(table, rowid);
                match self.store.get(&key)? {
                    // A dangling index entry (crash between the two
                    // writes) reads as absent.
                    None => continue,
                    Some(sealed) => fetched.push((key, sealed)),
                }
            }
            let rows = self.open_padded_rows(table_key, fetched)?;
            self.record_query(table, filter, 0); // index lookup: no scan cost
            return Ok(rows);
        }
        if let Some(filter) = filter
            && let Some((col, op, value)) = range_indexed_pred(filter, schema)
        {
            // Prefer FH-ORE tokens when present; fall back to the sealed
            // sorted blob (legacy range indexes written before ORE).
            let mut fetched = Vec::new();
            let ore_hits = self.ore_matching_rowids(table, table_key, col, op, value)?;
            let rowids = if !ore_hits.is_empty()
                || !self
                    .store
                    .scan_prefix(&self.ore_column_prefix(table, col))?
                    .is_empty()
            {
                ore_hits
            } else {
                let mut ids = Vec::new();
                for (entry_value, rowid) in self.load_range_index(table, table_key, col)? {
                    let ordering = compare_values(&entry_value, value);
                    let hit = match op {
                        CmpOp::Eq => ordering.is_eq(),
                        CmpOp::Lt => ordering.is_lt(),
                        CmpOp::Le => ordering.is_le(),
                        CmpOp::Gt => ordering.is_gt(),
                        CmpOp::Ge => ordering.is_ge(),
                        CmpOp::Ne => unreachable!("Ne never selects a range path"),
                    };
                    if hit {
                        ids.push(rowid);
                    }
                }
                ids
            };
            for rowid in rowids {
                let key = self.row_key(table, rowid);
                if let Some(sealed) = self.store.get(&key)? {
                    fetched.push((key, sealed));
                }
            }
            let rows = self.open_padded_rows(table_key, fetched)?;
            self.record_query(table, filter, 0); // range index: no full scan
            return Ok(rows);
        }
        let mut fetched = Vec::new();
        for (key, sealed) in self.store.scan_prefix(&self.row_prefix(table))? {
            fetched.push((key, sealed));
        }
        let scanned = fetched.len() as u64;
        let rows = self.open_padded_rows(table_key, fetched)?;
        if let Some(filter) = filter {
            self.record_query(table, filter, scanned);
        }
        Ok(rows)
    }

    /// Open a sealed row batch after padding it to the next power of two.
    /// Dummy ciphertexts are stripped here; the observer of the batch
    /// size sees only `2^k`.
    fn open_padded_rows(
        &self,
        table_key: &CipherKey,
        fetched: Vec<(Vec<u8>, Vec<u8>)>,
    ) -> Result<Vec<(Vec<u8>, Vec<Value>)>> {
        let keys: Vec<Vec<u8>> = fetched.iter().map(|(k, _)| k.clone()).collect();
        let sealed: Vec<Vec<u8>> = fetched.into_iter().map(|(_, s)| s).collect();
        let padded = padding::pad_sealed_batch(sealed);
        *self.last_padded_len.borrow_mut() = padded.len();
        let stripped =
            padding::strip_sealed_batch(padded).map_err(|e| EngineError::Corrupt(e.into()))?;
        let mut rows = Vec::new();
        for (key, sealed) in keys.into_iter().zip(stripped) {
            let row = codec::decode_row(&self.open_record(table_key, &key, &sealed)?)?;
            rows.push((key, row));
        }
        Ok(rows)
    }

    /// Row ids whose FH-ORE payload satisfies `op value`.
    fn ore_matching_rowids(
        &self,
        table: &str,
        table_key: &CipherKey,
        col: usize,
        op: CmpOp,
        value: &Value,
    ) -> Result<Vec<u64>> {
        let ore_key = self.ore_prf_key(table, col);
        let mut rowids = Vec::new();
        for (key, sealed) in self
            .store
            .scan_prefix(&self.ore_column_prefix(table, col))?
        {
            if key.len() < 32 {
                return Err(EngineError::Corrupt("bad ORE token key".into()));
            }
            let token: [u8; 32] = key[key.len() - 32..].try_into().unwrap();
            let plain = self.open_record(table_key, &key, &sealed)?;
            if plain.len() < 8 {
                return Err(EngineError::Corrupt("bad ORE payload".into()));
            }
            let (encoded, rowid_bytes) = plain.split_at(plain.len() - 8);
            if !ciphra_crypto::ore::verify_token(&ore_key, &token, encoded) {
                return Err(EngineError::Corrupt("ORE token failed verification".into()));
            }
            let decoded = codec::decode_row(encoded)?;
            if decoded.len() != 1 {
                return Err(EngineError::Corrupt("bad ORE value".into()));
            }
            let ordering = compare_values(&decoded[0], value);
            let hit = match op {
                CmpOp::Eq => ordering.is_eq(),
                CmpOp::Lt => ordering.is_lt(),
                CmpOp::Le => ordering.is_le(),
                CmpOp::Gt => ordering.is_gt(),
                CmpOp::Ge => ordering.is_ge(),
                CmpOp::Ne => unreachable!("Ne never selects a range path"),
            };
            if hit {
                rowids.push(u64::from_le_bytes(rowid_bytes.try_into().unwrap()));
            }
        }
        rowids.sort_unstable();
        Ok(rowids)
    }

    /// Seal a schema into the batch's catalog entry.
    fn add_schema(&self, batch: &mut Batch, schema: &TableSchema) -> Result<()> {
        let key = self.catalog_key(&schema.name);
        self.seal_record(
            batch,
            &self.master.derive_key("catalog"),
            &key,
            &codec::encode_schema(schema),
        )
    }

    /// Big-endian row id so lexicographic key order equals insertion order.
    fn row_key(&self, table: &str, id: u64) -> Vec<u8> {
        let mut key = self.row_prefix(table);
        key.extend_from_slice(&id.to_be_bytes());
        key
    }

    fn load_seq(&self, table: &str, table_key: &CipherKey) -> Result<u64> {
        let key = self.seq_key(table);
        match self.store.get(&key)? {
            None => Ok(0),
            Some(sealed) => {
                let plain = self.open_record(table_key, &key, &sealed)?;
                let bytes: [u8; 8] = plain
                    .as_slice()
                    .try_into()
                    .map_err(|_| EngineError::Corrupt(format!("bad sequence for {table:?}")))?;
                Ok(u64::from_le_bytes(bytes))
            }
        }
    }

    fn add_seq(
        &self,
        batch: &mut Batch,
        table: &str,
        table_key: &CipherKey,
        next: u64,
    ) -> Result<()> {
        let key = self.seq_key(table);
        self.seal_record(batch, table_key, &key, &next.to_le_bytes())
    }

    /// Commit a statement's writes together with its audit-chain entry —
    /// one atomic batch, so history and data can never disagree. Empty
    /// batches (statements that changed nothing) do not advance the chain.
    fn commit_audited(&mut self, kind: u8, table_tag: [u8; 16], batch: Batch) -> Result<()> {
        if batch.is_empty() {
            return Ok(());
        }
        let digest = digest_batch(&batch);
        self.commit_with_audit(kind, table_tag, digest, batch)
    }

    /// Append an audit entry for `kind` to `batch` and commit everything.
    fn commit_with_audit(
        &mut self,
        kind: u8,
        table_tag: [u8; 16],
        writes_digest: [u8; 32],
        mut batch: Batch,
    ) -> Result<()> {
        let (seq, prev_root) = self.audit_head;
        let entry = AuditEntry {
            seq,
            time: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs())
                .unwrap_or(0),
            kind,
            table_tag,
            writes_digest,
            prev_root,
        };
        let root = entry.root();
        let audit_key = self.master.derive_key("audit");

        let mut entry_key = AUDIT_PREFIX.to_vec();
        entry_key.extend_from_slice(&seq.to_be_bytes());
        self.seal_record(&mut batch, &audit_key, &entry_key, &entry.encode())?;

        let commitment = self.generation_commitment(&batch)?;
        let mut head = seq.wrapping_add(1).to_le_bytes().to_vec();
        head.extend_from_slice(&root);
        head.extend_from_slice(&commitment);
        self.seal_record(&mut batch, &audit_key, AUDIT_HEAD_KEY, &head)?;

        self.store.commit(batch)?;
        self.audit_head = (seq + 1, root);
        self.sse_pending.borrow_mut().clear();
        Ok(())
    }

    /// Build and cache a completeness proof for the SELECT that just ran.
    fn record_select_proof(
        &self,
        table: &str,
        schema: &TableSchema,
        filter: Option<&CompiledExpr>,
        table_key: &CipherKey,
        matched_ids: &[u64],
    ) -> Result<()> {
        let proof = if let Some(filter) = filter
            && let Some((col, value)) = indexed_eq_value(filter, schema)
        {
            let slots = self.sse_slots(table, table_key, col, value)?;
            if slots.is_empty() {
                completeness::prove_full_scan(matched_ids.to_vec(), matched_ids.to_vec())
            } else {
                // Completeness is over the equality match set, not a
                // residual AND/LIMIT subset: every live SSE hit is listed.
                let live: Vec<u64> = slots.iter().filter_map(|s| s.rowid).collect();
                completeness::prove_equality(slots, live)
            }
        } else if let Some(filter) = filter
            && let Some((col, op, value)) = range_indexed_pred(filter, schema)
        {
            let entries = self.load_range_index(table, table_key, col)?;
            let encoded: Vec<(Vec<u8>, u64)> = entries
                .iter()
                .map(|(v, id)| (Self::encoded_value(v), *id))
                .collect();
            let mut start = encoded.len();
            let mut end = 0usize;
            let mut matched = Vec::new();
            for (i, (entry_value, rowid)) in entries.iter().enumerate() {
                let ordering = compare_values(entry_value, value);
                let hit = match op {
                    CmpOp::Eq => ordering.is_eq(),
                    CmpOp::Lt => ordering.is_lt(),
                    CmpOp::Le => ordering.is_le(),
                    CmpOp::Gt => ordering.is_gt(),
                    CmpOp::Ge => ordering.is_ge(),
                    CmpOp::Ne => false,
                };
                if hit {
                    start = start.min(i);
                    end = i + 1;
                    matched.push(*rowid);
                }
            }
            if start > end {
                start = 0;
                end = 0;
            }
            completeness::prove_range(encoded, start, end, matched)
        } else {
            let mut rowids = Vec::new();
            for (key, _) in self.store.scan_prefix(&self.row_prefix(table))? {
                rowids.push(rowid_from_key(&key));
            }
            completeness::prove_full_scan(rowids.clone(), rowids)
        };
        *self.last_proof.borrow_mut() = Some(proof);
        Ok(())
    }
}

/// SHA-256 over a batch's operations: `op | key_len | key | value_len |
/// value` per entry, all lengths LE. Binds an audit entry to the exact
/// sealed bytes the statement committed.
fn digest_batch(batch: &Batch) -> [u8; 32] {
    let mut hasher = ciphra_crypto::Sha256::new();
    for (is_delete, key, value) in batch.entries() {
        hasher.update(&[u8::from(is_delete)]);
        hasher.update(&(key.len() as u64).to_le_bytes());
        hasher.update(key);
        hasher.update(&(value.len() as u64).to_le_bytes());
        hasher.update(value);
    }
    hasher.finalize()
}

/// Index of the PRIMARY KEY column, if the table declares one.
fn pk_column(schema: &TableSchema) -> Option<usize> {
    schema.columns.iter().position(|c| c.primary_key)
}

/// A resolved projection item for an aggregate query.
enum AggPlan {
    /// A grouping column, taken from position `usize` in the group key.
    GroupCol(usize),
    /// `COUNT(*)` (`None`) or `COUNT(col)` (`Some(idx)`, non-NULL count).
    Count(Option<usize>),
    /// `SUM` over an INT column (exact, i128 accumulator).
    SumInt(usize),
    /// `SUM` over a REAL column (f64 accumulator).
    SumReal(usize),
    /// `AVG` over an INT or REAL column — always a REAL result.
    Avg(usize),
    Min(usize),
    Max(usize),
}

/// A running aggregate accumulator, one per [`AggPlan`].
enum AggAcc {
    GroupCol,
    Count(i64),
    SumInt { total: i128, any: bool },
    SumReal { total: f64, any: bool },
    Avg { total: f64, count: i64 },
    Extreme(Option<Value>),
}

/// Execute an aggregate / `GROUP BY` query over the already-filtered
/// `rows`. Computed entirely in the engine over decrypted rows, so the
/// leakage profile is exactly that of a plain `SELECT`.
fn aggregate(
    schema: &TableSchema,
    table: &str,
    items: &[SelectItem],
    group_by: &[String],
    having: Option<HavingExpr>,
    rows: Vec<Vec<Value>>,
    limit: Option<Limit>,
) -> Result<QueryResult> {
    let group_idx: Vec<usize> = group_by
        .iter()
        .map(|n| {
            schema.column_index(n).ok_or_else(|| {
                EngineError::Schema(format!(
                    "unknown column {n:?} in GROUP BY of table {table:?}"
                ))
            })
        })
        .collect::<Result<_>>()?;

    // Resolve each projected item to a plan and an output column name.
    let mut plans = Vec::with_capacity(items.len());
    let mut names = Vec::with_capacity(items.len());
    for item in items {
        match item {
            SelectItem::Column(name) => {
                plans.push(AggPlan::GroupCol(group_col_pos(group_by, name)?));
                names.push(name.clone());
            }
            SelectItem::Aggregate { func, arg } => {
                plans.push(resolve_aggregate(schema, table, *func, arg)?);
                names.push(aggregate_name(*func, arg));
            }
        }
    }

    // Projection output columns are the first `output_len` plans; HAVING
    // may append further plans it needs but that aren't selected.
    let output_len = plans.len();
    let compiled_having = having
        .map(|h| compile_having(&h, schema, table, group_by, &mut plans))
        .transpose()?;

    let init = |plans: &[AggPlan]| -> Vec<AggAcc> {
        plans
            .iter()
            .map(|p| match p {
                AggPlan::GroupCol(_) => AggAcc::GroupCol,
                AggPlan::Count(_) => AggAcc::Count(0),
                AggPlan::SumInt(_) => AggAcc::SumInt {
                    total: 0,
                    any: false,
                },
                AggPlan::SumReal(_) => AggAcc::SumReal {
                    total: 0.0,
                    any: false,
                },
                AggPlan::Avg(_) => AggAcc::Avg {
                    total: 0.0,
                    count: 0,
                },
                AggPlan::Min(_) | AggPlan::Max(_) => AggAcc::Extreme(None),
            })
            .collect()
    };

    let mut groups: Vec<(Vec<Value>, Vec<AggAcc>)> = Vec::new();
    let mut index: std::collections::HashMap<Vec<u8>, usize> = std::collections::HashMap::new();

    // With no GROUP BY, an aggregate over an empty set still yields one
    // row (COUNT = 0, others NULL) — seed that single group up front.
    if group_by.is_empty() {
        // Seed with the exact key rows will compute for the empty key.
        index.insert(codec::encode_row(&[]), 0);
        groups.push((Vec::new(), init(&plans)));
    }

    for row in &rows {
        let keyvals: Vec<Value> = group_idx.iter().map(|&i| row[i].clone()).collect();
        let key = codec::encode_row(&keyvals);
        let gi = *index.entry(key).or_insert_with(|| {
            let gi = groups.len();
            groups.push((keyvals.clone(), init(&plans)));
            gi
        });
        let accs = &mut groups[gi].1;
        for (plan, acc) in plans.iter().zip(accs.iter_mut()) {
            match (plan, acc) {
                (AggPlan::GroupCol(_), AggAcc::GroupCol) => {}
                (AggPlan::Count(None), AggAcc::Count(c)) => *c += 1,
                (AggPlan::Count(Some(idx)), AggAcc::Count(c)) => {
                    if !matches!(row[*idx], Value::Null) {
                        *c += 1;
                    }
                }
                (AggPlan::SumInt(idx), AggAcc::SumInt { total, any }) => match &row[*idx] {
                    Value::Null => {}
                    Value::Int(n) => {
                        *total += *n as i128;
                        *any = true;
                    }
                    other => {
                        return Err(EngineError::Type(format!(
                            "SUM encountered a non-integer value: {other}"
                        )));
                    }
                },
                (AggPlan::SumReal(idx), AggAcc::SumReal { total, any }) => match &row[*idx] {
                    Value::Null => {}
                    Value::Real(x) => {
                        *total += *x;
                        *any = true;
                    }
                    Value::Int(n) => {
                        *total += *n as f64;
                        *any = true;
                    }
                    other => {
                        return Err(EngineError::Type(format!(
                            "SUM encountered a non-numeric value: {other}"
                        )));
                    }
                },
                (AggPlan::Avg(idx), AggAcc::Avg { total, count }) => match &row[*idx] {
                    Value::Null => {}
                    Value::Real(x) => {
                        *total += *x;
                        *count += 1;
                    }
                    Value::Int(n) => {
                        *total += *n as f64;
                        *count += 1;
                    }
                    other => {
                        return Err(EngineError::Type(format!(
                            "AVG encountered a non-numeric value: {other}"
                        )));
                    }
                },
                (AggPlan::Min(idx), AggAcc::Extreme(cur)) => update_extreme(cur, &row[*idx], true),
                (AggPlan::Max(idx), AggAcc::Extreme(cur)) => update_extreme(cur, &row[*idx], false),
                _ => unreachable!("plan and accumulator are built in lockstep"),
            }
        }
    }

    // Deterministic output order: sort groups by their key values.
    groups.sort_by(|a, b| {
        for (x, y) in a.0.iter().zip(b.0.iter()) {
            let ord = compare_values(x, y);
            if ord != std::cmp::Ordering::Equal {
                return ord;
            }
        }
        std::cmp::Ordering::Equal
    });

    let mut out_rows = Vec::with_capacity(groups.len());
    for (keyvals, accs) in &groups {
        // Finalize every plan (projected and HAVING-only).
        let computed: Vec<Value> = plans
            .iter()
            .zip(accs.iter())
            .map(|(plan, acc)| finalize_plan(plan, acc, keyvals))
            .collect::<Result<_>>()?;

        // Drop the group unless HAVING evaluates to true.
        if let Some(h) = &compiled_having
            && eval_having(h, &computed, keyvals) != Some(true)
        {
            continue;
        }

        out_rows.push(computed[..output_len].to_vec());
    }

    let out_rows = match limit {
        Some(Limit { count, offset }) => out_rows
            .into_iter()
            .skip(offset as usize)
            .take(count as usize)
            .collect(),
        None => out_rows,
    };
    Ok(QueryResult::Rows {
        columns: names,
        rows: out_rows,
    })
}

/// Position of `name` within the `GROUP BY` columns, or an error.
fn group_col_pos(group_by: &[String], name: &str) -> Result<usize> {
    group_by.iter().position(|g| g == name).ok_or_else(|| {
        EngineError::Schema(format!(
            "column {name:?} must appear in GROUP BY or inside an aggregate"
        ))
    })
}

/// The canonical output-column name for an aggregate, e.g. `SUM(salary)`.
fn aggregate_name(func: AggFunc, arg: &AggArg) -> String {
    let arg_name = match arg {
        AggArg::Star => "*",
        AggArg::Column(col) => col,
    };
    format!("{}({})", func.name(), arg_name)
}

/// Resolve one aggregate `func(arg)` to a plan, type-checking the column.
fn resolve_aggregate(
    schema: &TableSchema,
    table: &str,
    func: AggFunc,
    arg: &AggArg,
) -> Result<AggPlan> {
    let col = match arg {
        AggArg::Star => return Ok(AggPlan::Count(None)),
        AggArg::Column(col) => col,
    };
    let idx = schema
        .column_index(col)
        .ok_or_else(|| EngineError::Schema(format!("unknown column {col:?} in table {table:?}")))?;
    let ty = schema.columns[idx].ty;
    Ok(match func {
        AggFunc::Count => AggPlan::Count(Some(idx)),
        AggFunc::Sum => match ty {
            DataType::Int => AggPlan::SumInt(idx),
            DataType::Real => AggPlan::SumReal(idx),
            _ => {
                return Err(EngineError::Type(format!(
                    "SUM({col}) requires an INT or REAL column"
                )));
            }
        },
        AggFunc::Avg => {
            if !matches!(ty, DataType::Int | DataType::Real) {
                return Err(EngineError::Type(format!(
                    "AVG({col}) requires an INT or REAL column"
                )));
            }
            AggPlan::Avg(idx)
        }
        AggFunc::Min | AggFunc::Max => {
            if matches!(ty, DataType::Vector(_)) {
                return Err(EngineError::Type(format!(
                    "{}({col}) is not defined on a VECTOR column",
                    func.name()
                )));
            }
            if matches!(func, AggFunc::Min) {
                AggPlan::Min(idx)
            } else {
                AggPlan::Max(idx)
            }
        }
    })
}

/// Finalize one plan's accumulator into its output value for a group.
fn finalize_plan(plan: &AggPlan, acc: &AggAcc, keyvals: &[Value]) -> Result<Value> {
    Ok(match (plan, acc) {
        (AggPlan::GroupCol(pos), _) => keyvals[*pos].clone(),
        (_, AggAcc::Count(c)) => Value::Int(*c),
        (_, AggAcc::SumInt { total, any }) => {
            if *any {
                Value::Int(
                    i64::try_from(*total)
                        .map_err(|_| EngineError::Type("SUM overflowed a 64-bit integer".into()))?,
                )
            } else {
                Value::Null
            }
        }
        (_, AggAcc::SumReal { total, any }) => {
            if *any {
                Value::Real(*total)
            } else {
                Value::Null
            }
        }
        (_, AggAcc::Avg { total, count }) => {
            if *count > 0 {
                Value::Real(*total / *count as f64)
            } else {
                Value::Null
            }
        }
        (_, AggAcc::Extreme(v)) => v.clone().unwrap_or(Value::Null),
        _ => unreachable!("plan and accumulator are built in lockstep"),
    })
}

/// A resolved `HAVING` operand: a group-key column or a computed plan.
enum HavingRef {
    GroupKey(usize),
    Plan(usize),
}

/// A compiled `HAVING` predicate, evaluated per group.
enum CompiledHaving {
    Compare {
        left: HavingRef,
        op: CmpOp,
        value: Value,
    },
    Not(Box<CompiledHaving>),
    And(Box<CompiledHaving>, Box<CompiledHaving>),
    Or(Box<CompiledHaving>, Box<CompiledHaving>),
}

/// Compile a `HAVING` predicate, appending any aggregates it needs (but
/// that aren't selected) to `plans`.
fn compile_having(
    expr: &HavingExpr,
    schema: &TableSchema,
    table: &str,
    group_by: &[String],
    plans: &mut Vec<AggPlan>,
) -> Result<CompiledHaving> {
    Ok(match expr {
        HavingExpr::Compare { term, op, value } => {
            let left = match term {
                HavingTerm::Column(name) => HavingRef::GroupKey(group_col_pos(group_by, name)?),
                HavingTerm::Aggregate { func, arg } => {
                    let plan = resolve_aggregate(schema, table, *func, arg)?;
                    plans.push(plan);
                    HavingRef::Plan(plans.len() - 1)
                }
            };
            CompiledHaving::Compare {
                left,
                op: *op,
                value: literal_to_value(value.clone()),
            }
        }
        HavingExpr::Not(inner) => CompiledHaving::Not(Box::new(compile_having(
            inner, schema, table, group_by, plans,
        )?)),
        HavingExpr::And(a, b) => CompiledHaving::And(
            Box::new(compile_having(a, schema, table, group_by, plans)?),
            Box::new(compile_having(b, schema, table, group_by, plans)?),
        ),
        HavingExpr::Or(a, b) => CompiledHaving::Or(
            Box::new(compile_having(a, schema, table, group_by, plans)?),
            Box::new(compile_having(b, schema, table, group_by, plans)?),
        ),
    })
}

/// Evaluate a compiled `HAVING` for one group with SQL three-valued
/// logic. `None` means unknown (a NULL operand).
fn eval_having(expr: &CompiledHaving, computed: &[Value], keyvals: &[Value]) -> Option<bool> {
    match expr {
        CompiledHaving::Compare { left, op, value } => {
            let lhs = match left {
                HavingRef::GroupKey(pos) => &keyvals[*pos],
                HavingRef::Plan(idx) => &computed[*idx],
            };
            if matches!(lhs, Value::Null) || matches!(value, Value::Null) {
                return None;
            }
            let ord = compare_values(lhs, value);
            Some(match op {
                CmpOp::Eq => ord.is_eq(),
                CmpOp::Ne => ord.is_ne(),
                CmpOp::Lt => ord.is_lt(),
                CmpOp::Gt => ord.is_gt(),
                CmpOp::Le => ord.is_le(),
                CmpOp::Ge => ord.is_ge(),
            })
        }
        CompiledHaving::Not(inner) => eval_having(inner, computed, keyvals).map(|b| !b),
        CompiledHaving::And(a, b) => {
            match (
                eval_having(a, computed, keyvals),
                eval_having(b, computed, keyvals),
            ) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            }
        }
        CompiledHaving::Or(a, b) => {
            match (
                eval_having(a, computed, keyvals),
                eval_having(b, computed, keyvals),
            ) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            }
        }
    }
}

/// Map a literal directly to a value (no column-type coercion — used by
/// `HAVING`, which compares against computed aggregate values).
fn literal_to_value(literal: Literal) -> Value {
    match literal {
        Literal::Null => Value::Null,
        Literal::Int(n) => Value::Int(n),
        Literal::Real(x) => Value::Real(x),
        Literal::Text(s) => Value::Text(s),
        Literal::Vector(v) => Value::Vector(v),
    }
}

/// Fold `value` into a running MIN (`want_min`) or MAX. NULLs are
/// ignored, matching SQL aggregate semantics.
fn update_extreme(current: &mut Option<Value>, value: &Value, want_min: bool) {
    if matches!(value, Value::Null) {
        return;
    }
    match current {
        None => *current = Some(value.clone()),
        Some(existing) => {
            let ord = compare_values(value, existing);
            let replace = if want_min {
                ord == std::cmp::Ordering::Less
            } else {
                ord == std::cmp::Ordering::Greater
            };
            if replace {
                *current = Some(value.clone());
            }
        }
    }
}

/// The row id encoded in the trailing 8 bytes of a row key.
fn rowid_from_key(key: &[u8]) -> u64 {
    u64::from_be_bytes(key[key.len() - 8..].try_into().unwrap())
}

/// Columns carrying a sealed range index.
fn range_indexed_columns(schema: &TableSchema) -> Vec<usize> {
    schema
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| c.range_indexed)
        .map(|(i, _)| i)
        .collect()
}

/// Sort range-blob entries by value (then row id, for determinism).
fn sort_range_entries(entries: &mut [(Value, u64)]) {
    entries.sort_by(|a, b| compare_values(&a.0, &b.0).then(a.1.cmp(&b.1)));
}

/// If the expression can only be true where `col` satisfies one
/// comparison, return it. AND-conjuncts qualify; OR/NOT do not.
fn range_pred_value(expr: &CompiledExpr, col: usize) -> Option<(CmpOp, &Value)> {
    match expr {
        CompiledExpr::Compare {
            column_index,
            op,
            value,
            ..
        } if *column_index == col
            && *value != Value::Null
            && matches!(
                op,
                CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge | CmpOp::Eq
            ) =>
        {
            Some((*op, value))
        }
        CompiledExpr::And(a, b) => range_pred_value(a, col).or_else(|| range_pred_value(b, col)),
        _ => None,
    }
}

/// Pick a range-index access path: the first range-indexed column that
/// the predicate pins with a comparison.
fn range_indexed_pred<'a>(
    expr: &'a CompiledExpr,
    schema: &TableSchema,
) -> Option<(usize, CmpOp, &'a Value)> {
    schema
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| c.range_indexed)
        .find_map(|(col, _)| range_pred_value(expr, col).map(|(op, v)| (col, op, v)))
}

/// Columns whose index entries must be maintained on every mutation:
/// the primary key plus all `CREATE INDEX` columns.
fn maintained_columns(schema: &TableSchema) -> Vec<usize> {
    schema
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| c.primary_key || c.indexed)
        .map(|(i, _)| i)
        .collect()
}

/// If the expression can only be true when column `col` equals one
/// specific value, return that value. Only `col = literal` itself and
/// AND-conjuncts containing it qualify; anything under OR/NOT does not
/// pin the column.
fn eq_value_for(expr: &CompiledExpr, col: usize) -> Option<&Value> {
    match expr {
        CompiledExpr::Compare {
            column_index,
            op: CmpOp::Eq,
            value,
            ..
        } if *column_index == col && *value != Value::Null => Some(value),
        CompiledExpr::And(a, b) => eq_value_for(a, col).or_else(|| eq_value_for(b, col)),
        _ => None,
    }
}

/// Pick the best index for a predicate: the primary key if it is pinned
/// (at most one row), otherwise any pinned `CREATE INDEX` column.
fn indexed_eq_value<'a>(
    expr: &'a CompiledExpr,
    schema: &TableSchema,
) -> Option<(usize, &'a Value)> {
    if let Some(pk) = pk_column(schema)
        && let Some(value) = eq_value_for(expr, pk)
    {
        return Some((pk, value));
    }
    schema
        .columns
        .iter()
        .enumerate()
        .filter(|(_, c)| c.indexed)
        .find_map(|(col, _)| eq_value_for(expr, col).map(|value| (col, value)))
}

/// Serialize KDF parameters and salt into the v2 keyparams format.
fn encode_keyparams(kdf: KdfParams, salt: &[u8]) -> Vec<u8> {
    let mut out = KEYPARAMS_MAGIC_V2.to_vec();
    match kdf {
        KdfParams::Pbkdf2 { iterations } => {
            out.push(KDF_PBKDF2);
            out.extend_from_slice(&iterations.to_le_bytes());
        }
        KdfParams::Argon2id {
            memory_kib,
            passes,
            lanes,
        } => {
            out.push(KDF_ARGON2ID);
            out.extend_from_slice(&memory_kib.to_le_bytes());
            out.extend_from_slice(&passes.to_le_bytes());
            out.extend_from_slice(&lanes.to_le_bytes());
        }
    }
    out.extend_from_slice(salt);
    out
}

/// Upper bounds accepted when opening a database. They sit above the
/// recommended parameters and stop a tampered keyparams record from
/// forcing an unbounded Argon2 or PBKDF2 computation.
const MAX_PBKDF2_ITERATIONS: u32 = 10_000_000;
const MAX_ARGON2_MEMORY_KIB: u32 = 1_048_576; // 1 GiB
const MAX_ARGON2_PASSES: u32 = 16;
const MAX_ARGON2_LANES: u32 = 16;

fn generation_key(object_key: &[u8]) -> Vec<u8> {
    let mut key = GEN_PREFIX.to_vec();
    key.extend_from_slice(object_key);
    key
}

fn aad_with_generation(object_key: &[u8], generation: u64) -> Vec<u8> {
    let mut aad = object_key.to_vec();
    aad.extend_from_slice(&generation.to_le_bytes());
    aad
}

fn open_generation(master: &MasterKey, gkey: &[u8], sealed: &[u8]) -> Result<u64> {
    let plain = master
        .derive_key("generation")
        .open(sealed, gkey)
        .map_err(|_| EngineError::Corrupt("bad generation record".into()))?;
    let bytes: [u8; 8] = plain
        .as_slice()
        .try_into()
        .map_err(|_| EngineError::Corrupt("bad generation record".into()))?;
    Ok(u64::from_le_bytes(bytes))
}

fn read_generation(store: &Store, master: &MasterKey, object_key: &[u8]) -> Result<u64> {
    let gkey = generation_key(object_key);
    match store.get(&gkey)? {
        None => Ok(0),
        Some(sealed) => open_generation(master, &gkey, &sealed),
    }
}

fn open_with_generation(
    store: &Store,
    master: &MasterKey,
    cipher: &CipherKey,
    object_key: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>> {
    let generation = read_generation(store, master, object_key)?;
    if generation == 0 {
        return Err(EngineError::Corrupt(
            "sealed object has no generation".into(),
        ));
    }
    cipher
        .open(sealed, &aad_with_generation(object_key, generation))
        .map_err(EngineError::from)
}

fn put_generated(
    store: &mut Store,
    master: &MasterKey,
    cipher: &CipherKey,
    object_key: &[u8],
    plain: &[u8],
) -> Result<()> {
    let next = read_generation(store, master, object_key)?.saturating_add(1);
    let sealed = cipher.seal(plain, &aad_with_generation(object_key, next));
    store.put(object_key, &sealed)?;
    let gkey = generation_key(object_key);
    let gsealed = master
        .derive_key("generation")
        .seal(&next.to_le_bytes(), &gkey);
    store.put(&gkey, &gsealed)?;
    Ok(())
}

fn check_kdf(kdf: KdfParams, salt: &[u8]) -> Result<()> {
    if salt.len() != ciphra_crypto::SALT_LEN {
        return Err(EngineError::Corrupt("bad keyparams salt".into()));
    }
    match kdf {
        KdfParams::Pbkdf2 { iterations } => {
            if iterations == 0 || iterations > MAX_PBKDF2_ITERATIONS {
                return Err(EngineError::Corrupt("bad keyparams work factor".into()));
            }
        }
        KdfParams::Argon2id {
            memory_kib,
            passes,
            lanes,
        } => {
            if passes == 0
                || lanes == 0
                || passes > MAX_ARGON2_PASSES
                || lanes > MAX_ARGON2_LANES
                || memory_kib > MAX_ARGON2_MEMORY_KIB
            {
                return Err(EngineError::Corrupt("bad keyparams work factor".into()));
            }
        }
    }
    Ok(())
}

/// Parse a keyparams file, v1 (PBKDF2 implied) or v2 (KDF recorded).
fn read_keyparams(contents: &[u8]) -> Result<(KdfParams, Vec<u8>)> {
    let corrupt = || EngineError::Corrupt(format!("bad {KEYPARAMS_FILE} file"));
    if contents.len() < 8 {
        return Err(corrupt());
    }
    let (magic, rest) = contents.split_at(8);
    if magic == KEYPARAMS_MAGIC_V1 {
        if rest.len() < 4 + ciphra_crypto::SALT_LEN {
            return Err(corrupt());
        }
        let iterations = u32::from_le_bytes(rest[..4].try_into().unwrap());
        let salt = rest[4..].to_vec();
        check_kdf(KdfParams::Pbkdf2 { iterations }, &salt)?;
        return Ok((KdfParams::Pbkdf2 { iterations }, salt));
    }
    if magic != KEYPARAMS_MAGIC_V2 || rest.is_empty() {
        return Err(corrupt());
    }
    let (kdf_id, rest) = rest.split_at(1);
    match kdf_id[0] {
        KDF_PBKDF2 => {
            if rest.len() < 4 + ciphra_crypto::SALT_LEN {
                return Err(corrupt());
            }
            let iterations = u32::from_le_bytes(rest[..4].try_into().unwrap());
            let salt = rest[4..].to_vec();
            let kdf = KdfParams::Pbkdf2 { iterations };
            check_kdf(kdf, &salt)?;
            Ok((kdf, salt))
        }
        KDF_ARGON2ID => {
            if rest.len() < 12 + ciphra_crypto::SALT_LEN {
                return Err(corrupt());
            }
            let memory_kib = u32::from_le_bytes(rest[..4].try_into().unwrap());
            let passes = u32::from_le_bytes(rest[4..8].try_into().unwrap());
            let lanes = u32::from_le_bytes(rest[8..12].try_into().unwrap());
            let salt = rest[12..].to_vec();
            let kdf = KdfParams::Argon2id {
                memory_kib,
                passes,
                lanes,
            };
            check_kdf(kdf, &salt)?;
            Ok((kdf, salt))
        }
        _ => Err(corrupt()),
    }
}

/// Convert a literal to a schema-typed value, or fail with a type error.
fn coerce(literal: Literal, column: &ColumnDef) -> Result<Value> {
    match (literal, column.ty) {
        (Literal::Null, _) => Ok(Value::Null),
        (Literal::Int(n), DataType::Int) => Ok(Value::Int(n)),
        (Literal::Real(x), DataType::Real) => Ok(Value::Real(x)),
        // An integer literal widens into a REAL column.
        (Literal::Int(n), DataType::Real) => Ok(Value::Real(n as f64)),
        (Literal::Text(s), DataType::Text) => Ok(Value::Text(s)),
        (Literal::Vector(v), DataType::Vector(dim)) => {
            if v.len() != dim as usize {
                return Err(EngineError::Type(format!(
                    "column {:?} is VECTOR({dim}), got a {}-dimensional vector",
                    column.name,
                    v.len()
                )));
            }
            Ok(Value::Vector(v))
        }
        (got, want) => Err(EngineError::Type(format!(
            "column {:?} is {want:?}, got {got}",
            column.name
        ))),
    }
}

/// Cosine distance in [0, 2]; degenerate (zero-norm) inputs pin to 1.
fn cosine_distance(a: &[f32], b: &[f32]) -> f32 {
    let mut dot = 0.0f64;
    let mut norm_a = 0.0f64;
    let mut norm_b = 0.0f64;
    for (x, y) in a.iter().zip(b) {
        dot += f64::from(*x) * f64::from(*y);
        norm_a += f64::from(*x) * f64::from(*x);
        norm_b += f64::from(*y) * f64::from(*y);
    }
    if norm_a == 0.0 || norm_b == 0.0 {
        return 1.0;
    }
    (1.0 - dot / (norm_a.sqrt() * norm_b.sqrt())) as f32
}

/// Walk a compiled predicate, collecting the columns compared by
/// equality (`=`) and by range (`< <= > >=`) into two sets. `!=` and
/// `IS NULL` are ignored — no index accelerates them.
fn collect_predicates(
    expr: &CompiledExpr,
    eq: &mut std::collections::HashSet<String>,
    range: &mut std::collections::HashSet<String>,
) {
    match expr {
        CompiledExpr::Compare {
            column_name, op, ..
        } => match op {
            CmpOp::Eq => {
                eq.insert(column_name.clone());
            }
            CmpOp::Lt | CmpOp::Le | CmpOp::Gt | CmpOp::Ge => {
                range.insert(column_name.clone());
            }
            CmpOp::Ne => {}
        },
        CompiledExpr::IsNull { .. } => {}
        CompiledExpr::Not(inner) => collect_predicates(inner, eq, range),
        CompiledExpr::And(a, b) | CompiledExpr::Or(a, b) => {
            collect_predicates(a, eq, range);
            collect_predicates(b, eq, range);
        }
    }
}

/// Total order for sorting within one (typed) column: NULLs sort first.
fn compare_values(a: &Value, b: &Value) -> Ordering {
    match (a, b) {
        (Value::Null, Value::Null) => Ordering::Equal,
        (Value::Null, _) => Ordering::Less,
        (_, Value::Null) => Ordering::Greater,
        (Value::Int(x), Value::Int(y)) => x.cmp(y),
        (Value::Real(x), Value::Real(y)) => x.total_cmp(y),
        // Mixed numeric comparison (e.g. an INT literal coerced against a
        // REAL column, or vice versa): compare by value as f64.
        (Value::Int(x), Value::Real(y)) => (*x as f64).total_cmp(y),
        (Value::Real(x), Value::Int(y)) => x.total_cmp(&(*y as f64)),
        (Value::Text(x), Value::Text(y)) => x.cmp(y),
        (Value::Vector(x), Value::Vector(y)) => {
            // Deterministic but meaningless; user-visible comparisons on
            // vector columns are rejected before reaching this.
            let xb: Vec<u8> = x.iter().flat_map(|v| v.to_le_bytes()).collect();
            let yb: Vec<u8> = y.iter().flat_map(|v| v.to_le_bytes()).collect();
            xb.cmp(&yb)
        }
        // Unreachable with typed columns; defined for totality.
        (Value::Int(_) | Value::Real(_), _) => Ordering::Less,
        (_, Value::Int(_) | Value::Real(_)) => Ordering::Greater,
        (Value::Text(_), _) => Ordering::Less,
        (_, Value::Text(_)) => Ordering::Greater,
    }
}

/// A predicate resolved against a schema: column indexes + typed values.
enum CompiledExpr {
    Compare {
        column_index: usize,
        column_name: String,
        op: CmpOp,
        value: Value,
    },
    IsNull {
        column_index: usize,
        negated: bool,
    },
    Not(Box<CompiledExpr>),
    And(Box<CompiledExpr>, Box<CompiledExpr>),
    Or(Box<CompiledExpr>, Box<CompiledExpr>),
}

fn compile_expr(schema: &TableSchema, expr: Expr) -> Result<CompiledExpr> {
    let resolve = |column: &str| {
        schema.column_index(column).ok_or_else(|| {
            EngineError::Schema(format!(
                "unknown column {column:?} in table {:?}",
                schema.name
            ))
        })
    };
    Ok(match expr {
        Expr::Compare { column, op, value } => CompiledExpr::Compare {
            column_index: resolve(&column)?,
            column_name: column,
            op,
            value: match value {
                Literal::Null => Value::Null,
                Literal::Int(n) => Value::Int(n),
                Literal::Real(x) => Value::Real(x),
                Literal::Text(s) => Value::Text(s),
                Literal::Vector(v) => Value::Vector(v),
            },
        },
        Expr::IsNull { column, negated } => CompiledExpr::IsNull {
            column_index: resolve(&column)?,
            negated,
        },
        Expr::Not(inner) => CompiledExpr::Not(Box::new(compile_expr(schema, *inner)?)),
        Expr::And(a, b) => CompiledExpr::And(
            Box::new(compile_expr(schema, *a)?),
            Box::new(compile_expr(schema, *b)?),
        ),
        Expr::Or(a, b) => CompiledExpr::Or(
            Box::new(compile_expr(schema, *a)?),
            Box::new(compile_expr(schema, *b)?),
        ),
    })
}

impl CompiledExpr {
    /// A row matches only when the expression is definitely true
    /// (SQL semantics: *unknown* filters the row out).
    fn matches(&self, row: &[Value]) -> Result<bool> {
        Ok(self.eval(row)? == Some(true))
    }

    /// Three-valued logic: `None` is SQL's *unknown*, produced by any
    /// comparison involving NULL and propagated per Kleene logic.
    fn eval(&self, row: &[Value]) -> Result<Option<bool>> {
        match self {
            CompiledExpr::Compare {
                column_index,
                column_name,
                op,
                value,
            } => {
                let cell = &row[*column_index];
                let ordering = match (cell, value) {
                    (Value::Null, _) | (_, Value::Null) => return Ok(None),
                    (Value::Int(a), Value::Int(b)) => a.cmp(b),
                    (Value::Real(a), Value::Real(b)) => a.total_cmp(b),
                    // Mixed numeric comparison (INT column vs REAL literal
                    // or a REAL column vs an INT literal).
                    (Value::Int(a), Value::Real(b)) => (*a as f64).total_cmp(b),
                    (Value::Real(a), Value::Int(b)) => a.total_cmp(&(*b as f64)),
                    (Value::Text(a), Value::Text(b)) => a.cmp(b),
                    (Value::Vector(_), _) | (_, Value::Vector(_)) => {
                        return Err(EngineError::Type(format!(
                            "vector column {column_name:?} does not support comparisons; \
                             use ORDER BY {column_name} NEAREST TO [..]"
                        )));
                    }
                    _ => {
                        return Err(EngineError::Type(format!(
                            "cannot compare column {column_name:?} with a value of a \
                             different type"
                        )));
                    }
                };
                Ok(Some(match op {
                    CmpOp::Eq => ordering.is_eq(),
                    CmpOp::Ne => ordering.is_ne(),
                    CmpOp::Lt => ordering.is_lt(),
                    CmpOp::Gt => ordering.is_gt(),
                    CmpOp::Le => ordering.is_le(),
                    CmpOp::Ge => ordering.is_ge(),
                }))
            }
            CompiledExpr::IsNull {
                column_index,
                negated,
            } => {
                let is_null = row[*column_index] == Value::Null;
                Ok(Some(is_null != *negated))
            }
            CompiledExpr::Not(inner) => Ok(inner.eval(row)?.map(|b| !b)),
            CompiledExpr::And(a, b) => Ok(match (a.eval(row)?, b.eval(row)?) {
                (Some(false), _) | (_, Some(false)) => Some(false),
                (Some(true), Some(true)) => Some(true),
                _ => None,
            }),
            CompiledExpr::Or(a, b) => Ok(match (a.eval(row)?, b.eval(row)?) {
                (Some(true), _) | (_, Some(true)) => Some(true),
                (Some(false), Some(false)) => Some(false),
                _ => None,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn engine(dir: &Path) -> Engine {
        // Low KDF work factor: tests exercise correctness, not brute-force cost.
        Engine::open_with_iterations(dir, "test-passphrase", 2).unwrap()
    }

    fn rows_of(results: Vec<QueryResult>) -> Vec<Vec<Value>> {
        match results.into_iter().next().unwrap() {
            QueryResult::Rows { rows, .. } => rows,
            other => panic!("expected rows, got {other:?}"),
        }
    }

    fn text(s: &str) -> Value {
        Value::Text(s.into())
    }

    fn int(n: i64) -> Value {
        Value::Int(n)
    }

    #[test]
    fn aggregates_with_group_by() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE emp (id INT PRIMARY KEY, dept TEXT, salary INT)")
            .unwrap();
        db.execute(
            "INSERT INTO emp VALUES (1,'eng',100),(2,'eng',200),(3,'sales',50),\
             (4,'sales',NULL),(5,'eng',NULL)",
        )
        .unwrap();

        // Grouped: count(*), count(col) skips NULL, sum/min/max over non-null.
        let rows = rows_of(
            db.execute(
                "SELECT dept, COUNT(*), COUNT(salary), SUM(salary), MIN(salary), MAX(salary) \
                 FROM emp GROUP BY dept",
            )
            .unwrap(),
        );
        assert_eq!(
            rows,
            vec![
                vec![text("eng"), int(3), int(2), int(300), int(100), int(200)],
                vec![text("sales"), int(2), int(1), int(50), int(50), int(50)],
            ]
        );

        // Whole-table aggregate (no GROUP BY): one row.
        let rows = rows_of(db.execute("SELECT COUNT(*), SUM(salary) FROM emp").unwrap());
        assert_eq!(rows, vec![vec![int(5), int(350)]]);

        // A WHERE filter applies before aggregation.
        let rows = rows_of(
            db.execute("SELECT COUNT(*) FROM emp WHERE dept = 'eng'")
                .unwrap(),
        );
        assert_eq!(rows, vec![vec![int(3)]]);
    }

    #[test]
    fn replayed_row_envelope_is_rejected() {
        let dir = ciphra_testutil::tempdir();
        {
            let mut db = engine(dir.path());
            db.execute("CREATE TABLE t (id INT PRIMARY KEY, v TEXT)")
                .unwrap();
            db.execute("INSERT INTO t VALUES (1, 'first')").unwrap();
        }
        let old = {
            let raw = Storage::open(dir.path()).unwrap();
            let (key, value) = raw
                .scan_prefix(b"r\x00")
                .next()
                .map(|(k, v)| (k.to_vec(), v.to_vec()))
                .expect("row");
            (key, value)
        };
        {
            let mut db = engine(dir.path());
            db.execute("UPDATE t SET v = 'second' WHERE id = 1")
                .unwrap();
        }
        {
            let mut raw = Storage::open(dir.path()).unwrap();
            raw.put(&old.0, &old.1).unwrap();
        }
        let mut db = engine(dir.path());
        let err = db
            .execute("SELECT v FROM t WHERE id = 1")
            .expect_err("replayed envelope must not open");
        let message = err.to_string();
        assert!(
            message.contains("decrypt")
                || message.contains("generation")
                || message.contains("audit"),
            "unexpected error: {message}"
        );
    }

    #[test]
    fn aggregate_edge_cases_and_errors() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, label TEXT, n INT)")
            .unwrap();

        // Empty table: COUNT is 0, SUM/MIN/MAX are NULL, in one row.
        let rows = rows_of(
            db.execute("SELECT COUNT(*), SUM(n), MIN(n), MAX(n) FROM t")
                .unwrap(),
        );
        assert_eq!(
            rows,
            vec![vec![int(0), Value::Null, Value::Null, Value::Null]]
        );

        db.execute("INSERT INTO t VALUES (1,'a',NULL),(2,'a',NULL)")
            .unwrap();
        // A group where every value is NULL: SUM/MIN/MAX are NULL, COUNT(n)=0.
        let rows = rows_of(
            db.execute("SELECT label, COUNT(n), SUM(n) FROM t GROUP BY label")
                .unwrap(),
        );
        assert_eq!(rows, vec![vec![text("a"), int(0), Value::Null]]);

        // MIN/MAX over TEXT is allowed (lexicographic order).
        db.execute("INSERT INTO t VALUES (3,'c',1),(4,'b',2)")
            .unwrap();
        let rows = rows_of(db.execute("SELECT MIN(label), MAX(label) FROM t").unwrap());
        assert_eq!(rows, vec![vec![text("a"), text("c")]]);

        // Errors: SUM on TEXT, a non-grouped column, ORDER BY with aggregate.
        assert!(db.execute("SELECT SUM(label) FROM t").is_err());
        assert!(db.execute("SELECT label, COUNT(*) FROM t").is_err());
        assert!(db.execute("SELECT COUNT(*) FROM t ORDER BY id").is_err());
    }

    fn real(x: f64) -> Value {
        Value::Real(x)
    }

    #[test]
    fn real_type_and_avg() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE m (id INT PRIMARY KEY, price REAL, cat TEXT)")
            .unwrap();
        db.execute("INSERT INTO m VALUES (1,1.0,'a'),(2,2.0,'a'),(3,3.0,'b')")
            .unwrap();

        // REAL values persist and compare (with int-literal coercion).
        assert_eq!(
            rows_of(
                db.execute("SELECT price FROM m WHERE price >= 2.0")
                    .unwrap()
            ),
            vec![vec![real(2.0)], vec![real(3.0)]]
        );
        assert_eq!(
            rows_of(db.execute("SELECT price FROM m WHERE price = 2").unwrap()),
            vec![vec![real(2.0)]]
        );

        // AVG returns REAL; over an INT column too. SUM(REAL) is REAL.
        assert_eq!(
            rows_of(
                db.execute("SELECT AVG(price), SUM(price), AVG(id) FROM m")
                    .unwrap()
            ),
            vec![vec![real(2.0), real(6.0), real(2.0)]]
        );

        // Grouped aggregates over REAL.
        assert_eq!(
            rows_of(
                db.execute("SELECT cat, AVG(price), MIN(price), MAX(price) FROM m GROUP BY cat")
                    .unwrap()
            ),
            vec![
                vec![text("a"), real(1.5), real(1.0), real(2.0)],
                vec![text("b"), real(3.0), real(3.0), real(3.0)],
            ]
        );

        // AVG/SUM over a TEXT column is a type error.
        assert!(db.execute("SELECT AVG(cat) FROM m").is_err());

        // REAL survives a reopen (codec round-trip).
        drop(db);
        let mut db = engine(dir.path());
        assert_eq!(
            rows_of(db.execute("SELECT price FROM m WHERE id = 3").unwrap()),
            vec![vec![real(3.0)]]
        );
    }

    #[test]
    fn having_filters_groups() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE emp (id INT PRIMARY KEY, dept TEXT, salary INT)")
            .unwrap();
        db.execute(
            "INSERT INTO emp VALUES (1,'eng',100),(2,'eng',200),(3,'sales',50),(4,'hr',999)",
        )
        .unwrap();

        // HAVING on a selected aggregate.
        assert_eq!(
            rows_of(
                db.execute("SELECT dept, COUNT(*) FROM emp GROUP BY dept HAVING COUNT(*) > 1")
                    .unwrap()
            ),
            vec![vec![text("eng"), int(2)]]
        );

        // HAVING on an aggregate that is NOT in the projection.
        assert_eq!(
            rows_of(
                db.execute("SELECT dept FROM emp GROUP BY dept HAVING SUM(salary) >= 300")
                    .unwrap()
            ),
            vec![vec![text("eng")], vec![text("hr")]]
        );

        // Compound HAVING mixing an aggregate and a grouping column.
        assert_eq!(
            rows_of(
                db.execute(
                    "SELECT dept, SUM(salary) FROM emp GROUP BY dept \
                     HAVING SUM(salary) >= 100 AND dept != 'hr'"
                )
                .unwrap()
            ),
            vec![vec![text("eng"), int(300)]]
        );

        // Whole-table HAVING (no GROUP BY) keeps or drops the single row.
        assert!(
            rows_of(
                db.execute("SELECT COUNT(*) FROM emp HAVING COUNT(*) > 100")
                    .unwrap()
            )
            .is_empty()
        );
        assert_eq!(
            rows_of(
                db.execute("SELECT COUNT(*) FROM emp HAVING COUNT(*) >= 4")
                    .unwrap()
            ),
            vec![vec![int(4)]]
        );

        // HAVING on a non-grouped, non-aggregate column is an error.
        assert!(
            db.execute("SELECT dept FROM emp GROUP BY dept HAVING salary > 1")
                .is_err()
        );
    }

    #[test]
    fn index_advisor_recommends_and_respects_existing_indexes() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE orders (id INT PRIMARY KEY, customer_id INT, total INT)")
            .unwrap();
        for i in 0..5 {
            db.execute(&format!(
                "INSERT INTO orders VALUES ({i}, {}, {})",
                i % 3,
                i * 100
            ))
            .unwrap();
        }

        // Full scans on unindexed columns: equality on customer_id, range
        // on total. A primary-key lookup must never be advised.
        for _ in 0..3 {
            db.execute("SELECT * FROM orders WHERE customer_id = 1")
                .unwrap();
        }
        for _ in 0..2 {
            db.execute("SELECT * FROM orders WHERE total >= 100")
                .unwrap();
        }
        db.execute("SELECT * FROM orders WHERE id = 2").unwrap();

        let advice = db.advise().unwrap();
        assert!(advice.iter().any(|a| a.column == "customer_id"
            && !a.range
            && a.statement == "CREATE INDEX ON orders (customer_id)"));
        assert!(advice.iter().any(|a| a.column == "total" && a.range));
        assert!(!advice.iter().any(|a| a.column == "id")); // PK never advised
        // Ranked by scan cost: customer_id (3 scans) before total (2).
        assert_eq!(advice[0].column, "customer_id");

        // Creating the index removes it from the advice; the range one stays.
        db.execute("CREATE INDEX ON orders (customer_id)").unwrap();
        db.execute("SELECT * FROM orders WHERE customer_id = 1")
            .unwrap();
        let advice = db.advise().unwrap();
        assert!(!advice.iter().any(|a| a.column == "customer_id" && !a.range));
        assert!(advice.iter().any(|a| a.column == "total" && a.range));

        // Reset forgets everything.
        db.advisor_reset();
        assert!(db.advise().unwrap().is_empty());
        assert_eq!(db.advisor_query_count(), 0);
    }

    #[test]
    fn transactions_commit_rollback_and_read_your_writes() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, v TEXT)")
            .unwrap();
        let (base_seq, _) = db.audit_root();

        // ROLLBACK discards buffered writes and restores the audit head.
        db.execute("BEGIN").unwrap();
        db.execute("INSERT INTO t VALUES (1, 'a')").unwrap();
        // read-your-writes: the uncommitted row is visible inside the txn.
        assert_eq!(
            rows_of(db.execute("SELECT v FROM t WHERE id = 1").unwrap()),
            vec![vec![text("a")]]
        );
        db.execute("ROLLBACK").unwrap();
        assert!(rows_of(db.execute("SELECT * FROM t").unwrap()).is_empty());
        assert_eq!(db.audit_root().0, base_seq);

        // COMMIT persists atomically; buffered UPDATE applies to a buffered
        // row; the audit chain advances by the three mutations.
        db.execute("BEGIN").unwrap();
        db.execute("INSERT INTO t VALUES (1, 'a'), (2, 'b')")
            .unwrap();
        db.execute("UPDATE t SET v = 'A' WHERE id = 1").unwrap();
        db.execute("COMMIT").unwrap();
        assert_eq!(
            rows_of(db.execute("SELECT id, v FROM t").unwrap()),
            vec![vec![int(1), text("A")], vec![int(2), text("b")]]
        );
        assert_eq!(db.audit_root().0, base_seq + 2); // INSERT(2 rows) + UPDATE
        db.audit_verify().unwrap();

        // Committed data survives a reopen.
        drop(db);
        let mut db = engine(dir.path());
        assert_eq!(rows_of(db.execute("SELECT id FROM t").unwrap()).len(), 2);

        // COMMIT/ROLLBACK without a transaction, and nesting, are errors.
        assert!(db.execute("COMMIT").is_err());
        assert!(db.execute("ROLLBACK").is_err());
        db.execute("BEGIN").unwrap();
        assert!(db.execute("BEGIN").is_err());
        db.execute("ROLLBACK").unwrap();

        // Uncommitted work is dropped if the engine closes mid-transaction.
        db.execute("BEGIN").unwrap();
        db.execute("INSERT INTO t VALUES (3, 'c')").unwrap();
        drop(db);
        let mut db = engine(dir.path());
        assert!(rows_of(db.execute("SELECT * FROM t WHERE id = 3").unwrap()).is_empty());
    }

    #[test]
    fn end_to_end_crud() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());

        db.execute("CREATE TABLE users (id INT, name TEXT, ssn TEXT ENCRYPTED)")
            .unwrap();
        let results = db
            .execute(
                "INSERT INTO users VALUES (1, 'alice', '111-22-3333'), \
                 (2, 'bob', '444-55-6666'), (3, 'carol', NULL);",
            )
            .unwrap();
        assert_eq!(results, vec![QueryResult::Inserted(3)]);

        let results = db.execute("SELECT name FROM users WHERE id >= 2").unwrap();
        assert_eq!(
            rows_of(results),
            vec![vec![text("bob")], vec![text("carol")]]
        );

        let results = db.execute("DELETE FROM users WHERE name = 'bob'").unwrap();
        assert_eq!(results, vec![QueryResult::Deleted(1)]);
        let results = db.execute("SELECT * FROM users").unwrap();
        assert_eq!(rows_of(results).len(), 2);
    }

    #[test]
    fn update_rows() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute(
            "CREATE TABLE users (id INT, name TEXT); \
             INSERT INTO users VALUES (1, 'alice'), (2, 'bob'), (3, 'carol');",
        )
        .unwrap();

        let results = db
            .execute("UPDATE users SET name = 'robert' WHERE id = 2")
            .unwrap();
        assert_eq!(results, vec![QueryResult::Updated(1)]);
        let results = db.execute("SELECT name FROM users WHERE id = 2").unwrap();
        assert_eq!(rows_of(results), vec![vec![text("robert")]]);

        // Unfiltered update touches every row; NULL assignment works.
        let results = db.execute("UPDATE users SET name = NULL").unwrap();
        assert_eq!(results, vec![QueryResult::Updated(3)]);
        let results = db
            .execute("SELECT * FROM users WHERE name IS NULL")
            .unwrap();
        assert_eq!(rows_of(results).len(), 3);

        // Type errors and unknown/duplicate columns are rejected.
        assert!(matches!(
            db.execute("UPDATE users SET id = 'nope'"),
            Err(EngineError::Type(_))
        ));
        assert!(matches!(
            db.execute("UPDATE users SET nope = 1"),
            Err(EngineError::Schema(_))
        ));
        assert!(matches!(
            db.execute("UPDATE users SET id = 1, id = 2"),
            Err(EngineError::Schema(_))
        ));
    }

    #[test]
    fn compound_predicates() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute(
            "CREATE TABLE t (id INT, grp TEXT, score INT); \
             INSERT INTO t VALUES (1, 'a', 10), (2, 'a', 20), (3, 'b', 30), \
             (4, 'b', NULL), (5, 'c', 50);",
        )
        .unwrap();

        // AND binds tighter than OR.
        let rows = rows_of(
            db.execute("SELECT id FROM t WHERE grp = 'c' OR grp = 'a' AND score >= 20")
                .unwrap(),
        );
        assert_eq!(rows, vec![vec![Value::Int(2)], vec![Value::Int(5)]]);

        // Parentheses override.
        let rows = rows_of(
            db.execute("SELECT id FROM t WHERE (grp = 'c' OR grp = 'a') AND score >= 20")
                .unwrap(),
        );
        assert_eq!(rows, vec![vec![Value::Int(2)], vec![Value::Int(5)]]);

        // NULL comparisons are unknown: row 4 matches neither the
        // predicate nor its negation...
        let rows = rows_of(db.execute("SELECT id FROM t WHERE score >= 20").unwrap());
        assert_eq!(rows.len(), 3);
        let rows = rows_of(
            db.execute("SELECT id FROM t WHERE NOT score >= 20")
                .unwrap(),
        );
        assert_eq!(rows, vec![vec![Value::Int(1)]]);
        // ...but IS NULL finds it.
        let rows = rows_of(db.execute("SELECT id FROM t WHERE score IS NULL").unwrap());
        assert_eq!(rows, vec![vec![Value::Int(4)]]);
        let rows = rows_of(
            db.execute("SELECT id FROM t WHERE score IS NOT NULL AND id <= 2")
                .unwrap(),
        );
        assert_eq!(rows, vec![vec![Value::Int(1)], vec![Value::Int(2)]]);
    }

    #[test]
    fn order_by_limit_offset() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute(
            "CREATE TABLE t (id INT, score INT); \
             INSERT INTO t VALUES (1, 30), (2, 10), (3, NULL), (4, 20);",
        )
        .unwrap();

        // ASC: NULLs first; the sort column need not be projected.
        let rows = rows_of(db.execute("SELECT id FROM t ORDER BY score").unwrap());
        assert_eq!(
            rows,
            vec![
                vec![Value::Int(3)],
                vec![Value::Int(2)],
                vec![Value::Int(4)],
                vec![Value::Int(1)],
            ]
        );

        // DESC + LIMIT/OFFSET applied after the sort.
        let rows = rows_of(
            db.execute("SELECT id FROM t ORDER BY score DESC LIMIT 2 OFFSET 1")
                .unwrap(),
        );
        assert_eq!(rows, vec![vec![Value::Int(4)], vec![Value::Int(2)]]);

        // LIMIT without ORDER BY keeps insertion order.
        let rows = rows_of(db.execute("SELECT id FROM t LIMIT 2").unwrap());
        assert_eq!(rows, vec![vec![Value::Int(1)], vec![Value::Int(2)]]);

        // Unknown sort column is a schema error.
        assert!(matches!(
            db.execute("SELECT id FROM t ORDER BY nope"),
            Err(EngineError::Schema(_))
        ));
    }

    #[test]
    fn primary_key_uniqueness_is_enforced() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE users (id INT PRIMARY KEY, name TEXT)")
            .unwrap();
        db.execute("INSERT INTO users VALUES (1, 'alice'), (2, 'bob')")
            .unwrap();

        // Duplicate against stored rows.
        assert!(matches!(
            db.execute("INSERT INTO users VALUES (1, 'imposter')"),
            Err(EngineError::Constraint(_))
        ));
        // Duplicate inside one batch.
        assert!(matches!(
            db.execute("INSERT INTO users VALUES (3, 'x'), (3, 'y')"),
            Err(EngineError::Constraint(_))
        ));
        // NULL primary key.
        assert!(matches!(
            db.execute("INSERT INTO users VALUES (NULL, 'z')"),
            Err(EngineError::Constraint(_))
        ));
        // Two PRIMARY KEY columns are rejected at CREATE time.
        assert!(matches!(
            db.execute("CREATE TABLE bad (a INT PRIMARY KEY, b INT PRIMARY KEY)"),
            Err(EngineError::Schema(_))
        ));
        // Uniqueness survives reopen (the index is rebuilt from disk).
        drop(db);
        let mut db = engine(dir.path());
        assert!(matches!(
            db.execute("INSERT INTO users VALUES (2, 'again')"),
            Err(EngineError::Constraint(_))
        ));
        db.execute("INSERT INTO users VALUES (3, 'carol')").unwrap();
    }

    #[test]
    fn primary_key_point_lookup_matches_scan() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, grp TEXT)")
            .unwrap();
        for i in 0..20 {
            db.execute(&format!("INSERT INTO t VALUES ({i}, 'g{}')", i % 3))
                .unwrap();
        }
        // Plain point lookup.
        let rows = rows_of(db.execute("SELECT grp FROM t WHERE id = 7").unwrap());
        assert_eq!(rows, vec![vec![text("g1")]]);
        // The full predicate still applies on top of the index hit.
        let rows = rows_of(
            db.execute("SELECT id FROM t WHERE id = 7 AND grp = 'g0'")
                .unwrap(),
        );
        assert_eq!(rows, Vec::<Vec<Value>>::new());
        // Misses report empty, not errors.
        let rows = rows_of(db.execute("SELECT * FROM t WHERE id = 999").unwrap());
        assert_eq!(rows, Vec::<Vec<Value>>::new());
        // OR does not pin the key: both sides must still be found.
        let rows = rows_of(
            db.execute("SELECT id FROM t WHERE id = 7 OR id = 8")
                .unwrap(),
        );
        assert_eq!(rows.len(), 2);
    }

    #[test]
    fn primary_key_survives_update_and_delete() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, name TEXT)")
            .unwrap();
        db.execute("INSERT INTO t VALUES (1, 'a'), (2, 'b')")
            .unwrap();

        // Moving a key updates the index: old value is free, new is taken.
        db.execute("UPDATE t SET id = 10 WHERE id = 1").unwrap();
        assert_eq!(
            rows_of(db.execute("SELECT name FROM t WHERE id = 10").unwrap()),
            vec![vec![text("a")]]
        );
        db.execute("INSERT INTO t VALUES (1, 'reused')").unwrap();

        // Collisions are rejected before anything is written.
        assert!(matches!(
            db.execute("UPDATE t SET id = 2 WHERE id = 10"),
            Err(EngineError::Constraint(_))
        ));
        // Assigning a row its own key is a no-op, not a collision.
        db.execute("UPDATE t SET id = 2 WHERE id = 2").unwrap();
        // One value for several rows cannot work.
        assert!(matches!(
            db.execute("UPDATE t SET id = 99"),
            Err(EngineError::Constraint(_))
        ));
        // NULL reassignment is rejected.
        assert!(matches!(
            db.execute("UPDATE t SET id = NULL WHERE id = 2"),
            Err(EngineError::Constraint(_))
        ));

        // DELETE frees the key for reuse; point lookups stop finding it.
        db.execute("DELETE FROM t WHERE id = 2").unwrap();
        assert_eq!(
            rows_of(db.execute("SELECT * FROM t WHERE id = 2").unwrap()),
            Vec::<Vec<Value>>::new()
        );
        db.execute("INSERT INTO t VALUES (2, 'back')").unwrap();

        // DROP clears the index too: same keys usable in a new table.
        db.execute("DROP TABLE t").unwrap();
        db.execute("CREATE TABLE t (id INT PRIMARY KEY)").unwrap();
        db.execute("INSERT INTO t VALUES (1), (2), (10)").unwrap();
    }

    #[test]
    fn secondary_index_full_lifecycle() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, grp TEXT, note TEXT)")
            .unwrap();
        db.execute(
            "INSERT INTO t VALUES (1, 'a', 'x'), (2, 'b', 'y'), (3, 'a', 'z'), \
             (4, NULL, 'w')",
        )
        .unwrap();

        // CREATE INDEX backfills existing rows (non-unique values included).
        db.execute("CREATE INDEX ON t (grp)").unwrap();
        let rows = rows_of(db.execute("SELECT id FROM t WHERE grp = 'a'").unwrap());
        assert_eq!(rows, vec![vec![Value::Int(1)], vec![Value::Int(3)]]);

        // Maintained on INSERT...
        db.execute("INSERT INTO t VALUES (5, 'a', 'v')").unwrap();
        let rows = rows_of(db.execute("SELECT id FROM t WHERE grp = 'a'").unwrap());
        assert_eq!(rows.len(), 3);
        // ...UPDATE (old value released, new value found; NULL clears)...
        db.execute("UPDATE t SET grp = 'b' WHERE id = 1").unwrap();
        let rows = rows_of(db.execute("SELECT id FROM t WHERE grp = 'b'").unwrap());
        assert_eq!(rows, vec![vec![Value::Int(1)], vec![Value::Int(2)]]);
        db.execute("UPDATE t SET grp = NULL WHERE id = 2").unwrap();
        let rows = rows_of(db.execute("SELECT id FROM t WHERE grp = 'b'").unwrap());
        assert_eq!(rows, vec![vec![Value::Int(1)]]);
        // ...and DELETE.
        db.execute("DELETE FROM t WHERE id = 3").unwrap();
        let rows = rows_of(db.execute("SELECT id FROM t WHERE grp = 'a'").unwrap());
        assert_eq!(rows, vec![vec![Value::Int(5)]]);

        // The full predicate still applies on top of the index hit.
        let rows = rows_of(
            db.execute("SELECT id FROM t WHERE grp = 'a' AND note = 'nope'")
                .unwrap(),
        );
        assert_eq!(rows, Vec::<Vec<Value>>::new());
        // IS NULL is not served by the index and still works.
        let rows = rows_of(db.execute("SELECT id FROM t WHERE grp IS NULL").unwrap());
        assert_eq!(rows, vec![vec![Value::Int(2)], vec![Value::Int(4)]]);

        // Survives reopen.
        drop(db);
        let mut db = engine(dir.path());
        let rows = rows_of(db.execute("SELECT id FROM t WHERE grp = 'a'").unwrap());
        assert_eq!(rows, vec![vec![Value::Int(5)]]);

        // DROP INDEX: results identical via fallback scan.
        db.execute("DROP INDEX ON t (grp)").unwrap();
        let rows = rows_of(db.execute("SELECT id FROM t WHERE grp = 'a'").unwrap());
        assert_eq!(rows, vec![vec![Value::Int(5)]]);
    }

    #[test]
    fn index_ddl_errors() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, grp TEXT)")
            .unwrap();
        assert!(matches!(
            db.execute("CREATE INDEX ON t (id)"),
            Err(EngineError::Schema(_)) // already indexed by PRIMARY KEY
        ));
        assert!(matches!(
            db.execute("CREATE INDEX ON t (nope)"),
            Err(EngineError::Schema(_))
        ));
        assert!(matches!(
            db.execute("CREATE INDEX ON missing (grp)"),
            Err(EngineError::Schema(_))
        ));
        db.execute("CREATE INDEX ON t (grp)").unwrap();
        assert!(matches!(
            db.execute("CREATE INDEX ON t (grp)"),
            Err(EngineError::Schema(_)) // duplicate index
        ));
        db.execute("DROP INDEX ON t (grp)").unwrap();
        assert!(matches!(
            db.execute("DROP INDEX ON t (grp)"),
            Err(EngineError::Schema(_)) // not indexed
        ));
    }

    #[test]
    fn data_survives_reopen() {
        let dir = ciphra_testutil::tempdir();
        {
            let mut db = engine(dir.path());
            db.execute("CREATE TABLE t (a INT); INSERT INTO t VALUES (7);")
                .unwrap();
        }
        let mut db = engine(dir.path());
        let results = db.execute("SELECT * FROM t").unwrap();
        assert_eq!(rows_of(results), vec![vec![Value::Int(7)]]);
        // Row ids keep counting after reopen — no collisions with old rows.
        db.execute("INSERT INTO t VALUES (8)").unwrap();
        assert_eq!(rows_of(db.execute("SELECT * FROM t").unwrap()).len(), 2);
    }

    #[test]
    fn argon2id_database_roundtrip() {
        let dir = ciphra_testutil::tempdir();
        // Tiny parameters: the test exercises wiring, not work factor.
        let kdf = KdfParams::Argon2id {
            memory_kib: 32,
            passes: 1,
            lanes: 1,
        };
        {
            let mut db = Engine::open_with_kdf(dir.path(), "argon-pass", kdf).unwrap();
            db.execute("CREATE TABLE t (a INT); INSERT INTO t VALUES (7);")
                .unwrap();
        }
        // Reopen reads the recorded KDF from the keyparams file — the
        // parameters passed here are ignored for an existing database.
        let mut db =
            Engine::open_with_kdf(dir.path(), "argon-pass", KdfParams::recommended()).unwrap();
        assert_eq!(
            rows_of(db.execute("SELECT * FROM t").unwrap()),
            vec![vec![Value::Int(7)]]
        );
        drop(db);
        let err = Engine::open_with_kdf(dir.path(), "wrong", kdf)
            .err()
            .expect("wrong passphrase must fail");
        assert!(matches!(err, EngineError::BadPassphrase), "got {err:?}");
    }

    #[test]
    fn explain_reports_access_paths() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute(
            "CREATE TABLE t (id INT PRIMARY KEY, grp TEXT, note TEXT); \
             CREATE INDEX ON t (grp);",
        )
        .unwrap();

        let plan = |db: &mut Engine, sql: &str| -> Vec<String> {
            rows_of(db.execute(sql).unwrap())
                .into_iter()
                .map(|row| row[0].to_string())
                .collect()
        };

        let steps = plan(
            &mut db,
            "EXPLAIN SELECT * FROM t WHERE id = 5 AND note = 'x'",
        );
        assert_eq!(steps[0], "SELECT: primary key lookup on t.id");
        assert_eq!(steps[1], "filter: (id = 5 AND note = 'x')");

        let steps = plan(
            &mut db,
            "EXPLAIN SELECT * FROM t WHERE grp = 'a' ORDER BY id DESC LIMIT 3",
        );
        assert_eq!(steps[0], "SELECT: secondary index lookup on t.grp");
        assert_eq!(steps[2], "sort by id DESC");
        assert_eq!(steps[3], "limit 3 offset 0");

        // OR does not pin a column; NOT and IS NULL render readably.
        let steps = plan(
            &mut db,
            "EXPLAIN DELETE FROM t WHERE id = 1 OR NOT grp IS NULL",
        );
        assert_eq!(steps[0], "DELETE: full scan of t");
        assert_eq!(steps[1], "filter: (id = 1 OR NOT (grp IS NULL))");

        let steps = plan(&mut db, "EXPLAIN UPDATE t SET note = 'y' WHERE id = 2");
        assert_eq!(steps[0], "UPDATE: primary key lookup on t.id");

        // EXPLAIN does not execute: no rows were touched.
        assert_eq!(rows_of(db.execute("SELECT * FROM t").unwrap()).len(), 0);
        // EXPLAIN of unsupported statements is a parse error.
        assert!(db.execute("EXPLAIN CREATE TABLE u (a INT)").is_err());
    }

    #[test]
    fn remote_engine_end_to_end() {
        // A ciphra-server on a loopback socket: the engine runs here
        // with the keys; the server only ever sees sealed bytes.
        let server_dir = ciphra_testutil::tempdir();
        let storage = ciphra_net::SharedStorage::new(Storage::open(server_dir.path()).unwrap());
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let identity = ciphra_crypto::ServerIdentity::generate();
        let server_public = identity.public;
        let secret = identity.secret_bytes();
        std::thread::spawn(move || {
            let _ = ciphra_net::serve(listener, storage, secret);
        });

        let mut db = Engine::open_remote_with_kdf(
            &addr,
            "remote-pass",
            Some(server_public),
            None,
            KdfParams::Pbkdf2 { iterations: 2 },
        )
        .unwrap();
        db.execute(
            "CREATE TABLE t (id INT PRIMARY KEY, v TEXT ENCRYPTED); \
             CREATE INDEX ON t (v); \
             INSERT INTO t VALUES (1, 'wire-secret'), (2, 'x');",
        )
        .unwrap();
        let rows = rows_of(db.execute("SELECT v FROM t WHERE id = 1").unwrap());
        assert_eq!(rows, vec![vec![text("wire-secret")]]);
        db.audit_verify().unwrap();

        // A second client sees committed state; a wrong passphrase is
        // rejected by the canary exactly as it is locally.
        let mut second = Engine::open_remote_with_kdf(
            &addr,
            "remote-pass",
            Some(server_public),
            None,
            KdfParams::Pbkdf2 { iterations: 2 },
        )
        .unwrap();
        assert_eq!(rows_of(second.execute("SELECT * FROM t").unwrap()).len(), 2);
        let err = Engine::open_remote_with_kdf(
            &addr,
            "wrong",
            Some(server_public),
            None,
            KdfParams::Pbkdf2 { iterations: 2 },
        )
        .err()
        .expect("wrong passphrase must fail over the wire too");
        assert!(matches!(err, EngineError::BadPassphrase), "got {err:?}");

        // Server-side files contain no plaintext: the server is blind.
        drop(db);
        drop(second);
        for entry in std::fs::read_dir(server_dir.path()).unwrap() {
            let bytes = std::fs::read(entry.unwrap().path()).unwrap_or_default();
            assert!(
                !bytes.windows(11).any(|w| w == b"wire-secret"),
                "plaintext reached the server"
            );
        }

        // Backup works over the wire (dump + local snapshot write)...
        let backup_dir = ciphra_testutil::tempdir();
        let snapshot = backup_dir.path().join("remote.backup");
        let db = Engine::open_remote_with_kdf(
            &addr,
            "remote-pass",
            Some(server_public),
            None,
            KdfParams::Pbkdf2 { iterations: 2 },
        )
        .unwrap();
        db.backup_to(&snapshot).unwrap();
        let restore_dir = ciphra_testutil::tempdir();
        let mut restored =
            Engine::restore_from(&snapshot, restore_dir.path(), "remote-pass").unwrap();
        assert_eq!(
            rows_of(restored.execute("SELECT * FROM t").unwrap()).len(),
            2
        );

        // ...while rotation is honestly refused: it belongs to the host
        // that owns the file.
        let mut db = db;
        let err = db
            .rotate_to("np", KdfParams::Pbkdf2 { iterations: 2 })
            .expect_err("remote rotation must be refused");
        assert!(matches!(err, EngineError::Schema(_)), "got {err:?}");
    }

    #[test]
    fn backup_and_restore_roundtrip() {
        let dir = ciphra_testutil::tempdir();
        let backup_dir = ciphra_testutil::tempdir();
        let snapshot = backup_dir.path().join("ciphra.backup");

        let mut db = engine(dir.path());
        db.execute(
            "CREATE TABLE t (id INT PRIMARY KEY, v TEXT); \
             INSERT INTO t VALUES (1, 'kept'), (2, 'also-kept');",
        )
        .unwrap();
        let head_at_backup = db.audit_root();
        db.backup_to(&snapshot).unwrap();

        // Mutations after the backup do not affect the snapshot.
        db.execute("DELETE FROM t WHERE id = 2").unwrap();
        db.execute("INSERT INTO t VALUES (3, 'newer')").unwrap();

        // Restore into a fresh directory: state and audit head are the
        // ones from the moment of the backup, and the chain verifies.
        let restore_dir = ciphra_testutil::tempdir();
        let mut restored =
            Engine::restore_from(&snapshot, restore_dir.path(), "test-passphrase").unwrap();
        assert_eq!(restored.audit_root(), head_at_backup);
        assert_eq!(
            rows_of(restored.execute("SELECT * FROM t").unwrap()).len(),
            2
        );
        // The restored database is fully writable.
        restored
            .execute("INSERT INTO t VALUES (9, 'post-restore')")
            .unwrap();
        restored.audit_verify().unwrap();

        // Restoring over an existing database is refused.
        let err = Engine::restore_from(&snapshot, dir.path(), "test-passphrase")
            .err()
            .expect("must refuse to overwrite");
        assert!(matches!(err, EngineError::Io(_)), "got {err:?}");

        // A wrong passphrase cannot open the restored snapshot.
        let another = ciphra_testutil::tempdir();
        let err = Engine::restore_from(&snapshot, another.path(), "wrong")
            .err()
            .expect("wrong passphrase must fail");
        assert!(matches!(err, EngineError::BadPassphrase), "got {err:?}");
    }

    #[test]
    fn vector_similarity_search() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE docs (id INT PRIMARY KEY, title TEXT, emb VECTOR(3))")
            .unwrap();
        db.execute(
            "INSERT INTO docs VALUES \
             (1, 'east',  [1, 0, 0]), \
             (2, 'north', [0, 1, 0]), \
             (3, 'up',    [0, 0, 1]), \
             (4, 'northeast', [0.7, 0.7, 0]), \
             (5, 'unknown', NULL)",
        )
        .unwrap();

        // Nearest-first by cosine distance; NULL embeddings sort last.
        let rows = rows_of(
            db.execute("SELECT title FROM docs ORDER BY emb NEAREST TO [1, 0.1, 0] LIMIT 3")
                .unwrap(),
        );
        let titles: Vec<String> = rows.into_iter().map(|r| r[0].to_string()).collect();
        assert_eq!(titles, vec!["east", "northeast", "north"]);

        let rows = rows_of(
            db.execute("SELECT title FROM docs ORDER BY emb NEAREST TO [0, 0, 1]")
                .unwrap(),
        );
        assert_eq!(rows[0][0].to_string(), "up");
        assert_eq!(rows.last().unwrap()[0].to_string(), "unknown");

        // The filter still applies before the similarity sort.
        let rows = rows_of(
            db.execute(
                "SELECT title FROM docs WHERE id > 1 ORDER BY emb NEAREST TO [1, 0, 0] LIMIT 1",
            )
            .unwrap(),
        );
        assert_eq!(rows[0][0].to_string(), "northeast");

        // EXPLAIN names the path.
        let plan = rows_of(
            db.execute("EXPLAIN SELECT title FROM docs ORDER BY emb NEAREST TO [1, 0, 0]")
                .unwrap(),
        );
        assert!(
            plan.iter()
                .any(|r| r[0].to_string().contains("brute-force cosine scan"))
        );

        // Survives reopen and rotation like everything else.
        drop(db);
        let mut db = engine(dir.path());
        db.rotate_to("v-rotated", KdfParams::Pbkdf2 { iterations: 3 })
            .unwrap();
        let rows = rows_of(
            db.execute("SELECT title FROM docs ORDER BY emb NEAREST TO [0, 1, 0] LIMIT 1")
                .unwrap(),
        );
        assert_eq!(rows[0][0].to_string(), "north");
    }

    #[test]
    fn vector_type_rules() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE d (id INT PRIMARY KEY, emb VECTOR(3))")
            .unwrap();

        // Dimension is enforced.
        assert!(matches!(
            db.execute("INSERT INTO d VALUES (1, [1, 2])"),
            Err(EngineError::Type(_))
        ));
        // Wrong literal type.
        assert!(matches!(
            db.execute("INSERT INTO d VALUES (1, 'oops')"),
            Err(EngineError::Type(_))
        ));
        db.execute("INSERT INTO d VALUES (1, [1, 2, 3])").unwrap();

        // No comparisons, no plain ordering, no indexes on vectors.
        assert!(matches!(
            db.execute("SELECT * FROM d WHERE emb = [1, 2, 3]"),
            Err(EngineError::Type(_))
        ));
        assert!(matches!(
            db.execute("SELECT * FROM d ORDER BY emb"),
            Err(EngineError::Type(_))
        ));
        assert!(matches!(
            db.execute("CREATE INDEX ON d (emb)"),
            Err(EngineError::Schema(_))
        ));
        assert!(matches!(
            db.execute("CREATE RANGE INDEX ON d (emb)"),
            Err(EngineError::Schema(_))
        ));
        assert!(matches!(
            db.execute("CREATE TABLE bad (v VECTOR(2) PRIMARY KEY)"),
            Err(EngineError::Schema(_))
        ));
        // NEAREST TO on a non-vector column is a type error.
        assert!(matches!(
            db.execute("SELECT * FROM d ORDER BY id NEAREST TO [1, 2, 3]"),
            Err(EngineError::Type(_))
        ));
    }

    #[test]
    fn range_index_full_lifecycle() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, score INT, note TEXT)")
            .unwrap();
        db.execute(
            "INSERT INTO t VALUES (1, 30, 'a'), (2, 10, 'b'), (3, NULL, 'c'), \
             (4, 20, 'd'), (5, 10, 'e')",
        )
        .unwrap();

        // CREATE RANGE INDEX backfills existing rows (NULLs excluded).
        db.execute("CREATE RANGE INDEX ON t (score)").unwrap();

        let ids = |db: &mut Engine, sql: &str| -> Vec<i64> {
            rows_of(db.execute(sql).unwrap())
                .into_iter()
                .map(|row| match &row[0] {
                    Value::Int(n) => *n,
                    other => panic!("expected int, got {other:?}"),
                })
                .collect()
        };

        // Range predicates resolve through the sealed blob; results
        // must match what a full scan would produce.
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score >= 20 ORDER BY id"),
            vec![1, 4]
        );
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score < 20 ORDER BY id"),
            vec![2, 5]
        );
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score = 10 ORDER BY id"),
            vec![2, 5]
        );
        // The full predicate still applies on top of the blob hits.
        assert_eq!(
            ids(
                &mut db,
                "SELECT id FROM t WHERE score >= 10 AND note = 'd' ORDER BY id"
            ),
            vec![4]
        );
        // NULL never matches a comparison.
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score <= 100 ORDER BY id").len(),
            4
        );

        // Maintained by INSERT / UPDATE / DELETE.
        db.execute("INSERT INTO t VALUES (6, 15, 'f')").unwrap();
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score < 20 ORDER BY id"),
            vec![2, 5, 6]
        );
        db.execute("UPDATE t SET score = 40 WHERE id = 2").unwrap();
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score > 25 ORDER BY id"),
            vec![1, 2]
        );
        db.execute("UPDATE t SET score = NULL WHERE id = 5")
            .unwrap();
        db.execute("DELETE FROM t WHERE id = 6").unwrap();
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score < 25 ORDER BY id"),
            vec![4]
        );

        // Survives reopen and rotation.
        drop(db);
        let mut db = engine(dir.path());
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score > 25 ORDER BY id"),
            vec![1, 2]
        );
        db.rotate_to("rotated", KdfParams::Pbkdf2 { iterations: 3 })
            .unwrap();
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score > 25 ORDER BY id"),
            vec![1, 2]
        );

        // EXPLAIN reports the path.
        let plan = rows_of(
            db.execute("EXPLAIN SELECT id FROM t WHERE score > 5")
                .unwrap(),
        );
        assert_eq!(
            plan[0][0].to_string(),
            "SELECT: sealed range-index scan on t.score (>)"
        );

        // DROP falls back to scans with identical results.
        db.execute("DROP RANGE INDEX ON t (score)").unwrap();
        assert_eq!(
            ids(&mut db, "SELECT id FROM t WHERE score > 25 ORDER BY id"),
            vec![1, 2]
        );
    }

    #[test]
    fn range_index_ddl_errors_and_leakage() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, secret TEXT)")
            .unwrap();
        db.execute("INSERT INTO t VALUES (1, 'CONFIDENTIAL-VALUE-XYZ')")
            .unwrap();
        db.execute("CREATE RANGE INDEX ON t (secret)").unwrap();

        assert!(matches!(
            db.execute("CREATE RANGE INDEX ON t (secret)"),
            Err(EngineError::Schema(_))
        ));
        assert!(matches!(
            db.execute("CREATE RANGE INDEX ON t (nope)"),
            Err(EngineError::Schema(_))
        ));
        assert!(matches!(
            db.execute("DROP RANGE INDEX ON t (id)"),
            Err(EngineError::Schema(_))
        ));

        // The blob is sealed: indexed values never reach disk in the clear.
        drop(db);
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            assert!(
                !bytes
                    .windows(b"CONFIDENTIAL-VALUE-XYZ".len())
                    .any(|w| w == b"CONFIDENTIAL-VALUE-XYZ"),
                "range-indexed value leaked into {path:?}"
            );
        }
    }

    #[test]
    fn audit_chain_records_every_statement() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        assert_eq!(db.audit_root(), (0, [0u8; 32]));

        db.execute("CREATE TABLE t (id INT PRIMARY KEY, v TEXT)")
            .unwrap();
        db.execute("INSERT INTO t VALUES (1, 'a'), (2, 'b')")
            .unwrap();
        db.execute("UPDATE t SET v = 'c' WHERE id = 1").unwrap();
        db.execute("DELETE FROM t WHERE id = 2").unwrap();
        // A statement that changes nothing does not advance the chain.
        db.execute("DELETE FROM t WHERE id = 999").unwrap();

        let (seq, root) = db.audit_root();
        assert_eq!(seq, 4);
        assert_ne!(root, [0u8; 32]);

        let entries = db.audit_verify().unwrap();
        assert_eq!(entries.len(), 4);
        let kinds: Vec<u8> = entries.iter().map(|e| e.kind).collect();
        assert_eq!(
            kinds,
            vec![
                audit_kind::CREATE_TABLE,
                audit_kind::INSERT,
                audit_kind::UPDATE,
                audit_kind::DELETE,
            ]
        );
        // All four touched the same table: same opaque tag, never zeros.
        assert!(entries.iter().all(|e| e.table_tag == entries[0].table_tag));
        assert_ne!(entries[0].table_tag, [0u8; 16]);

        // Chain and head survive reopen.
        drop(db);
        let db = engine(dir.path());
        assert_eq!(db.audit_root(), (seq, root));
        db.audit_verify().unwrap();
    }

    #[test]
    fn audit_root_signature_verifies_and_rejects_forgery() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, v TEXT)")
            .unwrap();
        db.execute("INSERT INTO t VALUES (1, 'a')").unwrap();

        let signed = db.sign_audit_root().unwrap();
        let pubkey = db.audit_signing_public_key();
        assert_eq!(signed.public_key, pubkey);
        assert_eq!((signed.seq, signed.root), db.audit_root());
        assert_eq!(signed.merkle_root, db.audit_merkle_root().unwrap());

        // Anyone with the published key verifies without the passphrase.
        assert!(Engine::verify_audit_root(&signed, &pubkey));

        // A rolled-back root (wrong seq) under the same signature fails.
        let mut rolled_back = signed.clone();
        rolled_back.seq = 0;
        assert!(!Engine::verify_audit_root(&rolled_back, &pubkey));

        // A tampered root fails.
        let mut tampered = signed.clone();
        tampered.root[0] ^= 0x01;
        assert!(!Engine::verify_audit_root(&tampered, &pubkey));

        // A tampered Merkle root fails too.
        let mut tampered_merkle = signed.clone();
        tampered_merkle.merkle_root[0] ^= 0x01;
        assert!(!Engine::verify_audit_root(&tampered_merkle, &pubkey));

        // The signing key is deterministic across reopen: same public key,
        // and a fresh signature still verifies against the old one's key.
        drop(db);
        let db = engine(dir.path());
        assert_eq!(db.audit_signing_public_key(), pubkey);
        assert!(Engine::verify_audit_root(
            &db.sign_audit_root().unwrap(),
            &pubkey
        ));
    }

    #[test]
    fn audit_inclusion_proofs_verify_for_every_entry() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        // A chain whose length (5) is not a power of two exercises the
        // promoted-lone-node path in the Merkle tree.
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, v TEXT)")
            .unwrap();
        for i in 0..4 {
            db.execute(&format!("INSERT INTO t VALUES ({i}, 'v{i}')"))
                .unwrap();
        }
        let (seq, _) = db.audit_root();
        assert_eq!(seq, 5);

        let signed = db.sign_audit_root().unwrap();
        for index in 0..seq {
            let (entry, proof, root) = db.audit_inclusion_proof(index).unwrap();
            assert_eq!(root, signed.merkle_root);
            assert_eq!(entry.seq, index);
            // Verifies against the signed root, with only the entry + proof.
            assert!(Engine::verify_inclusion(
                &entry,
                &proof,
                &signed.merkle_root
            ));

            // A wrong entry at the same position is rejected.
            let mut forged = entry.clone();
            forged.writes_digest[0] ^= 0x01;
            assert!(!Engine::verify_inclusion(
                &forged,
                &proof,
                &signed.merkle_root
            ));
        }

        // An out-of-range index errors rather than panicking.
        assert!(db.audit_inclusion_proof(seq).is_err());
    }

    #[test]
    fn audit_chain_detects_history_tampering() {
        let dir = ciphra_testutil::tempdir();
        {
            let mut db = engine(dir.path());
            db.execute(
                "CREATE TABLE t (a INT); INSERT INTO t VALUES (1); \
                 INSERT INTO t VALUES (2); INSERT INTO t VALUES (3);",
            )
            .unwrap();
        }
        // An attacker with file access deletes one audit entry (storage
        // itself permits this - it is the chain that must catch it).
        {
            let mut raw = ciphra_storage::Storage::open(dir.path()).unwrap();
            let keys: Vec<Vec<u8>> = raw.scan_prefix(b"a\x00").map(|(k, _)| k.to_vec()).collect();
            assert_eq!(keys.len(), 4);
            raw.delete(&keys[1]).unwrap();
        }
        let err = Engine::open_with_iterations(dir.path(), "test-passphrase", 2)
            .err()
            .expect("tampered chain must fail open");
        assert!(matches!(err, EngineError::Audit(_)), "got {err:?}");
    }

    #[test]
    fn audit_chain_survives_rotation() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (a INT); INSERT INTO t VALUES (1);")
            .unwrap();
        let (seq_before, _) = db.audit_root();

        db.rotate_to("rotated-pass", KdfParams::Pbkdf2 { iterations: 3 })
            .unwrap();

        // The chain continued: all old entries plus one ROTATE entry.
        let entries = db.audit_verify().unwrap();
        assert_eq!(entries.len() as u64, seq_before + 1);
        assert_eq!(entries.last().unwrap().kind, audit_kind::ROTATE);

        // And keeps extending after rotation.
        db.execute("INSERT INTO t VALUES (2)").unwrap();
        let entries = db.audit_verify().unwrap();
        assert_eq!(entries.last().unwrap().kind, audit_kind::INSERT);
    }

    #[test]
    fn rotation_reencrypts_everything() {
        let dir = ciphra_testutil::tempdir();
        let secret = "ROTATE-ME-SECRET-424242";
        let mut db = engine(dir.path());
        db.execute(
            "CREATE TABLE vault (id INT PRIMARY KEY, owner TEXT, secret TEXT ENCRYPTED); \
             CREATE INDEX ON vault (owner);",
        )
        .unwrap();
        db.execute(&format!(
            "INSERT INTO vault VALUES (1, 'alice', '{secret}'), (2, 'bob', 'x'), \
             (3, 'alice', 'y')"
        ))
        .unwrap();

        db.rotate_to("brand-new-passphrase", KdfParams::Pbkdf2 { iterations: 3 })
            .unwrap();

        // The same handle keeps working after rotation...
        let rows = rows_of(db.execute("SELECT secret FROM vault WHERE id = 1").unwrap());
        assert_eq!(rows, vec![vec![text(secret)]]);
        // ...including the secondary index and PK constraints.
        let rows = rows_of(
            db.execute("SELECT id FROM vault WHERE owner = 'alice'")
                .unwrap(),
        );
        assert_eq!(rows.len(), 2);
        assert!(matches!(
            db.execute("INSERT INTO vault VALUES (2, 'eve', 'z')"),
            Err(EngineError::Constraint(_))
        ));
        db.execute("INSERT INTO vault VALUES (4, 'dave', 'w')")
            .unwrap();
        drop(db);

        // Old passphrase is dead, new one opens; data intact on reopen.
        let err = Engine::open(dir.path(), "test-passphrase")
            .err()
            .expect("old passphrase must be rejected after rotation");
        assert!(matches!(err, EngineError::BadPassphrase), "got {err:?}");
        let mut db = Engine::open(dir.path(), "brand-new-passphrase").unwrap();
        assert_eq!(rows_of(db.execute("SELECT * FROM vault").unwrap()).len(), 4);

        // Still zero plaintext on disk after the rebuild.
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            for needle in ["alice", "vault", "owner", secret] {
                assert!(
                    !contains_subslice(&bytes, needle.as_bytes()),
                    "plaintext {needle:?} leaked into {path:?} after rotation"
                );
            }
        }
    }

    #[test]
    fn interrupted_rotation_leftovers_are_harmless() {
        let dir = ciphra_testutil::tempdir();
        {
            let mut db = engine(dir.path());
            db.execute("CREATE TABLE t (a INT); INSERT INTO t VALUES (1);")
                .unwrap();
        }
        // Simulate a crash mid-rotation: a stale scratch directory with
        // a half-built database in it.
        let tmp = dir.path().join(".rotate-tmp");
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("ciphra.wal"), b"half-written garbage").unwrap();

        // The old passphrase still opens the old data; leftovers are gone.
        let mut db = engine(dir.path());
        assert_eq!(rows_of(db.execute("SELECT * FROM t").unwrap()).len(), 1);
        assert!(!tmp.exists());
    }

    #[test]
    fn oversized_kdf_parameters_are_rejected() {
        let dir = ciphra_testutil::tempdir();
        {
            let mut db = engine(dir.path());
            db.execute("CREATE TABLE t (a INT)").unwrap();
        }
        let mut raw = Storage::open(dir.path()).unwrap();
        let mut record = b"CIPHRA\x00\x02".to_vec();
        record.push(2); // Argon2id
        record.extend_from_slice(&(MAX_ARGON2_MEMORY_KIB + 1).to_le_bytes());
        record.extend_from_slice(&2u32.to_le_bytes());
        record.extend_from_slice(&1u32.to_le_bytes());
        record.extend_from_slice(&[7u8; 16]);
        raw.put(KEYPARAMS_KEY, &record).unwrap();
        drop(raw);
        let err = Engine::open_with_iterations(dir.path(), "test-passphrase", 2)
            .err()
            .expect("oversized Argon2 memory must be rejected");
        assert!(matches!(err, EngineError::Corrupt(_)), "got {err:?}");
    }

    #[test]
    fn v1_keyparams_files_still_open() {
        let dir = ciphra_testutil::tempdir();
        // Create a v1-format keyparams file by hand: PBKDF2 implied.
        let salt = ciphra_crypto::random_salt();
        let mut contents = b"CIPHRA\x00\x01".to_vec();
        contents.extend_from_slice(&2u32.to_le_bytes());
        contents.extend_from_slice(&salt);
        std::fs::write(dir.path().join(KEYPARAMS_FILE), &contents).unwrap();

        let mut db = Engine::open(dir.path(), "legacy-pass").unwrap();
        db.execute("CREATE TABLE t (a INT); INSERT INTO t VALUES (1);")
            .unwrap();
        drop(db);
        let mut db = Engine::open(dir.path(), "legacy-pass").unwrap();
        assert_eq!(rows_of(db.execute("SELECT * FROM t").unwrap()).len(), 1);
    }

    #[test]
    fn wrong_passphrase_is_rejected() {
        let dir = ciphra_testutil::tempdir();
        {
            let mut db = engine(dir.path());
            db.execute("CREATE TABLE t (a INT)").unwrap();
        }
        let err = Engine::open(dir.path(), "not-the-passphrase")
            .err()
            .expect("open with a wrong passphrase must fail");
        assert!(matches!(err, EngineError::BadPassphrase), "got {err:?}");
    }

    #[test]
    fn no_user_plaintext_touches_disk() {
        let dir = ciphra_testutil::tempdir();
        let secret = "SUPER-SECRET-SSN-987654321";
        {
            let mut db = engine(dir.path());
            db.execute("CREATE TABLE vault (owner TEXT, secret TEXT ENCRYPTED)")
                .unwrap();
            db.execute(&format!("INSERT INTO vault VALUES ('alice', '{secret}')"))
                .unwrap();
        }
        // Scan every file in the data directory: no value, no column
        // name and — since v2 — no table name may appear in plaintext.
        for entry in std::fs::read_dir(dir.path()).unwrap() {
            let path = entry.unwrap().path();
            let bytes = std::fs::read(&path).unwrap();
            for needle in ["alice", "owner", "secret", "vault"] {
                assert!(
                    !contains_subslice(&bytes, needle.as_bytes()),
                    "plaintext {needle:?} leaked into {path:?}"
                );
            }
            assert!(
                !contains_subslice(&bytes, secret.as_bytes()),
                "secret value leaked into {path:?}"
            );
        }
        // And yet the data is fully queryable with the right key.
        let mut db = engine(dir.path());
        let results = db
            .execute("SELECT secret FROM vault WHERE owner = 'alice'")
            .unwrap();
        assert_eq!(rows_of(results), vec![vec![text(secret)]]);
        assert_eq!(db.tables().unwrap(), vec!["vault".to_string()]);
    }

    #[test]
    fn tables_are_listed_by_decrypting_the_catalog() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE zebra (a INT); CREATE TABLE apple (a INT);")
            .unwrap();
        assert_eq!(
            db.tables().unwrap(),
            vec!["apple".to_string(), "zebra".to_string()]
        );
    }

    #[test]
    fn type_errors_are_caught() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (a INT, b TEXT)").unwrap();
        assert!(matches!(
            db.execute("INSERT INTO t VALUES ('oops', 'x')"),
            Err(EngineError::Type(_))
        ));
        assert!(matches!(
            db.execute("INSERT INTO t VALUES (1)"),
            Err(EngineError::Type(_))
        ));
        db.execute("INSERT INTO t VALUES (1, 'x')").unwrap();
        assert!(matches!(
            db.execute("SELECT * FROM t WHERE a = 'text'"),
            Err(EngineError::Type(_))
        ));
    }

    #[test]
    fn schema_errors_are_caught() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        assert!(matches!(
            db.execute("SELECT * FROM nope"),
            Err(EngineError::Schema(_))
        ));
        db.execute("CREATE TABLE t (a INT)").unwrap();
        assert!(matches!(
            db.execute("CREATE TABLE t (b INT)"),
            Err(EngineError::Schema(_))
        ));
        assert!(matches!(
            db.execute("SELECT nope FROM t"),
            Err(EngineError::Schema(_))
        ));
        assert!(matches!(
            db.execute("CREATE TABLE dup (a INT, a TEXT)"),
            Err(EngineError::Schema(_))
        ));
    }

    #[test]
    fn drop_table_removes_everything() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (a INT); INSERT INTO t VALUES (1), (2);")
            .unwrap();
        db.execute("DROP TABLE t").unwrap();
        assert!(db.tables().unwrap().is_empty());
        // Recreating the table must start from a clean slate.
        db.execute("CREATE TABLE t (a INT)").unwrap();
        assert_eq!(
            rows_of(db.execute("SELECT * FROM t").unwrap()),
            Vec::<Vec<Value>>::new()
        );
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn forward_private_sse_equality_lookup_and_unlinkable_insert() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, email TEXT)")
            .unwrap();
        db.execute("CREATE INDEX ON t (email)").unwrap();
        db.execute("INSERT INTO t VALUES (1, 'a@x'), (2, 'b@x')")
            .unwrap();
        assert_eq!(
            rows_of(db.execute("SELECT id FROM t WHERE email = 'a@x'").unwrap()),
            vec![vec![int(1)]]
        );

        // Capture labels that a search at the current counter would use
        // by scanning SSE keys after the query; a later insert of the
        // same keyword must add a label that was not present before.
        drop(db);
        let before: Vec<Vec<u8>> = walk_keys(dir.path());
        let mut db = engine(dir.path());
        db.execute("INSERT INTO t VALUES (3, 'a@x')").unwrap();
        drop(db);
        let after: Vec<Vec<u8>> = walk_keys(dir.path());
        let new_keys: Vec<_> = after.iter().filter(|k| !before.contains(k)).collect();
        assert!(
            new_keys.iter().any(|k| k.starts_with(b"f\x00")),
            "new insert must write a fresh SSE label"
        );
        let mut db = engine(dir.path());
        assert_eq!(
            rows_of(
                db.execute("SELECT id FROM t WHERE email = 'a@x' ORDER BY id")
                    .unwrap()
            ),
            vec![vec![int(1)], vec![int(3)]]
        );
        db.verify_last_completeness().unwrap();
    }

    #[test]
    fn frequency_hiding_ore_tokens_and_volume_padding() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, n INT)")
            .unwrap();
        db.execute("INSERT INTO t VALUES (1, 7), (2, 7), (3, 9)")
            .unwrap();
        db.execute("CREATE RANGE INDEX ON t (n)").unwrap();
        assert_eq!(
            rows_of(
                db.execute("SELECT id FROM t WHERE n >= 7 ORDER BY id")
                    .unwrap()
            ),
            vec![vec![int(1)], vec![int(2)], vec![int(3)]]
        );
        // 3 matching rows pad to 4.
        assert_eq!(db.last_volume_padded_len(), 4);
        db.verify_last_completeness().unwrap();
        drop(db);

        let mut tokens = ore_tokens(dir.path());
        assert_eq!(tokens.len(), 3);
        tokens.sort();
        tokens.dedup();
        assert_eq!(tokens.len(), 3, "FH-ORE tokens must be unique");
    }

    #[test]
    fn completeness_proof_rejects_omitted_and_tampered_rows() {
        let dir = ciphra_testutil::tempdir();
        let mut db = engine(dir.path());
        db.execute("CREATE TABLE t (id INT PRIMARY KEY, v TEXT)")
            .unwrap();
        db.execute("INSERT INTO t VALUES (1, 'a'), (2, 'b'), (3, 'a')")
            .unwrap();
        db.execute("CREATE INDEX ON t (v)").unwrap();
        db.execute("SELECT id FROM t WHERE v = 'a'").unwrap();
        db.verify_last_completeness().unwrap();

        let mut proof = db.last_completeness_proof().expect("proof");
        match &mut proof {
            CompletenessProof::Equality { returned, .. } => {
                assert!(returned.len() >= 2);
                returned.pop();
            }
            other => panic!("expected equality proof, got {other:?}"),
        }
        assert!(!proof.verify(), "omitted matching row must be rejected");

        let mut proof = db.last_completeness_proof().unwrap();
        match &mut proof {
            CompletenessProof::Equality { slots, .. } => {
                slots[0].rowid = Some(999);
            }
            other => panic!("expected equality proof, got {other:?}"),
        }
        assert!(!proof.verify(), "tampered slot must be rejected");
    }

    fn walk_keys(dir: &std::path::Path) -> Vec<Vec<u8>> {
        let storage = ciphra_storage_dump(dir);
        storage.into_iter().map(|(k, _)| k).collect()
    }

    fn ore_tokens(dir: &std::path::Path) -> Vec<Vec<u8>> {
        ciphra_storage_dump(dir)
            .into_iter()
            .filter(|(k, _)| k.starts_with(b"o\x00"))
            .map(|(k, _)| k)
            .collect()
    }

    fn ciphra_storage_dump(dir: &std::path::Path) -> Vec<(Vec<u8>, Vec<u8>)> {
        ciphra_storage::Storage::open(dir).unwrap().dump()
    }
}
