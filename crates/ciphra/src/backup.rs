//! Ciphertext-only incremental backup.
//!
//! The backup runner copies sealed WAL bytes. It never opens the engine
//! and never needs the passphrase. Restore writes those bytes back into
//! a data directory; opening the database afterwards still requires the
//! passphrase.

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::Path;

use ciphra_storage::WAL_FILE;

const MAGIC: &[u8; 16] = b"CIPHRA-CTXT-BK1\n";
const KIND_FULL: u8 = 1;
const KIND_INCR: u8 = 2;
const CURSOR_FILE: &str = "ciphra.backup.cursor";

/// Write a ciphertext-only backup of `data_dir` to `out`.
///
/// When `incremental` is true and a cursor from a previous backup
/// exists, only WAL bytes after that cursor are exported. Otherwise a
/// full snapshot of the current WAL is written.
pub fn backup_ciphertext(data_dir: &Path, out: &Path, incremental: bool) -> Result<(), String> {
    let wal_path = data_dir.join(WAL_FILE);
    let wal = fs::read(&wal_path).map_err(|e| format!("cannot read WAL: {e}"))?;
    let cursor_path = data_dir.join(CURSOR_FILE);
    let prev = if incremental {
        read_cursor(&cursor_path).unwrap_or(0)
    } else {
        0
    };
    if incremental && prev > 0 && (prev as usize) <= wal.len() {
        let slice = &wal[prev as usize..];
        write_backup(out, KIND_INCR, prev, slice)?;
    } else {
        write_backup(out, KIND_FULL, 0, &wal)?;
    }
    write_cursor(&cursor_path, wal.len() as u64)?;
    Ok(())
}

/// Restore a ciphertext-only backup into `data_dir`. Does not open the
/// engine and does not need the passphrase. Full backups replace the
/// WAL; incremental backups append when the recorded base length matches.
pub fn restore_ciphertext(backup: &Path, data_dir: &Path) -> Result<(), String> {
    let bytes = fs::read(backup).map_err(|e| format!("cannot read backup: {e}"))?;
    let (kind, base, payload) = parse_backup(&bytes)?;
    fs::create_dir_all(data_dir).map_err(|e| e.to_string())?;
    let wal_path = data_dir.join(WAL_FILE);
    match kind {
        KIND_FULL => {
            fs::write(&wal_path, payload).map_err(|e| e.to_string())?;
        }
        KIND_INCR => {
            let current = fs::read(&wal_path).unwrap_or_default();
            if current.len() as u64 != base {
                return Err(format!(
                    "incremental restore base mismatch: WAL is {} bytes, backup expects {base}",
                    current.len()
                ));
            }
            let mut file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&wal_path)
                .map_err(|e| e.to_string())?;
            file.write_all(payload).map_err(|e| e.to_string())?;
            file.sync_all().map_err(|e| e.to_string())?;
        }
        _ => return Err("unknown backup kind".into()),
    }
    Ok(())
}

fn write_backup(path: &Path, kind: u8, base: u64, payload: &[u8]) -> Result<(), String> {
    let mut out = File::create(path).map_err(|e| e.to_string())?;
    out.write_all(MAGIC).map_err(|e| e.to_string())?;
    out.write_all(&[kind]).map_err(|e| e.to_string())?;
    out.write_all(&base.to_le_bytes())
        .map_err(|e| e.to_string())?;
    out.write_all(&(payload.len() as u64).to_le_bytes())
        .map_err(|e| e.to_string())?;
    out.write_all(payload).map_err(|e| e.to_string())?;
    out.sync_all().map_err(|e| e.to_string())?;
    Ok(())
}

fn parse_backup(bytes: &[u8]) -> Result<(u8, u64, &[u8]), String> {
    if bytes.len() < 16 + 1 + 8 + 8 || &bytes[..16] != MAGIC {
        return Err("not a Ciphra ciphertext backup".into());
    }
    let kind = bytes[16];
    let base = u64::from_le_bytes(bytes[17..25].try_into().unwrap());
    let len = u64::from_le_bytes(bytes[25..33].try_into().unwrap()) as usize;
    if bytes.len() != 33 + len {
        return Err("truncated ciphertext backup".into());
    }
    Ok((kind, base, &bytes[33..]))
}

fn read_cursor(path: &Path) -> Option<u64> {
    let mut file = File::open(path).ok()?;
    let mut buf = [0u8; 8];
    file.read_exact(&mut buf).ok()?;
    Some(u64::from_le_bytes(buf))
}

fn write_cursor(path: &Path, offset: u64) -> Result<(), String> {
    fs::write(path, offset.to_le_bytes()).map_err(|e| e.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciphra_engine::{Engine, QueryResult, Value};

    #[test]
    fn ciphertext_backup_restore_without_passphrase_on_runner() {
        let dir = ciphra_testutil::tempdir();
        {
            let mut db = Engine::open_with_iterations(dir.path(), "backup-pass", 2).unwrap();
            db.execute("CREATE TABLE t (id INT PRIMARY KEY, secret TEXT)")
                .unwrap();
            db.execute("INSERT INTO t VALUES (1, 'TOP-SECRET-PLAINTEXT')")
                .unwrap();
        }

        let backup_dir = ciphra_testutil::tempdir();
        let backup_path = backup_dir.path().join("db.ctxt");
        // Runner has no passphrase.
        backup_ciphertext(dir.path(), &backup_path, false).unwrap();
        let blob = fs::read(&backup_path).unwrap();
        assert!(
            !blob
                .windows(b"TOP-SECRET-PLAINTEXT".len())
                .any(|w| w == b"TOP-SECRET-PLAINTEXT"),
            "backup must not contain plaintext"
        );

        let restored = ciphra_testutil::tempdir();
        restore_ciphertext(&backup_path, restored.path()).unwrap();
        let mut db = Engine::open_with_iterations(restored.path(), "backup-pass", 2).unwrap();
        match db
            .execute("SELECT secret FROM t WHERE id = 1")
            .unwrap()
            .remove(0)
        {
            QueryResult::Rows { rows, .. } => {
                assert_eq!(rows, vec![vec![Value::Text("TOP-SECRET-PLAINTEXT".into())]]);
            }
            other => panic!("expected rows, got {other:?}"),
        }
    }

    #[test]
    fn incremental_ciphertext_backup_appends_new_wal_bytes() {
        let dir = ciphra_testutil::tempdir();
        {
            let mut db = Engine::open_with_iterations(dir.path(), "backup-pass", 2).unwrap();
            db.execute("CREATE TABLE t (id INT PRIMARY KEY)").unwrap();
            db.execute("INSERT INTO t VALUES (1)").unwrap();
        }
        let backup_dir = ciphra_testutil::tempdir();
        let full = backup_dir.path().join("full.ctxt");
        backup_ciphertext(dir.path(), &full, false).unwrap();

        {
            let mut db = Engine::open_with_iterations(dir.path(), "backup-pass", 2).unwrap();
            db.execute("INSERT INTO t VALUES (2)").unwrap();
        }
        let incr = backup_dir.path().join("incr.ctxt");
        backup_ciphertext(dir.path(), &incr, true).unwrap();
        let incr_bytes = fs::read(&incr).unwrap();
        assert_eq!(incr_bytes[16], KIND_INCR);

        let restored = ciphra_testutil::tempdir();
        restore_ciphertext(&full, restored.path()).unwrap();
        restore_ciphertext(&incr, restored.path()).unwrap();
        let mut db = Engine::open_with_iterations(restored.path(), "backup-pass", 2).unwrap();
        match db.execute("SELECT id FROM t").unwrap().remove(0) {
            QueryResult::Rows { rows, .. } => assert_eq!(rows.len(), 2),
            other => panic!("expected rows, got {other:?}"),
        }
    }
}
