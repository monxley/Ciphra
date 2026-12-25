//! Authenticated query completeness proofs.
//!
//! AEAD already proves every *returned* row is authentic. Completeness
//! additionally proves the storage engine did not silently omit a
//! matching row:
//!
//! - Equality: a Merkle tree over the keyword's SSE slots `1..=counter`.
//!   Every slot is either a live hit (row id included) or an explicit
//!   miss (deleted / never present). The verifier rejects a proof that
//!   drops a live hit or invents a row.
//! - Range: a Merkle tree over the sorted range-index entries. The
//!   proof covers the contiguous matching slice plus the two boundary
//!   neighbours, so a truncated range is detectable.

use crate::MerkleProof;

/// Domain-separated leaf for a completeness tree.
pub fn completeness_leaf(bytes: &[u8]) -> [u8; 32] {
    let mut buf = Vec::with_capacity(1 + bytes.len());
    buf.push(0x10);
    buf.extend_from_slice(bytes);
    ciphra_crypto::sha256(&buf)
}

fn completeness_node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 1 + 64];
    buf[0] = 0x11;
    buf[1..33].copy_from_slice(left);
    buf[33..].copy_from_slice(right);
    ciphra_crypto::sha256(&buf)
}

fn merkle_levels(leaves: &[[u8; 32]]) -> Vec<Vec<[u8; 32]>> {
    let mut levels = vec![leaves.to_vec()];
    while levels.last().unwrap().len() > 1 {
        let cur = levels.last().unwrap();
        let mut next = Vec::with_capacity(cur.len().div_ceil(2));
        let mut i = 0;
        while i < cur.len() {
            if i + 1 < cur.len() {
                next.push(completeness_node(&cur[i], &cur[i + 1]));
                i += 2;
            } else {
                next.push(cur[i]);
                i += 1;
            }
        }
        levels.push(next);
    }
    levels
}

pub fn merkle_root(leaves: &[[u8; 32]]) -> [u8; 32] {
    match leaves.len() {
        0 => ciphra_crypto::sha256(b"ciphra/completeness/empty/v1"),
        _ => *merkle_levels(leaves).last().unwrap().first().unwrap(),
    }
}

pub fn inclusion_proof(leaves: &[[u8; 32]], index: usize) -> Option<MerkleProof> {
    if index >= leaves.len() {
        return None;
    }
    let levels = merkle_levels(leaves);
    let mut siblings = Vec::new();
    let mut pos = index;
    for level in &levels[..levels.len().saturating_sub(1)] {
        if pos % 2 == 1 {
            siblings.push(level[pos - 1]);
        } else if pos + 1 < level.len() {
            siblings.push(level[pos + 1]);
        }
        pos /= 2;
    }
    Some(MerkleProof {
        index: index as u64,
        total: leaves.len() as u64,
        siblings,
    })
}

pub fn verify_inclusion(leaf: &[u8; 32], proof: &MerkleProof, root: &[u8; 32]) -> bool {
    if proof.total == 0 || proof.index >= proof.total {
        return false;
    }
    let mut hash = *leaf;
    let mut pos = proof.index;
    let mut size = proof.total;
    let mut siblings = proof.siblings.iter();
    while size > 1 {
        if pos % 2 == 1 {
            let Some(sib) = siblings.next() else {
                return false;
            };
            hash = completeness_node(sib, &hash);
        } else if pos + 1 < size {
            let Some(sib) = siblings.next() else {
                return false;
            };
            hash = completeness_node(&hash, sib);
        }
        pos /= 2;
        size = size.div_ceil(2);
    }
    siblings.next().is_none() && &hash == root
}

/// One SSE slot in an equality completeness proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EqualitySlot {
    pub counter: u64,
    pub label: [u8; 16],
    /// `Some(rowid)` if the slot still holds a live row.
    pub rowid: Option<u64>,
}

/// Completeness proof attached to a query result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompletenessProof {
    Equality {
        merkle_root: [u8; 32],
        keyword_counter: u64,
        slots: Vec<EqualitySlot>,
        proofs: Vec<MerkleProof>,
        /// Row ids the query claims to return.
        returned: Vec<u64>,
    },
    Range {
        merkle_root: [u8; 32],
        /// Sorted `(encoded value, rowid)` covering the whole column.
        entries: Vec<(Vec<u8>, u64)>,
        match_start: usize,
        match_end: usize,
        proofs: Vec<MerkleProof>,
        returned: Vec<u64>,
    },
    FullScan {
        merkle_root: [u8; 32],
        rowids: Vec<u64>,
        proofs: Vec<MerkleProof>,
        returned: Vec<u64>,
    },
}

impl CompletenessProof {
    /// Verify authenticity of the proof structure and that `returned`
    /// is exactly the matching set — omitted or injected rows fail.
    pub fn verify(&self) -> bool {
        match self {
            CompletenessProof::Equality {
                merkle_root,
                keyword_counter,
                slots,
                proofs,
                returned,
            } => verify_equality(*merkle_root, *keyword_counter, slots, proofs, returned),
            CompletenessProof::Range {
                merkle_root,
                entries,
                match_start,
                match_end,
                proofs,
                returned,
            } => verify_range(
                *merkle_root,
                entries,
                *match_start,
                *match_end,
                proofs,
                returned,
            ),
            CompletenessProof::FullScan {
                merkle_root,
                rowids,
                proofs,
                returned,
            } => verify_full_scan(*merkle_root, rowids, proofs, returned),
        }
    }
}

fn slot_bytes(slot: &EqualitySlot) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + 16 + 1 + 8);
    out.extend_from_slice(&slot.counter.to_le_bytes());
    out.extend_from_slice(&slot.label);
    match slot.rowid {
        Some(id) => {
            out.push(1);
            out.extend_from_slice(&id.to_le_bytes());
        }
        None => out.push(0),
    }
    out
}

fn verify_equality(
    root: [u8; 32],
    keyword_counter: u64,
    slots: &[EqualitySlot],
    proofs: &[MerkleProof],
    returned: &[u64],
) -> bool {
    if slots.len() as u64 != keyword_counter || proofs.len() != slots.len() {
        return false;
    }
    let leaves: Vec<[u8; 32]> = slots
        .iter()
        .map(|s| completeness_leaf(&slot_bytes(s)))
        .collect();
    if merkle_root(&leaves) != root {
        return false;
    }
    for (i, (slot, proof)) in slots.iter().zip(proofs).enumerate() {
        if slot.counter != (i as u64) + 1 {
            return false;
        }
        if !verify_inclusion(&leaves[i], proof, &root) {
            return false;
        }
    }
    let mut live: Vec<u64> = slots.iter().filter_map(|s| s.rowid).collect();
    live.sort_unstable();
    let mut claimed = returned.to_vec();
    claimed.sort_unstable();
    live == claimed
}

fn range_entry_bytes(encoded: &[u8], rowid: u64) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + encoded.len() + 8);
    out.extend_from_slice(&(encoded.len() as u32).to_le_bytes());
    out.extend_from_slice(encoded);
    out.extend_from_slice(&rowid.to_le_bytes());
    out
}

fn verify_range(
    root: [u8; 32],
    entries: &[(Vec<u8>, u64)],
    match_start: usize,
    match_end: usize,
    proofs: &[MerkleProof],
    returned: &[u64],
) -> bool {
    if match_start > match_end || match_end > entries.len() {
        return false;
    }
    let leaves: Vec<[u8; 32]> = entries
        .iter()
        .map(|(enc, id)| completeness_leaf(&range_entry_bytes(enc, *id)))
        .collect();
    if merkle_root(&leaves) != root {
        return false;
    }
    // Proofs cover the matching slice plus one neighbour on each side
    // when those neighbours exist.
    let proof_start = match_start.saturating_sub(1);
    let proof_end = (match_end + 1).min(entries.len());
    if proofs.len() != proof_end.saturating_sub(proof_start) {
        return false;
    }
    for (offset, proof) in proofs.iter().enumerate() {
        let idx = proof_start + offset;
        if !verify_inclusion(&leaves[idx], proof, &root) {
            return false;
        }
    }
    let matched: Vec<u64> = entries[match_start..match_end]
        .iter()
        .map(|(_, id)| *id)
        .collect();
    let mut claimed = returned.to_vec();
    let mut expected = matched;
    claimed.sort_unstable();
    expected.sort_unstable();
    claimed == expected
}

fn verify_full_scan(
    root: [u8; 32],
    rowids: &[u64],
    proofs: &[MerkleProof],
    returned: &[u64],
) -> bool {
    if proofs.len() != rowids.len() {
        return false;
    }
    let leaves: Vec<[u8; 32]> = rowids
        .iter()
        .map(|id| completeness_leaf(&id.to_le_bytes()))
        .collect();
    if merkle_root(&leaves) != root {
        return false;
    }
    for (leaf, proof) in leaves.iter().zip(proofs) {
        if !verify_inclusion(leaf, proof, &root) {
            return false;
        }
    }
    let mut claimed = returned.to_vec();
    let mut expected = rowids.to_vec();
    claimed.sort_unstable();
    expected.sort_unstable();
    claimed == expected
}

/// Build an equality completeness proof from the live slot list.
pub fn prove_equality(slots: Vec<EqualitySlot>, returned: Vec<u64>) -> CompletenessProof {
    let leaves: Vec<[u8; 32]> = slots
        .iter()
        .map(|s| completeness_leaf(&slot_bytes(s)))
        .collect();
    let root = merkle_root(&leaves);
    let proofs = (0..slots.len())
        .map(|i| inclusion_proof(&leaves, i).expect("slot index in range"))
        .collect();
    CompletenessProof::Equality {
        merkle_root: root,
        keyword_counter: slots.len() as u64,
        slots,
        proofs,
        returned,
    }
}

/// Build a range completeness proof over the sorted column.
pub fn prove_range(
    entries: Vec<(Vec<u8>, u64)>,
    match_start: usize,
    match_end: usize,
    returned: Vec<u64>,
) -> CompletenessProof {
    let leaves: Vec<[u8; 32]> = entries
        .iter()
        .map(|(enc, id)| completeness_leaf(&range_entry_bytes(enc, *id)))
        .collect();
    let root = merkle_root(&leaves);
    let proof_start = match_start.saturating_sub(1);
    let proof_end = (match_end + 1).min(entries.len());
    let proofs = (proof_start..proof_end)
        .map(|i| inclusion_proof(&leaves, i).expect("range index in range"))
        .collect();
    CompletenessProof::Range {
        merkle_root: root,
        entries,
        match_start,
        match_end,
        proofs,
        returned,
    }
}

/// Build a full-scan completeness proof over every live row id.
pub fn prove_full_scan(rowids: Vec<u64>, returned: Vec<u64>) -> CompletenessProof {
    let leaves: Vec<[u8; 32]> = rowids
        .iter()
        .map(|id| completeness_leaf(&id.to_le_bytes()))
        .collect();
    let root = merkle_root(&leaves);
    let proofs = (0..rowids.len())
        .map(|i| inclusion_proof(&leaves, i).expect("row index in range"))
        .collect();
    CompletenessProof::FullScan {
        merkle_root: root,
        rowids,
        proofs,
        returned,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn equality_proof_accepts_complete_result_and_rejects_omission() {
        let slots = vec![
            EqualitySlot {
                counter: 1,
                label: [1; 16],
                rowid: Some(10),
            },
            EqualitySlot {
                counter: 2,
                label: [2; 16],
                rowid: None,
            },
            EqualitySlot {
                counter: 3,
                label: [3; 16],
                rowid: Some(11),
            },
        ];
        let proof = prove_equality(slots.clone(), vec![10, 11]);
        assert!(proof.verify());

        let omitted = prove_equality(slots.clone(), vec![10]);
        assert!(!omitted.verify(), "omitted matching row must fail");

        let mut tampered = proof.clone();
        if let CompletenessProof::Equality { slots, .. } = &mut tampered {
            slots[0].rowid = Some(99);
        }
        assert!(!tampered.verify(), "tampered slot must fail");
    }

    #[test]
    fn range_proof_rejects_truncated_slice() {
        let entries = vec![
            (b"a".to_vec(), 1),
            (b"b".to_vec(), 2),
            (b"c".to_vec(), 3),
            (b"d".to_vec(), 4),
        ];
        let proof = prove_range(entries.clone(), 1, 3, vec![2, 3]);
        assert!(proof.verify());
        let truncated = prove_range(entries, 1, 3, vec![2]);
        assert!(!truncated.verify());
    }
}
