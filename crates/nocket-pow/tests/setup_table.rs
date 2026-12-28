use nocket_pow::{
    verify_embedded_setup_table, verify_embedded_zk_constraints, ZKPOW_CONSTRAINTS_V2_BLAKE3,
};

#[test]
fn embedded_28_key_ctx_v4_setup_table_matches_both_upstream_digests() {
    assert_eq!(verify_embedded_setup_table(), Ok(()));
}

#[test]
fn embedded_zkpow_v2_constraint_table_matches_pinned_blake3_digest() {
    assert_ne!(ZKPOW_CONSTRAINTS_V2_BLAKE3, [0u8; 32]);
    assert_eq!(verify_embedded_zk_constraints(), Ok(()));
}
