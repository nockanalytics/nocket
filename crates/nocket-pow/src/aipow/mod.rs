//! AI-PoW compact recursive STARK verifier (private to `nocket-pow`; invoked exclusively by
//! `header::verify_candidate`).

pub(crate) mod artifact;
pub(crate) mod l0_commit;
pub(crate) mod setup;
pub(crate) mod statement;
pub(crate) mod verify;

#[cfg(test)]
use crate::aipow::artifact::decode_ai_pow_artifact_jam;
use crate::aipow::artifact::{
    decode_ai_pow_artifact_noun, CompactRecursiveCertificate, DecodedAiPowArtifact,
};
use crate::aipow::l0_commit::canonical_l0_program_commitment;
use crate::aipow::setup::load_verifier_setup;
use crate::aipow::statement::verify_statement_and_metadata;
use crate::aipow::verify::verify_compact_l2_certificate;
use crate::epoch::{ConsensusRules, SetupTier};
use crate::error::VerifyError;
use crate::jam::Noun;

/// Verify a standalone jammed `[%ai-pow nonce cert]` artifact against `(rules, commit, target_le)`.
#[cfg(test)]
pub(crate) fn verify_ai_pow_artifact_jam(
    rules: ConsensusRules,
    artifact_jam: &[u8],
    commit: &[u8; 32],
    target_le: &[u8; 32],
) -> Result<(), VerifyError> {
    let artifact = decode_ai_pow_artifact_jam(artifact_jam, rules.setup)?;
    verify_decoded_artifact(&artifact, rules, commit, target_le)
}

/// Verify an already-cued `[%ai-pow nonce cert]` noun against `(rules, commit, target_le)`.
pub(crate) fn verify_ai_pow_artifact_noun(
    rules: ConsensusRules,
    artifact_noun: &Noun,
    commit: &[u8; 32],
    target_le: &[u8; 32],
) -> Result<(), VerifyError> {
    let artifact = decode_ai_pow_artifact_noun(artifact_noun, rules.setup)?;
    verify_decoded_artifact(&artifact, rules, commit, target_le)
}

fn verify_decoded_artifact(
    artifact: &DecodedAiPowArtifact,
    rules: ConsensusRules,
    commit: &[u8; 32],
    target_le: &[u8; 32],
) -> Result<(), VerifyError> {
    let cert = CompactRecursiveCertificate::decode_canonical(&artifact.certificate.cert_bytes)?;
    if rules.setup == SetupTier::Hardened && !cert.has_canonical_pow_witnesses() {
        return Err(VerifyError::NonCanonicalCertificate);
    }

    let stmt = verify_statement_and_metadata(artifact, rules, commit, target_le)?;
    let setup = load_verifier_setup(rules.setup, stmt.trace_height, stmt.sx_bound)?;
    let l0_commitment = canonical_l0_program_commitment(&stmt, rules.setup)?;

    verify_compact_l2_certificate(
        &setup.context,
        cert,
        &artifact.certificate.public_inputs,
        &l0_commitment,
    )
}

#[cfg(test)]
mod tests {
    use p3_field::{PrimeCharacteristicRing, PrimeField64};

    use super::*;
    use crate::bignum::AI_POW_MAX_CONSENSUS_TARGET;
    use crate::epoch::epoch_for_height;
    use crate::jam::{cue_bounded, jam_noun, JamLimits, Noun};

    const LEGACY_MOE_JAM: &[u8] = include_bytes!("../../tests/fixtures/legacy-moe.jam");
    const LEGACY_COMMIT: &[u8; 32] = include_bytes!("../../tests/fixtures/commit.bin");

    const HARDENED_MOE_JAM: &[u8] = include_bytes!("../../tests/fixtures/hardened-skewed-moe.jam");
    const HARDENED_COMMIT: &[u8; 32] =
        include_bytes!("../../tests/fixtures/hardened-skewed-commit.bin");

    fn rebuild_artifact_with_cert_bytes(
        original_jam: &[u8],
        new_cert_bytes: &[u8],
    ) -> alloc::vec::Vec<u8> {
        let root = cue_bounded(original_jam, JamLimits::CONSENSUS)
            .ok()
            .unwrap_or_else(|| panic!("cue original failed"));
        let (tag, rest) = root.as_cell().unwrap_or_else(|| panic!("not cell"));
        let (nonce, cert) = rest.as_cell().unwrap_or_else(|| panic!("no cert"));
        let (ver, r1) = cert.as_cell().unwrap_or_else(|| panic!("ver"));
        let (params, r2) = r1.as_cell().unwrap_or_else(|| panic!("params"));
        let (found, r3) = r2.as_cell().unwrap_or_else(|| panic!("found"));
        let (th, r4) = r3.as_cell().unwrap_or_else(|| panic!("th"));
        let (comm, r5) = r4.as_cell().unwrap_or_else(|| panic!("comm"));
        let (pis, _) = r5.as_cell().unwrap_or_else(|| panic!("pis"));

        let new_proof_node = Noun::cell(
            Noun::from_atom_bytes_trimmed(b"bytes"),
            Noun::cell(
                Noun::from_u64(new_cert_bytes.len() as u64),
                Noun::from_atom_bytes_trimmed(new_cert_bytes),
            ),
        );
        let new_cert = Noun::cell(
            alloc::rc::Rc::clone(ver),
            Noun::cell(
                alloc::rc::Rc::clone(params),
                Noun::cell(
                    alloc::rc::Rc::clone(found),
                    Noun::cell(
                        alloc::rc::Rc::clone(th),
                        Noun::cell(
                            alloc::rc::Rc::clone(comm),
                            Noun::cell(alloc::rc::Rc::clone(pis), new_proof_node),
                        ),
                    ),
                ),
            ),
        );
        let new_root = Noun::cell(
            alloc::rc::Rc::clone(tag),
            Noun::cell(alloc::rc::Rc::clone(nonce), new_cert),
        );
        jam_noun(&new_root)
    }

    #[test]
    fn upstream_legacy_moe_verifies_only_under_legacy_epoch() {
        let legacy = epoch_for_height(154_499).rules;
        let hardened = epoch_for_height(154_500).rules;
        let cons = epoch_for_height(170_000).rules;

        assert_eq!(
            verify_ai_pow_artifact_jam(
                legacy,
                LEGACY_MOE_JAM,
                LEGACY_COMMIT,
                &AI_POW_MAX_CONSENSUS_TARGET
            ),
            Ok(())
        );
        assert!(matches!(
            verify_ai_pow_artifact_jam(
                hardened,
                LEGACY_MOE_JAM,
                LEGACY_COMMIT,
                &AI_POW_MAX_CONSENSUS_TARGET
            ),
            Err(VerifyError::StatementBindingMismatch(_))
        ));
        assert!(matches!(
            verify_ai_pow_artifact_jam(
                cons,
                LEGACY_MOE_JAM,
                LEGACY_COMMIT,
                &AI_POW_MAX_CONSENSUS_TARGET
            ),
            Err(VerifyError::InvalidMoeRouting(_) | VerifyError::StatementBindingMismatch(_))
        ));
    }

    #[test]
    fn upstream_hardened_skewed_moe_verifies_under_hardened_and_fails_consensus_batch() {
        let legacy = epoch_for_height(154_499).rules;
        let hardened = epoch_for_height(169_999).rules;
        let cons = epoch_for_height(170_000).rules;

        assert_eq!(
            verify_ai_pow_artifact_jam(
                hardened,
                HARDENED_MOE_JAM,
                HARDENED_COMMIT,
                &AI_POW_MAX_CONSENSUS_TARGET
            ),
            Ok(())
        );
        assert!(matches!(
            verify_ai_pow_artifact_jam(
                cons,
                HARDENED_MOE_JAM,
                HARDENED_COMMIT,
                &AI_POW_MAX_CONSENSUS_TARGET
            ),
            Err(VerifyError::InvalidMoeRouting(_))
        ));
        assert!(matches!(
            verify_ai_pow_artifact_jam(
                legacy,
                HARDENED_MOE_JAM,
                HARDENED_COMMIT,
                &AI_POW_MAX_CONSENSUS_TARGET
            ),
            Err(VerifyError::StatementBindingMismatch(_))
        ));
    }

    #[test]
    fn adversarial_tamper_cases_return_exact_verify_error_variants() {
        let hardened = epoch_for_height(169_999).rules;

        // 1. Flip 1 bit in commit -> CommitMismatch
        let mut bad_commit = *HARDENED_COMMIT;
        bad_commit[0] ^= 1;
        assert_eq!(
            verify_ai_pow_artifact_jam(
                hardened,
                HARDENED_MOE_JAM,
                &bad_commit,
                &AI_POW_MAX_CONSENSUS_TARGET
            ),
            Err(VerifyError::CommitMismatch)
        );

        // 2. Tighten target to 1 (well below hash_jackpot / F) -> JackpotAboveTarget
        let mut tight_target = [0u8; 32];
        tight_target[0] = 1;
        assert_eq!(
            verify_ai_pow_artifact_jam(hardened, HARDENED_MOE_JAM, HARDENED_COMMIT, &tight_target),
            Err(VerifyError::JackpotAboveTarget)
        );

        // 3. Append trailing non-canonical byte to postcard cert -> NonCanonicalCertificate
        let decoded = decode_ai_pow_artifact_jam(HARDENED_MOE_JAM, hardened.setup)
            .ok()
            .unwrap_or_else(|| panic!("decode fixture failed"));
        let mut trailing_cert = decoded.certificate.cert_bytes.clone();
        trailing_cert.push(0x00);
        let trailing_jam = rebuild_artifact_with_cert_bytes(HARDENED_MOE_JAM, &trailing_cert);
        assert_eq!(
            verify_ai_pow_artifact_jam(
                hardened,
                &trailing_jam,
                HARDENED_COMMIT,
                &AI_POW_MAX_CONSENSUS_TARGET
            ),
            Err(VerifyError::NonCanonicalCertificate)
        );

        // 4. Flip a field element inside l2_compact_body and re-encode canonical postcard ->
        // passes jam, postcard, statement, routing, target, L0 commit, and fails strictly in STARK verify.
        let mut cert =
            CompactRecursiveCertificate::decode_canonical(&decoded.certificate.cert_bytes)
                .ok()
                .unwrap_or_else(|| panic!("decode canonical cert failed"));
        if let Some(first_poly) = cert
            .l2_compact_body
            .proof
            .opening_proof
            .final_poly
            .first_mut()
        {
            *first_poly += p3_field::extension::BinomialExtensionField::ONE;
        }
        let tampered_cert_bytes = postcard::to_allocvec(&cert)
            .ok()
            .unwrap_or_else(|| panic!("re-encode tampered cert failed"));
        let tampered_jam = rebuild_artifact_with_cert_bytes(HARDENED_MOE_JAM, &tampered_cert_bytes);
        assert_eq!(
            verify_ai_pow_artifact_jam(
                hardened,
                &tampered_jam,
                HARDENED_COMMIT,
                &AI_POW_MAX_CONSENSUS_TARGET
            ),
            Err(VerifyError::StarkVerificationFailed)
        );
    }

    #[test]
    fn l0_program_commitment_kat_pinned_for_hardened_fixture() {
        let hardened = epoch_for_height(169_999).rules;
        let artifact = decode_ai_pow_artifact_jam(HARDENED_MOE_JAM, hardened.setup)
            .ok()
            .unwrap_or_else(|| panic!("fixture decode failed"));
        let stmt = verify_statement_and_metadata(
            &artifact,
            hardened,
            HARDENED_COMMIT,
            &AI_POW_MAX_CONSENSUS_TARGET,
        )
        .ok()
        .unwrap_or_else(|| panic!("statement check failed"));
        let comm = canonical_l0_program_commitment(&stmt, hardened.setup)
            .ok()
            .unwrap_or_else(|| panic!("l0 commitment failed"));
        let limbs: [u64; 5] = core::array::from_fn(|i| comm[i].as_canonical_u64());
        // Independently verified by the frozen Hardened L2 STARK certificate above (any 1-bit L0 drift breaks L2 STARK).
        assert_eq!(
            limbs,
            [
                13_124_527_343_423_753_081,
                14_869_822_866_154_600_402,
                13_932_343_275_788_539_327,
                8_722_369_107_636_512_540,
                9_572_783_001_608_316_018,
            ]
        );
    }
}
