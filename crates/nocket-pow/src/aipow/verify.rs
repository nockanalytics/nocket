//! Layer-2 compact batch-STARK cryptographic verification (`BatchStarkProver` + `HardenedTip5Air`
//! + `recompose_table::<2>(true)`).

use alloc::boxed::Box;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_batch_stark::{StarkGenericConfig, Val as StarkVal};
use p3_circuit::ops::{NpoTypeId, Tip5Config};
use p3_circuit::tables::Traces;
use p3_circuit_prover::config::{
    goldilocks_blake3_with_fri_shape, GoldilocksBlake3Config, StarkField,
};
use p3_circuit_prover::{
    BatchAir, BatchStarkProver, BatchTableInstance, ConstraintProfile, DynamicAirEntry,
    GoldilocksBlake3PathPrunedCompactVerifierContext, NonPrimitiveTableEntry, TablePacking,
    TableProver, Tip5Prover,
};
use p3_field::extension::BinomialExtensionField;
use p3_field::{Algebra, BasedVectorSpace, Field, PrimeCharacteristicRing};
use p3_lookup::InteractionBuilder;
use p3_matrix::dense::RowMajorMatrix;
use p3_tip5_circuit_air::{Tip5CircuitAir, TIP5_CIRCUIT_PREP_WIDTH};
use p3_uni_stark::{SymbolicExpression, SymbolicExpressionExt};

use crate::aipow::artifact::{
    CompactRecursiveCertificate, CompositePublicInputs, NUM_PUBLIC_VALUES,
};
use crate::aipow::setup::{
    compact_batch_l2_fri_shape, compact_batch_l2_table_packing, tip5_5round_zero_padded_sponge,
    DecodedVerifierContext, Val,
};
use crate::epoch::SetupTier;
use crate::error::VerifyError;
use crate::tip5::DIGEST_LENGTH;

type Challenge = BinomialExtensionField<Val, 2>;

#[derive(Clone)]
struct HardenedTip5Air<F, const D: usize>(Tip5CircuitAir<F, D>);

impl<F: Field, const D: usize> BaseAir<F> for HardenedTip5Air<F, D> {
    fn width(&self) -> usize {
        self.0.width()
    }
    fn preprocessed_width(&self) -> usize {
        self.0.preprocessed_width()
    }
    fn preprocessed_trace(&self) -> Option<RowMajorMatrix<F>> {
        self.0.preprocessed_trace()
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        self.0.main_next_row_columns()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        None
    }
}

impl<AB, const D: usize> Air<AB> for HardenedTip5Air<AB::F, D>
where
    AB: AirBuilder + InteractionBuilder,
    AB::F: Field,
{
    fn eval(&self, builder: &mut AB) {
        self.0.eval(builder);
        let main = builder.main();
        let prep = builder.preprocessed();
        let row = main.current_slice();
        let fixed = prep.current_slice();
        let kind: AB::Expr = fixed[3].into();
        let merkle: AB::Expr = fixed[TIP5_CIRCUIT_PREP_WIDTH - 2].into();
        let direction: AB::Expr = row[self.width() - 1].into();
        builder.assert_zero(kind * (AB::Expr::ONE - merkle) * direction);
    }
}

impl<SC, const D: usize> BatchAir<SC> for HardenedTip5Air<StarkVal<SC>, D>
where
    SC: StarkGenericConfig + Send + Sync,
    StarkVal<SC>: StarkField,
    SymbolicExpressionExt<StarkVal<SC>, SC::Challenge>:
        Algebra<SymbolicExpression<StarkVal<SC>>> + Algebra<SC::Challenge>,
{
}

fn hardened_entry<SC>(
    prep: Vec<StarkVal<SC>>,
    min_height: usize,
    d: u32,
) -> Option<DynamicAirEntry<SC>>
where
    SC: StarkGenericConfig + 'static + Send + Sync,
    StarkVal<SC>: StarkField,
    SymbolicExpressionExt<StarkVal<SC>, SC::Challenge>:
        Algebra<SymbolicExpression<StarkVal<SC>>> + Algebra<SC::Challenge>,
{
    match d {
        1 => Some(DynamicAirEntry::new(Box::new(HardenedTip5Air(
            Tip5CircuitAir::<StarkVal<SC>, 1>::new_with_preprocessed(prep, min_height),
        )))),
        2 => Some(DynamicAirEntry::new(Box::new(HardenedTip5Air(
            Tip5CircuitAir::<StarkVal<SC>, 2>::new_with_preprocessed(prep, min_height),
        )))),
        _ => None,
    }
}

struct HardenedTip5Prover(Tip5Prover);

macro_rules! delegate_instance {
    ($name:ident, $field:ty, $d:expr) => {
        fn $name(
            &self,
            config: &SC,
            packing: &TablePacking,
            traces: &Traces<$field>,
        ) -> Option<BatchTableInstance<SC>> {
            let mut instance = self.0.$name(config, packing, traces)?;
            let prep = instance.air.preprocessed_trace()?.values;
            instance.air = hardened_entry::<SC>(prep, packing.min_trace_height(), $d)?;
            Some(instance)
        }
    };
}

impl<SC> TableProver<SC> for HardenedTip5Prover
where
    SC: StarkGenericConfig + 'static + Send + Sync,
    StarkVal<SC>: StarkField,
    SymbolicExpressionExt<StarkVal<SC>, SC::Challenge>:
        Algebra<SymbolicExpression<StarkVal<SC>>> + Algebra<SC::Challenge>,
{
    fn op_type(&self) -> NpoTypeId {
        NpoTypeId::tip5_perm(Tip5Config::GOLDILOCKS_W16)
    }

    fn plan_table_entry(
        &self,
        logical_ops: usize,
        packing: &TablePacking,
    ) -> Result<NonPrimitiveTableEntry<SC>, String> {
        <Tip5Prover as TableProver<SC>>::plan_table_entry(&self.0, logical_ops, packing)
    }

    delegate_instance!(batch_instance_d1, StarkVal<SC>, 1);
    delegate_instance!(
        batch_instance_d2,
        BinomialExtensionField<StarkVal<SC>, 2>,
        2
    );
    delegate_instance!(
        batch_instance_d4,
        BinomialExtensionField<StarkVal<SC>, 4>,
        4
    );
    delegate_instance!(
        batch_instance_d6,
        BinomialExtensionField<StarkVal<SC>, 6>,
        6
    );
    delegate_instance!(
        batch_instance_d8,
        BinomialExtensionField<StarkVal<SC>, 8>,
        8
    );

    fn batch_air_from_table_entry(
        &self,
        _config: &SC,
        _degree: usize,
        d: u32,
        _table: &NonPrimitiveTableEntry<SC>,
    ) -> Result<DynamicAirEntry<SC>, String> {
        hardened_entry::<SC>(Vec::new(), 1, d)
            .ok_or_else(|| format!("unsupported Tip5 dimension {d}"))
    }

    fn air_with_committed_preprocessed(
        &self,
        prep: Vec<StarkVal<SC>>,
        min_height: usize,
        _lanes: usize,
        d: u32,
    ) -> Option<DynamicAirEntry<SC>> {
        hardened_entry::<SC>(prep, min_height, d)
    }
}

fn register_tip5_for_tier(prover: &mut BatchStarkProver<GoldilocksBlake3Config>, tier: SetupTier) {
    let inner = Tip5Prover::new(Tip5Config::GOLDILOCKS_W16, ConstraintProfile::Standard);
    let table_prover: Box<dyn TableProver<GoldilocksBlake3Config>> = match tier {
        SetupTier::Legacy => Box::new(inner),
        SetupTier::Hardened => Box::new(HardenedTip5Prover(inner)),
    };
    prover.register_table_prover(table_prover);
}

fn l2_stark_config() -> GoldilocksBlake3Config {
    let shape = compact_batch_l2_fri_shape();
    goldilocks_blake3_with_fri_shape(
        shape.log_blowup,
        shape.num_queries,
        shape.log_final_poly_len,
        shape.max_log_arity,
        shape.cap_height,
    )
}

fn lift_base_to_ext2(values: &[Val]) -> Vec<Val> {
    let dim = <Challenge as BasedVectorSpace<Val>>::DIMENSION;
    let mut out = Vec::with_capacity(values.len() * dim);
    for &v in values {
        let lifted = Challenge::from(v);
        out.extend_from_slice(
            <Challenge as BasedVectorSpace<Val>>::as_basis_coefficients_slice(&lifted),
        );
    }
    out
}

/// Verify the Layer-2 compact batch-STARK recursive certificate against the validated embedded
/// `ctx-v4` context, statement public inputs, and witness-free Layer-0 program commitment.
pub(crate) fn verify_compact_l2_certificate(
    context: &DecodedVerifierContext,
    cert: CompactRecursiveCertificate,
    public_inputs: &CompositePublicInputs,
    l0_program_commitment: &[Val; DIGEST_LENGTH],
) -> Result<(), VerifyError> {
    let expected_digest = context.validate_setup_binding()?;
    if cert.verifier_key_digest != expected_digest {
        return Err(VerifyError::StatementBindingMismatch(
            "certificate verifier_key_digest does not match setup context",
        ));
    }

    let public_values = public_inputs.to_vec();
    if public_values.len() != NUM_PUBLIC_VALUES {
        return Err(VerifyError::StatementBindingMismatch(
            "unexpected CompositePublicInputs length",
        ));
    }

    let mut preimage = Vec::with_capacity(NUM_PUBLIC_VALUES + DIGEST_LENGTH);
    preimage.extend_from_slice(&public_values);
    preimage.extend_from_slice(l0_program_commitment);
    let digest = tip5_5round_zero_padded_sponge(&preimage);

    // L1 D=2 lift (5 -> 10 Vals), then L2 D=2 lift (10 -> 20 Vals).
    let l1_public = lift_base_to_ext2(&digest);
    let l2_public = lift_base_to_ext2(&l1_public);

    let compact_context = GoldilocksBlake3PathPrunedCompactVerifierContext::new(
        &context.metadata,
        &context.circuit_prover_data,
        context.fri_shape,
        &l2_public,
    );
    let expected_packing = compact_batch_l2_table_packing(context.metadata.public_binding_lanes);
    let mut verifier =
        BatchStarkProver::new(l2_stark_config()).with_table_packing(expected_packing);
    register_tip5_for_tier(&mut verifier, context.setup_tier());
    verifier.register_recompose_table::<2>(true);

    verifier
        .verify_goldilocks_blake3_path_pruned_preprocessed_compact_body_with_context(
            cert.l2_compact_body,
            compact_context,
        )
        .map_err(|_| VerifyError::StarkVerificationFailed)
}
