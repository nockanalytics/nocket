#![no_std]

//! Thin `wasm-bindgen` browser vane over `nocket-core` (`TC-01`, `TC-02`, `TC-03`, `TC-09`).
//!
//! Zero `fetch`, zero OPFS, zero DOM/Worker I/O, and zero hand-written `unsafe`: all business
//! logic lives in `#[forbid(unsafe_code)] mod vane;`.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use wasm_bindgen::prelude::*;

#[forbid(unsafe_code)]
mod vane;

pub use vane::{
    kernel_limits_json as vane_kernel_limits_json, NocketVane, VaneError, VanePackPlan,
};

/// Export authoritative kernel limits, `NKS1` magic, default policy, and closed error-code
/// catalogs as canonical JSON so browser vanes never maintain shadow copies.
#[wasm_bindgen(js_name = kernelLimitsJson)]
pub fn kernel_limits_json() -> String {
    vane::kernel_limits_json()
}

/// Continuity-checked `NPK1` pack handle for slicing canonical 1-block packs across workers.
#[wasm_bindgen]
pub struct NocketPackPlan {
    inner: VanePackPlan,
}

#[wasm_bindgen]
impl NocketPackPlan {
    #[wasm_bindgen(js_name = manifestJson)]
    pub fn manifest_json(&self) -> String {
        self.inner.manifest_json()
    }

    #[wasm_bindgen(js_name = entryPack)]
    pub fn entry_pack(&self, index: u32) -> Result<Vec<u8>, JsValue> {
        self.inner
            .entry_pack(index)
            .map_err(|err| JsValue::from_str(&err))
    }
}

/// Stateful browser verifier handle wrapping `nocket_core::reducer::KernelState`.
#[wasm_bindgen]
pub struct NocketWasm {
    inner: NocketVane,
}

#[wasm_bindgen]
impl NocketWasm {
    #[wasm_bindgen(constructor)]
    pub fn new(required_k: u16, upstream_count: u16) -> Result<Self, JsValue> {
        NocketVane::new(required_k, upstream_count)
            .map(|inner| Self { inner })
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = loadNks1)]
    pub fn load_nks1(bytes: &[u8]) -> Result<Self, JsValue> {
        NocketVane::load_nks1(bytes)
            .map(|inner| Self { inner })
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = saveNks1)]
    pub fn save_nks1(&self) -> Result<Vec<u8>, JsValue> {
        self.inner
            .save_nks1()
            .map_err(|err| JsValue::from_str(&err.to_json()))
    }

    #[wasm_bindgen(js_name = planPack)]
    pub fn plan_pack(&self, request_id: u32, bytes: Vec<u8>) -> Result<NocketPackPlan, JsValue> {
        self.inner
            .plan_pack(request_id, bytes)
            .map(|inner| NocketPackPlan { inner })
            .map_err(|err| JsValue::from_str(&err))
    }

    #[wasm_bindgen(js_name = pokeProofPack)]
    pub fn poke_proof_pack(&mut self, request_id: u32, bytes: Vec<u8>) -> String {
        self.inner.poke_proof_pack(request_id, bytes)
    }

    #[wasm_bindgen(js_name = verifiedTipJson)]
    pub fn verified_tip_json(&self) -> Option<String> {
        self.inner.verified_tip_json()
    }

    #[wasm_bindgen(js_name = verifiedHeaderCount)]
    pub fn verified_header_count(&self) -> u32 {
        self.inner.verified_header_count()
    }
}
