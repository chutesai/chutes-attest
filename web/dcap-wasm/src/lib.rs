//! dcap-qvl 0.5.3 for the browser, behind a plain C ABI with no imports.
//!
//! Every entry point reads its inputs from memory the caller allocated with `dcap_alloc`, writes
//! one JSON document to an output buffer and returns its length; `dcap_output_ptr` names the
//! buffer, which the next call overwrites. The documents carry what chutes-attest's Python
//! verifier reads from dcap-qvl's Python binding (`chutes_attest/tdx_verify.py`):
//!
//! - `dcap_collateral`: `QuoteCollateralV3.from_json` and its fields, as serde re-serializes them
//!   (the binding's `to_json`);
//! - `dcap_verify`: `verify_with_root_ca(raw, collateral, root_ca_der, now_secs)`, the verified
//!   report as the binding's `VerifiedReport.to_json`, or the binding's error text
//!   (`Verification failed: {error:?}`);
//! - `dcap_parse_quote`: `Quote.parse(raw)`, the TD report fields and `pck_extension()` the
//!   module-identity fallback reads;
//! - `dcap_parse_pck_extension_from_pem`: `parse_pck_extension_from_pem(pem)`.
//!
//! The verification itself is dcap-qvl's `QuoteVerifier::new(root).verify` with its
//! `DefaultConfig` (the `ring` backend), the call the Python binding makes, unchanged.

use std::cell::RefCell;

use dcap_qvl::{
    intel,
    quote::{Quote, Report},
    verify::QuoteVerifier,
    QuoteCollateralV3,
};
use serde_json::{json, Value};

// Verification uses no randomness; any request for it fails (Cargo.toml, getrandom).
fn no_randomness(_: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}
getrandom::register_custom_getrandom!(no_randomness);

/// The dcap-qvl release this module is built from (Cargo.toml pins it exactly).
const DCAP_QVL_VERSION: &str = "0.5.3";

thread_local! {
    static OUTPUT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

fn emit(value: Value) -> usize {
    let bytes = serde_json::to_vec(&value).unwrap_or_else(|_| b"{\"ok\":false}".to_vec());
    OUTPUT.with(|cell| {
        let mut out = cell.borrow_mut();
        *out = bytes;
        out.len()
    })
}

/// # Safety
/// `ptr` and `len` name memory from `dcap_alloc` that the caller filled.
unsafe fn input<'a>(ptr: *const u8, len: usize) -> &'a [u8] {
    if len == 0 {
        return &[];
    }
    core::slice::from_raw_parts(ptr, len)
}

#[no_mangle]
pub extern "C" fn dcap_alloc(len: usize) -> *mut u8 {
    let mut buffer = Vec::<u8>::with_capacity(len.max(1));
    let ptr = buffer.as_mut_ptr();
    core::mem::forget(buffer);
    ptr
}

/// # Safety
/// `ptr` and `len` are a pair `dcap_alloc` returned and that was not freed before.
#[no_mangle]
pub unsafe extern "C" fn dcap_free(ptr: *mut u8, len: usize) {
    drop(Vec::from_raw_parts(ptr, 0, len.max(1)));
}

#[no_mangle]
pub extern "C" fn dcap_output_ptr() -> *const u8 {
    OUTPUT.with(|cell| cell.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn dcap_version() -> usize {
    emit(json!({"ok": true, "version": DCAP_QVL_VERSION}))
}

fn collateral_from(bytes: &[u8]) -> Result<QuoteCollateralV3, String> {
    let text = core::str::from_utf8(bytes).map_err(|e| format!("Failed to parse JSON: {e}"))?;
    serde_json::from_str::<QuoteCollateralV3>(text).map_err(|e| format!("Failed to parse JSON: {e}"))
}

/// `QuoteCollateralV3.from_json(text)` and the parsed fields.
///
/// # Safety
/// See `input`.
#[no_mangle]
pub unsafe extern "C" fn dcap_collateral(ptr: *const u8, len: usize) -> usize {
    match collateral_from(input(ptr, len)) {
        Ok(collateral) => match serde_json::to_value(&collateral) {
            Ok(value) => emit(json!({"ok": true, "collateral": value})),
            Err(e) => emit(json!({"ok": false, "error": format!("Failed to serialize to JSON: {e}")})),
        },
        Err(error) => emit(json!({"ok": false, "error": error})),
    }
}

/// `verify_with_root_ca(raw, QuoteCollateralV3.from_json(collateral), root_ca_der, now_secs)`.
///
/// # Safety
/// See `input`.
#[no_mangle]
pub unsafe extern "C" fn dcap_verify(
    quote_ptr: *const u8,
    quote_len: usize,
    collateral_ptr: *const u8,
    collateral_len: usize,
    root_ptr: *const u8,
    root_len: usize,
    now_secs: u64,
) -> usize {
    let collateral = match collateral_from(input(collateral_ptr, collateral_len)) {
        Ok(collateral) => collateral,
        Err(error) => return emit(json!({"ok": false, "stage": "collateral", "error": error})),
    };
    let verifier = QuoteVerifier::new(input(root_ptr, root_len).to_vec());
    match verifier.verify(input(quote_ptr, quote_len), &collateral, now_secs) {
        Ok(report) => match serde_json::to_value(&report) {
            Ok(value) => emit(json!({"ok": true, "report": value})),
            Err(e) => emit(json!({
                "ok": false,
                "stage": "report",
                "error": format!("Failed to serialize to JSON: {e}"),
            })),
        },
        Err(error) => emit(json!({
            "ok": false,
            "stage": "verify",
            "error": format!("Verification failed: {error:?}"),
        })),
    }
}

fn pck_extension_value(extension: &intel::PckExtension) -> Value {
    json!({
        "cpu_svn": hex::encode(extension.cpu_svn),
        "pce_svn": extension.pce_svn,
        "fmspc": hex::encode(extension.fmspc),
    })
}

/// `Quote.parse(raw)`: whether it is TDX, its TD report fields (a TD 1.5 report's base TD 1.0
/// fields, as the binding flattens them) and `pck_extension()` (None when the quote's PCK leaf
/// cannot be read).
///
/// # Safety
/// See `input`.
#[no_mangle]
pub unsafe extern "C" fn dcap_parse_quote(ptr: *const u8, len: usize) -> usize {
    let quote = match Quote::parse(input(ptr, len)) {
        Ok(quote) => quote,
        Err(e) => return emit(json!({"ok": false, "error": format!("Failed to parse quote: {e}")})),
    };
    let report = match &quote.report {
        Report::TD10(_) | Report::TD15(_) => quote.report.as_td10().map(|td| {
            json!({
                "tee_tcb_svn": hex::encode(td.tee_tcb_svn),
                "mr_signer_seam": hex::encode(td.mr_signer_seam),
                "seam_attributes": hex::encode(td.seam_attributes),
                "td_attributes": hex::encode(td.td_attributes),
                "mr_td": hex::encode(td.mr_td),
                "rt_mr0": hex::encode(td.rt_mr0),
                "rt_mr1": hex::encode(td.rt_mr1),
                "rt_mr2": hex::encode(td.rt_mr2),
                "rt_mr3": hex::encode(td.rt_mr3),
                "report_data": hex::encode(td.report_data),
            })
        }),
        Report::SgxEnclave(_) => None,
    };
    let pck = intel::extract_cert_chain(&quote)
        .ok()
        .and_then(|certs| certs.first().cloned())
        .and_then(|leaf| intel::parse_pck_extension(&leaf).ok())
        .map(|extension| pck_extension_value(&extension));
    emit(json!({
        "ok": true,
        "is_tdx": !quote.header.is_sgx(),
        "report": report,
        "pck_extension": pck,
    }))
}

/// `parse_pck_extension_from_pem(pem)`.
///
/// # Safety
/// See `input`.
#[no_mangle]
pub unsafe extern "C" fn dcap_parse_pck_extension_from_pem(ptr: *const u8, len: usize) -> usize {
    match intel::parse_pck_extension_from_pem(input(ptr, len)) {
        Ok(extension) => emit(json!({"ok": true, "pck_extension": pck_extension_value(&extension)})),
        Err(e) => emit(json!({"ok": false, "error": format!("Failed to parse PCK extension: {e}")})),
    }
}

// ------------------------------------------------------------------------------- collateral
//
// dcap-qvl's `CollateralClient::fetch` (src/collateral.rs) split at its HTTP requests, which the
// TypeScript package makes through its caller's fetcher: `dcap_collateral_plan` is the part before
// the requests (the PCK chain, FMSPC and CA type), `dcap_collateral_assemble` the part after them
// (header decoding, the TCB Info and QE Identity texts, signatures and CRLs into a
// `QuoteCollateralV3`). The root CRL's address (dcap-qvl's `extract_crl_url`) is read in
// TypeScript (src/tdx/collateral.ts).

fn plan(raw: &[u8]) -> Result<Value, String> {
    use dcap_qvl::quote::Quote;
    let mut input = raw;
    let parsed = <Quote as scale::Decode>::decode(&mut input).map_err(|e| format!("Failed to parse quote: {e}"))?;
    let pck_chain = match parsed.inner_cert_type() {
        5 => String::from_utf8_lossy(parsed.inner_cert_data()).to_string(),
        other => {
            return Err(format!(
                "Failed to get PCK certificate chain: certification data type {other} needs the PCK \
                 certificate fetched by encrypted PPID, which this package does not do"
            ))
        }
    };
    let blocks = pem::parse_many(pck_chain.as_bytes())
        .map_err(|e| format!("Failed to extract certificates from PEM chain: {e}"))?;
    let leaf = blocks.first().ok_or_else(|| "Empty certificate chain".to_string())?;
    let extension = intel::parse_pck_extension(leaf.contents()).map_err(|e| format!("{e:?}"))?;
    let ca = intel::pck_ca(leaf.contents()).map_err(|e| format!("{e:?}"))?;
    Ok(json!({
        "ok": true,
        "pck_certificate_chain": pck_chain,
        "fmspc": hex::encode_upper(extension.fmspc),
        "ca": ca.as_id_str(),
        "is_sgx": parsed.header.is_sgx(),
    }))
}

/// The PCK chain, FMSPC (upper-case hex) and CA type a quote's collateral is fetched for.
///
/// # Safety
/// See `input`.
#[no_mangle]
pub unsafe extern "C" fn dcap_collateral_plan(ptr: *const u8, len: usize) -> usize {
    match plan(input(ptr, len)) {
        Ok(value) => emit(value),
        Err(error) => emit(json!({"ok": false, "error": error})),
    }
}

fn header(value: &str, name: &str) -> Result<String, String> {
    urlencoding::decode(value).map(|v| v.into_owned()).map_err(|e| format!("Header {name}: {e}"))
}

#[derive(serde::Deserialize)]
struct Fetched {
    pck_crl_issuer_chain: String,
    pck_crl: String,
    tcb_info_issuer_chain: String,
    tcb_body: String,
    qe_identity_issuer_chain: String,
    qe_body: String,
    /// The root CA CRL as fetched: DER from its distribution point, or a PCCS's hex text.
    root_ca_crl: String,
    root_ca_crl_is_hex_text: bool,
    pck_certificate_chain: String,
}

#[derive(serde::Deserialize)]
struct TcbInfoResponse {
    #[serde(rename = "tcbInfo")]
    tcb_info: Value,
    signature: String,
}

#[derive(serde::Deserialize)]
struct QeIdentityResponse {
    #[serde(rename = "enclaveIdentity")]
    enclave_identity: Value,
    signature: String,
}

fn bytes_of(hex_text: &str) -> Result<Vec<u8>, String> {
    hex::decode(hex_text).map_err(|e| e.to_string())
}

fn assemble(text: &str) -> Result<Value, String> {
    let fetched: Fetched = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let pck_crl_issuer_chain = header(&fetched.pck_crl_issuer_chain, "SGX-PCK-CRL-Issuer-Chain")?;
    let tcb_info_issuer_chain = header(&fetched.tcb_info_issuer_chain, "TCB-Info-Issuer-Chain")?;
    let qe_identity_issuer_chain = header(&fetched.qe_identity_issuer_chain, "SGX-Enclave-Identity-Issuer-Chain")?;
    let raw_tcb_info = String::from_utf8(bytes_of(&fetched.tcb_body)?)
        .map_err(|_| "TCB Info response body is not valid UTF-8".to_string())?;
    let raw_qe_identity = String::from_utf8(bytes_of(&fetched.qe_body)?)
        .map_err(|_| "QE Identity response body is not valid UTF-8".to_string())?;
    let mut root_ca_crl = bytes_of(&fetched.root_ca_crl)?;
    if fetched.root_ca_crl_is_hex_text {
        let text = core::str::from_utf8(&root_ca_crl)
            .map_err(|_| "Failed to convert hex-encoded CRL to string".to_string())?;
        root_ca_crl = hex::decode(text).map_err(|_| "Failed to decode hex-encoded root CA CRL".to_string())?;
    }
    let tcb: TcbInfoResponse =
        serde_json::from_str(&raw_tcb_info).map_err(|_| "TCB Info should be valid JSON".to_string())?;
    let tcb_info_signature =
        hex::decode(&tcb.signature).map_err(|_| "TCB Info signature must be valid hex".to_string())?;
    let qe: QeIdentityResponse =
        serde_json::from_str(&raw_qe_identity).map_err(|_| "QE Identity should be valid JSON".to_string())?;
    let qe_identity_signature =
        hex::decode(&qe.signature).map_err(|_| "QE Identity signature must be valid hex".to_string())?;
    let collateral = QuoteCollateralV3 {
        pck_crl_issuer_chain,
        root_ca_crl,
        pck_crl: bytes_of(&fetched.pck_crl)?,
        tcb_info_issuer_chain,
        tcb_info: tcb.tcb_info.to_string(),
        tcb_info_signature,
        qe_identity_issuer_chain,
        qe_identity: qe.enclave_identity.to_string(),
        qe_identity_signature,
        pck_certificate_chain: Some(fetched.pck_certificate_chain),
    };
    let text = serde_json::to_string(&collateral).map_err(|e| e.to_string())?;
    Ok(json!({"ok": true, "collateral_json": text}))
}

/// The fetched pieces (`Fetched`, JSON; bodies and CRLs as hex) into a `QuoteCollateralV3`, as
/// dcap-qvl assembles them, returned as its JSON text.
///
/// # Safety
/// See `input`.
#[no_mangle]
pub unsafe extern "C" fn dcap_collateral_assemble(ptr: *const u8, len: usize) -> usize {
    let result = core::str::from_utf8(input(ptr, len)).map_err(|e| e.to_string()).and_then(assemble);
    match result {
        Ok(value) => emit(value),
        Err(error) => emit(json!({"ok": false, "error": error})),
    }
}
