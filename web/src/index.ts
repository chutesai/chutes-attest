// chutes-attest-web: verify a Chutes inference instance's TEE evidence in the browser, as
// chutes-attest's inference-evidence profile (chutes_attest/inference_evidence) does.

export {
  verifyInstance,
  createVerifierCache,
  answerFor,
  API_VERSION,
  DEFAULT_TIMEOUT_MS,
  type InstanceEvidence,
  type InstanceResult,
  type VerifyOptions,
  type VerifierCache,
  type Level,
  type CheckOutcome,
} from "./verify.js";
export {
  verifyInferenceInstance,
  verdictRecord,
  verdictAttestedWorkload,
  nvidiaMayBeAsked,
  offlineQuoteVerifier,
  CHECKS,
  CHECK_NAMES,
  CODES,
  PROFILE,
  type Code,
  type CheckId,
  type Check,
  type InferenceVerdict,
  type VerifyInferenceArgs,
} from "./checks.js";
export { loadDcap, dcapLoaded, DCAP_WASM_SHA256 } from "./dcap/dcap.js";
export type { Fetcher, FetchInit, FetchResponse } from "./fetcher.js";
export { keyBinding, InferenceEvidenceError } from "./common.js";
export { parseEvidence, type Evidence } from "./evidence.js";
export { parseChuteEvidence, chuteEntry, chuteEntryStatus, type ChuteEvidence } from "./chuteEvidence.js";
export { parseMeasurements, parseImageDigests, type MeasurementList, type ImageDigests } from "./measurements.js";
export { gpuRequest, parseGpuKeys, NRAS_ATTEST_URL, NRAS_JWKS_URL, POLICY_SHA256, type GpuAnswer, type GpuKeys, type GpuVerdict } from "./nras/nras.js";
export { INTEL_SGX_ROOT_CA_SHA256 } from "./tdx/verify.js";
export { INTEL_PCS_URL } from "./tdx/collateral.js";
export {
  parseVmListing,
  readVmAttest,
  vmReportData,
  verifyVmEndpointInstance,
  VmEndpointError,
  VM_ENDPOINT_CODES,
  VM_ENDPOINT_ROWS,
  VM_ATTEST_TAG,
  type VmListing,
  type VmEndpointInput,
  type VmEndpointOptions,
  type VmEndpointResult,
  type VmEndpointRow,
  type VmEndpointCode,
  type VmRegisters,
} from "./vmEndpoint.js";
