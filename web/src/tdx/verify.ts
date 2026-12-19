// Intel TDX quote verification over supplied DCAP collateral: dcap-qvl 0.5.3 (WebAssembly) plus
// the TDX policy, as chutes_attest.offline.verify_tdx_quote_offline runs it
// (chutes_attest/tdx_verify.py ``_verify_with_collateral``, ``_decide``, ``_fallback_report``,
// ``check_collateral_signers``).

import { b64decodeValidate, b64encode } from "../b64.js";
import { equal, fromHex } from "../bytes.js";
import {
  DcapNotLoaded,
  DcapTrap,
  dcapCollateral,
  dcapParsePckExtensionFromPem,
  dcapParseQuote,
  dcapVerify,
  dcapVersion,
} from "../dcap/dcap.js";
import { dumps, get, isObject, JsonObject, obj, parse, type JsonValue } from "../json.js";
import { sha256Hex } from "../sha256.js";
import { CertificateError, InvalidSignature, nameValues, OID, parseCertificate, verifyDirectlyIssuedBy } from "../x509.js";
import {
  allPassed,
  checkCollateralFreshness,
  DCAP_QVL_AUDITED_VERSION,
  evaluateTdxVerdict,
  failedChecks,
  isAuditedPlatformTcbError,
  isoInstant,
  resolveTcbViaModuleIdentity,
  TdxPolicyError,
  type PolicyCheck,
} from "./policy.js";

/** Intel SGX Root CA (chutes_attest/intel_root.py), DER, sha256 44a0196b...74d3. */
export const INTEL_SGX_ROOT_CA_DER = b64decodeValidate(
  "MIICjzCCAjSgAwIBAgIUImUM1lqdNInzg7SVUr9QGzknBqwwCgYIKoZIzj0EAwIwaDEaMBgGA1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENv" +
    "cnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYTAlVTMB4XDTE4MDUyMTEwNDUxMFoXDTQ5MTIzMTIzNTk1OVowaDEaMBgG" +
    "A1UEAwwRSW50ZWwgU0dYIFJvb3QgQ0ExGjAYBgNVBAoMEUludGVsIENvcnBvcmF0aW9uMRQwEgYDVQQHDAtTYW50YSBDbGFyYTELMAkGA1UECAwCQ0ExCzAJBgNVBAYT" +
    "AlVTMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEC6nEwMDIYZOj/iPWsCzaEKi71OiOSLRFhWGjbnBVJfVnkY4u3IjkDYYL0MxO4mqsyYjlBalTVYxFP2sJBK5zlKOB" +
    "uzCBuDAfBgNVHSMEGDAWgBQiZQzWWp00ifODtJVSv1AbOScGrDBSBgNVHR8ESzBJMEegRaBDhkFodHRwczovL2NlcnRpZmljYXRlcy50cnVzdGVkc2VydmljZXMuaW50" +
    "ZWwuY29tL0ludGVsU0dYUm9vdENBLmRlcjAdBgNVHQ4EFgQUImUM1lqdNInzg7SVUr9QGzknBqwwDgYDVR0PAQH/BAQDAgEGMBIGA1UdEwEB/wQIMAYBAf8CAQEwCgYI" +
    "KoZIzj0EAwIDSQAwRgIhAOW/5QkR+S9CiSDcNoowLuPRLsWGf/Yi7GSX94BgwTwgAiEA4J0lrHoMs+Xo5o/sX6O9QWxHRAvZUGOdRQ7cvqRXaqI=",
);
export const INTEL_SGX_ROOT_CA_SHA256 = "44a0196b2b99f889b8e149e95b807a350e7424964399e885a7cbb8ccfab674d3";
if (sha256Hex(INTEL_SGX_ROOT_CA_DER) !== INTEL_SGX_ROOT_CA_SHA256) throw new Error("the pinned Intel SGX Root CA is corrupt");

const TCB_SIGNING_COMMON_NAME = "Intel SGX TCB Signing";
const SIGNER_CHAIN_PEM =
  /^[ \t\n\r\f\v]*-----BEGIN CERTIFICATE-----([A-Za-z0-9+/= \t\n\r\f\v]+)-----END CERTIFICATE-----[ \t\n\r\f\v]*-----BEGIN CERTIFICATE-----([A-Za-z0-9+/= \t\n\r\f\v]+)-----END CERTIFICATE-----[ \t\n\r\f\v]*$/;

/** No verdict: the verifier's inputs (module, collateral) cannot decide. */
export class VerifierUnavailable extends Error {}
/** Intel DCAP verification refused the quote. */
export class TdxQuoteRejected extends Error {}

export interface TdxVerdict {
  verified: JsonObject;
  checks: PolicyCheck[];
  freshness: PolicyCheck[];
  fallback: boolean;
  status: string;
  td10: JsonObject;
  passed: boolean;
}

function signerChainDer(chain: JsonValue | undefined): [Uint8Array, Uint8Array] {
  const match = typeof chain === "string" ? SIGNER_CHAIN_PEM.exec(chain) : null;
  if (match === null) throw new CertificateError("it is not exactly two PEM certificates");
  return [match[1]!, match[2]!].map((block) => {
    const body = block.replace(/[ \t\n\r\f\v]/g, "");
    const der = b64decodeValidate(body);
    if (b64encode(der) !== body) throw new CertificateError("a certificate is not canonical base64");
    return der;
  }) as [Uint8Array, Uint8Array];
}

/** ``check_collateral_signers``: TCB Info and QE Identity signed by Intel's TCB Signing
 * certificate, issued directly by the pinned root, both valid at ``nowSecs``. */
export async function checkCollateralSigners(collateral: JsonObject, nowSecs: number): Promise<void> {
  const root = parseCertificate(INTEL_SGX_ROOT_CA_DER);
  for (const [document, attribute] of [
    ["TCB Info", "tcb_info_issuer_chain"],
    ["QE Identity", "qe_identity_issuer_chain"],
  ] as const) {
    try {
      const [leafDer, rootDer] = signerChainDer(collateral.get(attribute));
      if (!equal(rootDer, INTEL_SGX_ROOT_CA_DER)) throw new CertificateError("it does not end in the pinned Intel SGX Root CA");
      const leaf = parseCertificate(leafDer);
      const names = nameValues(leaf.subject, OID.commonName);
      if (names.length !== 1 || names[0] !== TCB_SIGNING_COMMON_NAME) {
        throw new CertificateError(`its signer is ${JSON.stringify(names)}, not '${TCB_SIGNING_COMMON_NAME}'`);
      }
      try {
        await verifyDirectlyIssuedBy(leaf, root);
      } catch (error) {
        if (error instanceof InvalidSignature) throw new CertificateError("its signer's signature does not verify under the pinned root");
        throw error;
      }
      const valid = (c: { notBefore: number; notAfter: number }) => c.notBefore <= nowSecs && nowSecs <= c.notAfter;
      if (!valid(leaf) || !valid(root)) throw new CertificateError("a certificate of it is not valid at the judged time");
    } catch (error) {
      throw new TdxQuoteRejected(
        `the TDX collateral's ${document} is not signed by Intel's TCB Signing certificate under the pinned Intel SGX Root CA: ${(error as Error).message}`,
      );
    }
  }
}

function bytesOfHex(value: JsonValue | undefined): Uint8Array {
  if (typeof value !== "string") throw new TdxQuoteRejected("the verified quote's report is malformed");
  return fromHex(value);
}

/** ``_fallback_report``: the verified report with Intel's TCB verdict by module identity. */
async function fallbackReport(raw: Uint8Array, collateral: JsonObject, original: string): Promise<JsonObject> {
  const parsed = await dcapParseQuote(raw);
  if ("error" in parsed) throw new TdxQuoteRejected(`unable to parse the verified quote: ${parsed.error}`);
  if (!parsed.isTdx || parsed.report === null) throw new TdxQuoteRejected(`Intel DCAP verification failed: ${original}`);
  const report = parsed.report;
  // _verified_pck_extension: the PCK chain the collateral names, when it names one.
  const chain = collateral.get("pck_certificate_chain");
  let pck: JsonObject | null;
  if (chain === undefined || chain === null) {
    pck = parsed.pckExtension;
  } else {
    if (typeof chain !== "string") throw new TdxQuoteRejected("the TDX collateral's PCK certificate chain is not PEM text");
    const out = await dcapParsePckExtensionFromPem(new TextEncoder().encode(chain));
    if ("error" in out) throw new TdxQuoteRejected(`unable to parse the verified PCK certificate's extension: ${out.error}`);
    pck = out as JsonObject;
  }
  if (pck === null) throw new TdxQuoteRejected("unable to parse the verified quote's PCK extension");
  let status: string;
  let advisories: JsonValue[];
  try {
    [status, advisories] = resolveTcbViaModuleIdentity({
      tcbInfoJson: collateral.get("tcb_info") as string,
      qeIdentityJson: collateral.get("qe_identity") as string,
      teeTcbSvn: Array.from(bytesOfHex(report.get("tee_tcb_svn"))),
      cpuSvn: Array.from(bytesOfHex(pck.get("cpu_svn"))),
      pceSvn: Number(pck.get("pce_svn")),
      mrSignerSeam: bytesOfHex(report.get("mr_signer_seam")),
      seamAttributes: bytesOfHex(report.get("seam_attributes")),
      rawQuote: raw,
    });
  } catch (error) {
    if (error instanceof TdxQuoteRejected) throw error;
    throw new TdxQuoteRejected(`TDX TCB resolution failed: ${(error as Error).message}`);
  }
  const td10 = obj(
    ["mr_td", "rt_mr0", "rt_mr1", "rt_mr2", "rt_mr3", "report_data", "td_attributes"].map((k) => [k, report.get(k) as string]),
  );
  return obj([
    ["status", status],
    ["advisory_ids", advisories],
    ["report", obj([["TD10", td10]])],
  ]);
}

export interface TdxOptions {
  allowAdvisories?: boolean;
  acceptedAdvisoryIds?: readonly string[];
  /** Raise the floor of the collateral's ``tcbEvaluationDataNumber`` (never below 19). */
  minTcbEvaluationDataNumber?: number;
}

/** The collateral as the JSON text dcap-qvl reads (``_dcap_collateral``). */
function collateralText(collateral: unknown): string {
  if (collateral === null || collateral === undefined) {
    throw new VerifierUnavailable("no DCAP collateral was supplied; the TDX quote cannot be verified offline");
  }
  if (collateral instanceof JsonObject) return dumps(collateral);
  if (collateral instanceof Uint8Array) {
    try {
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(collateral);
    } catch {
      throw new VerifierUnavailable("the supplied DCAP collateral is not UTF-8 JSON");
    }
  }
  if (typeof collateral === "string") return collateral;
  throw new VerifierUnavailable("the supplied DCAP collateral must be dcap-qvl's collateral JSON (text, bytes or a JsonObject)");
}

/**
 * ``verify_tdx_quote_offline(raw, collateral, now=nowSecs)``. Throws ``VerifierUnavailable`` (no
 * verdict) or ``TdxQuoteRejected`` (Intel's refusal); else the TDX policy's verdict.
 */
export async function verifyTdxQuoteOffline(
  raw: Uint8Array,
  collateral: unknown,
  nowSecs: number,
  options: TdxOptions = {},
): Promise<TdxVerdict> {
  if (!(raw instanceof Uint8Array) || raw.length === 0) throw new TdxQuoteRejected("TDX quote bytes are required");
  let version: string;
  try {
    version = await dcapVersion();
  } catch (error) {
    if (error instanceof DcapNotLoaded) throw new VerifierUnavailable(`dcap-qvl ${DCAP_QVL_AUDITED_VERSION} is required to verify Intel TDX quotes (loadDcap)`);
    throw new VerifierUnavailable(`the dcap-qvl module failed: ${(error as Error).message}`);
  }
  if (version !== DCAP_QVL_AUDITED_VERSION) throw new VerifierUnavailable(`dcap-qvl ${version} is not the pinned ${DCAP_QVL_AUDITED_VERSION}`);
  const text = collateralText(collateral);
  let fields: JsonObject;
  try {
    const parsed = await dcapCollateral(text);
    if ("error" in parsed) throw new VerifierUnavailable(`the supplied DCAP collateral is malformed: ${parsed.error}`);
    fields = parsed.collateral;
  } catch (error) {
    if (error instanceof VerifierUnavailable) throw error;
    throw new VerifierUnavailable(`the supplied DCAP collateral is malformed: ${(error as Error).message}`);
  }
  let freshness: PolicyCheck[];
  try {
    freshness = checkCollateralFreshness(fields.get("tcb_info") as string, fields.get("qe_identity") as string, nowSecs, options.minTcbEvaluationDataNumber);
  } catch (error) {
    if (error instanceof TdxPolicyError) throw new VerifierUnavailable(`the supplied DCAP collateral is malformed: ${error.message}`);
    throw error;
  }
  if (!allPassed(freshness)) {
    throw new VerifierUnavailable(
      "stale TDX collateral from the supplied collateral: " + failedChecks(freshness).map((c) => `${c.name}: ${c.detail}`).join("; "),
    );
  }
  await checkCollateralSigners(fields, nowSecs);
  let document: JsonValue;
  let fallback = false;
  let result: Awaited<ReturnType<typeof dcapVerify>>;
  try {
    result = await dcapVerify(raw, text, INTEL_SGX_ROOT_CA_DER, nowSecs);
  } catch (error) {
    const name = error instanceof DcapTrap ? "trap" : (error as Error).name;
    throw new VerifierUnavailable(`Intel DCAP verifier failed before a verdict: ${name}: ${(error as Error).message}`);
  }
  if ("error" in result) {
    if (result.stage !== "verify") throw new VerifierUnavailable(`Intel DCAP verifier failed before a verdict: ${result.error}`);
    if (!isAuditedPlatformTcbError(result.error, version)) throw new TdxQuoteRejected(`Intel DCAP verification failed: ${result.error}`);
    document = await fallbackReport(raw, fields, result.error);
    fallback = true;
  } else {
    document = result.report;
  }
  if (!isObject(document)) throw new VerifierUnavailable("Intel DCAP verifier returned a malformed report");
  let checks: PolicyCheck[];
  try {
    checks = evaluateTdxVerdict(document, options.allowAdvisories ?? false, options.acceptedAdvisoryIds ?? []);
  } catch (error) {
    if (error instanceof TdxPolicyError) throw new VerifierUnavailable(error.message);
    throw error;
  }
  const status = document.get("status");
  const report = get(document, "report");
  const td10 = get(report, "TD10");
  return {
    verified: document,
    checks,
    freshness,
    fallback,
    status: typeof status === "string" ? status : status === undefined ? "Unknown" : dumps(status),
    td10: isObject(td10) ? td10 : new JsonObject(),
    passed: allPassed(checks),
  };
}

/** The collateral's TCB Info and QE Identity ``nextUpdate`` instants (ms), unreadable ones left out. */
export function collateralNextUpdates(collateral: unknown): number[] {
  let value: JsonValue;
  try {
    if (collateral instanceof Uint8Array) value = parse(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(collateral));
    else if (typeof collateral === "string") value = parse(collateral);
    else if (collateral instanceof JsonObject) value = collateral;
    else return [];
  } catch {
    return [];
  }
  if (!isObject(value)) return [];
  const out: number[] = [];
  for (const name of ["tcb_info", "qe_identity"]) {
    try {
      const text = value.get(name);
      if (typeof text !== "string") continue;
      const document = parse(text);
      if (!isObject(document) || !document.has("nextUpdate")) continue;
      const next = document.get("nextUpdate");
      const instant = isoInstant(typeof next === "string" ? next : dumps(next!));
      if (instant !== null) out.push(instant);
    } catch {
      continue;
    }
  }
  return out;
}
