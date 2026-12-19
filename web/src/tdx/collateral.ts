// Intel's DCAP collateral for a quote, fetched through the caller's fetcher as dcap-qvl 0.5.3's
// ``CollateralClient::fetch`` fetches it (``get_collateral_from_pcs`` in the Python reference):
// the PCK CRL, TCB Info, QE Identity and root CA CRL, assembled by the same module code.

import { b64decodeValidate } from "../b64.js";
import { latin1 } from "../bytes.js";
import { dcapCollateralAssemble, dcapCollateralPlan } from "../dcap/dcap.js";
import * as der from "../der.js";
import { TAG } from "../der.js";
import { FetchFailed, request, type Fetched, type Fetcher } from "../fetcher.js";
import { parseCertificate } from "../x509.js";

export const INTEL_PCS_URL = "https://api.trustedservices.intel.com";
/** Where the root CA CRL may be fetched from: Intel's certificate host only. The address comes
 * from the QE Identity issuer chain before anything verifies that chain, so it is not followed
 * elsewhere (a forged chain fails verification anyway). */
const ROOT_CRL_PREFIX = "https://certificates.trustedservices.intel.com/";
const MAX_COLLATERAL_PART_BYTES = 4 * 1024 * 1024;

export class CollateralUnavailable extends Error {}

function trimEnd(value: string, suffix: string): string {
  while (suffix.length && value.endsWith(suffix)) value = value.slice(0, -suffix.length);
  return value;
}

/** ``urlencoding::decode`` before its UTF-8 check: ``%XX`` decoded, anything else kept. */
function percentDecode(value: string): Uint8Array {
  const out: number[] = [];
  const bytes = new TextEncoder().encode(value);
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (b === 0x25 && i + 2 < bytes.length) {
      const hex = String.fromCharCode(bytes[i + 1]!, bytes[i + 2]!);
      if (/^[0-9a-fA-F]{2}$/.test(hex)) {
        out.push(parseInt(hex, 16));
        i += 2;
        continue;
      }
    }
    out.push(b);
  }
  return Uint8Array.from(out);
}

const PEM_BLOCK = /-----BEGIN ([^-\r\n]*)-----\s*([\s\S]*?)-----END \1-----/g;

/** dcap-qvl's ``extract_crl_url`` over the last certificate of the QE Identity issuer chain. */
export function rootCrlUrl(chainHeader: string): string {
  const text = new TextDecoder("utf-8", { fatal: true }).decode(percentDecode(chainHeader));
  const blocks = [...text.matchAll(PEM_BLOCK)];
  const last = blocks[blocks.length - 1];
  if (last === undefined) throw new CollateralUnavailable("No certificate found in QE identity issuer chain");
  const root = parseCertificate(b64decodeValidate(last[2]!.replace(/\s/g, "")));
  for (const ext of root.extensions) {
    if (ext.oid !== "2.5.29.31") continue;
    for (const point of der.children(der.expect(der.readOne(ext.value), TAG.SEQUENCE, "CRL distribution points"))) {
      const name = der.children(der.expect(point, TAG.SEQUENCE, "distribution point")).find((c) => c.tag === 0xa0);
      if (name === undefined) continue;
      const full = der.children(name).find((c) => c.tag === 0xa0);
      if (full === undefined) continue;
      const uri = der.children(full).find((c) => c.tag === 0x86);
      if (uri !== undefined) return latin1(uri.value);
    }
  }
  throw new CollateralUnavailable("Could not find CRL distribution point in root certificate");
}

export interface CollateralSource {
  fetcher: Fetcher;
  /** The PCS or PCCS base URL (default Intel's PCS). */
  pccsUrl?: string;
  signal?: AbortSignal;
}

/**
 * The quote's collateral as dcap-qvl's collateral JSON text, and the PEM of the PCK chain it was
 * fetched for (the cache key). Throws ``CollateralUnavailable``: every failure here is no verdict.
 */
export async function fetchCollateral(raw: Uint8Array, source: CollateralSource): Promise<{ collateralJson: string; pckChain: string }> {
  const plan = await dcapCollateralPlan(raw);
  if ("error" in plan) throw new CollateralUnavailable(`collateral: ${plan.error}`);
  const base = trimEnd(trimEnd(trimEnd(source.pccsUrl ?? INTEL_PCS_URL, "/"), "/sgx/certification/v4"), "/tdx/certification/v4");
  const tee = plan.isSgx ? "sgx" : "tdx";
  const url = (t: string, path: string) => `${base}/${t}/certification/v4/${path}`;
  const get = async (target: string): Promise<Fetched> => {
    let answer: Fetched;
    try {
      answer = await request(source.fetcher, target, { method: "GET", signal: source.signal }, MAX_COLLATERAL_PART_BYTES);
    } catch (error) {
      throw new CollateralUnavailable(`collateral: ${(error as Error).message}`);
    }
    if (answer.status < 200 || answer.status >= 300) throw new CollateralUnavailable(`collateral: Failed to fetch ${target}: HTTP ${answer.status}`);
    return answer;
  };
  const header = (answer: Fetched, ...names: string[]): string => {
    for (const name of names) {
      const value = answer.headers.get(name);
      if (value !== null) return value;
    }
    throw new CollateralUnavailable(`collateral: Missing ${names[0]}`);
  };
  const [pck, tcb, qe] = await Promise.all([
    get(url("sgx", `pckcrl?ca=${plan.ca}&encoding=der`)),
    get(url(tee, `tcb?fmspc=${plan.fmspc}`)),
    get(url(tee, "qe/identity?update=standard")),
  ]);
  const qeChain = header(qe, "SGX-Enclave-Identity-Issuer-Chain");
  let rootCrl: Uint8Array | null = null;
  let rootIsHex = false;
  if (!base.startsWith(INTEL_PCS_URL)) {
    try {
      rootCrl = (await get(url("sgx", "rootcacrl"))).body;
      rootIsHex = true;
    } catch (error) {
      if (!(error instanceof CollateralUnavailable)) throw error;
    }
  }
  if (rootCrl === null) {
    let crlUrl: string;
    try {
      crlUrl = rootCrlUrl(qeChain);
    } catch (error) {
      throw new CollateralUnavailable(`collateral: ${(error as Error).message}`);
    }
    if (!crlUrl.startsWith(ROOT_CRL_PREFIX)) throw new CollateralUnavailable(`collateral: the root CA CRL address ${crlUrl.slice(0, 120)} is not Intel's`);
    rootCrl = (await get(crlUrl)).body;
  }
  const assembled = await dcapCollateralAssemble({
    pckCrlIssuerChain: header(pck, "SGX-PCK-CRL-Issuer-Chain"),
    pckCrl: pck.body,
    tcbInfoIssuerChain: header(tcb, "SGX-TCB-Info-Issuer-Chain", "TCB-Info-Issuer-Chain"),
    tcbBody: tcb.body,
    qeIdentityIssuerChain: qeChain,
    qeBody: qe.body,
    rootCaCrl: rootCrl,
    rootCaCrlIsHexText: rootIsHex,
    pckCertificateChain: plan.pckCertificateChain,
  });
  if ("error" in assembled) throw new CollateralUnavailable(`collateral: ${assembled.error}`);
  return { collateralJson: assembled.collateralJson, pckChain: plan.pckCertificateChain };
}

export { FetchFailed };
