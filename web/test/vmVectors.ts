// The TDX VM endpoint check's test inputs, read from disk: the copied vectors (test/vm-endpoint/)
// and the genuine GCP TDX quote of ../tests/assets/gcp_tdx_offline with its stored Intel
// collateral. The fixtures themselves are vmCommon.ts's.

import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { vmFixtures } from "./vmCommon.js";

export { CALLER_ID, documentItem, ENDPOINT_ID, OWNER_ID, registersOf, SECOND_INSTANCE, standIn, withFields, type DocumentItem } from "./vmCommon.js";

export const VECTORS = fileURLToPath(new URL("./vm-endpoint/", import.meta.url));
const GCP = fileURLToPath(new URL("../../tests/assets/gcp_tdx_offline/", import.meta.url));
const json = (name: string) => JSON.parse(readFileSync(`${VECTORS}${name}`, "utf8"));

const f = vmFixtures(json("reportdata.json"), json("measurements.json"), json("quote.json"));
export const {
  REPORTDATA,
  MEASUREMENTS,
  QUOTES,
  KEY1,
  KEY2,
  KEY1_FINGERPRINT,
  IMAGE,
  VM1,
  VM2,
  NONCE1,
  INSTANCE,
  DOC0,
  PLAIN,
  quoteNamed,
  sign,
  measurementDocument,
  attestBody,
} = f;
export const baseListing = () => f.baseListing();
export const listingBytes = (value?: Record<string, any>) => f.listingBytes(value);

export const GCP_QUOTE = new Uint8Array(readFileSync(`${GCP}quote.bin`));
export const GCP_COLLATERAL: string = JSON.stringify(JSON.parse(readFileSync(`${GCP}documents.json`, "utf8")).documents.dcap);
export const GCP_AT = Math.floor(Date.parse(JSON.parse(readFileSync(`${GCP}collateral.json`, "utf8")).fetched_at) / 1000) * 1000;
