// The device-signed SPDM GET_MEASUREMENTS report of a GPU (nvattest/spdm.py, the GPU half).

import { toHex } from "../bytes.js";

const REQUEST_LENGTH = 37;
const RESPONSE_HEADER_LENGTH = 8;
const NONCE_LENGTH = 32;
const OPAQUE_LENGTH_SIZE = 2;
const TLV_HEADER_LENGTH = 4;
const PDI_LENGTH = 8;

export const FEATURE_FLAG_NAMES: Record<string, string> = { "0": "SPT", "1": "MPT", "2": "PPCIE" };
const GPU_PROTECTED_PCIE_STATUS = 21;
const GPU_SWITCH_PDI = 22;
const GPU_LOCK_SWITCH_STATUS = 25;
const GPU_LINK_CONN = 32;
const GPU_SYS_ENABLE_STATUS = 33;
const GPU_OPAQUE_DATA_VERSION = 34;
const GPU_CHIP_INFO = 35;
const GPU_FEATURE_FLAG = 36;
const GPU_CONSUMED_TYPES = new Set([GPU_PROTECTED_PCIE_STATUS, GPU_SWITCH_PDI, GPU_OPAQUE_DATA_VERSION, GPU_FEATURE_FLAG]);
const GPU_RECORDED_TYPES = new Set([GPU_LOCK_SWITCH_STATUS, GPU_LINK_CONN, GPU_SYS_ENABLE_STATUS, GPU_CHIP_INFO]);

export class SpdmError extends Error {}

function leUint(raw: Uint8Array, name: string): bigint {
  if (raw.length === 0) throw new SpdmError(`${name} is empty`);
  return statusValue(raw)!;
}

/** ``int.from_bytes(raw, "little")`` (empty reads 0). */
export function statusValue(raw: Uint8Array | null): bigint | null {
  if (raw === null) return null;
  let value = 0n;
  for (let i = raw.length - 1; i >= 0; i--) value = (value << 8n) | BigInt(raw[i]!);
  return value;
}

export function statusHex(raw: Uint8Array | null): string | null {
  return raw === null ? null : toHex(raw);
}

function opaqueTlvs(report: Uint8Array): [number, Uint8Array][] {
  if (report.length <= REQUEST_LENGTH) throw new SpdmError("report is not longer than the GET_MEASUREMENTS request");
  const response = report.subarray(REQUEST_LENGTH);
  if (response.length < RESPONSE_HEADER_LENGTH) throw new SpdmError("MEASUREMENTS response header is truncated");
  const recordLength = response[5]! | (response[6]! << 8) | (response[7]! << 16);
  let offset = RESPONSE_HEADER_LENGTH + recordLength;
  if (offset + NONCE_LENGTH + OPAQUE_LENGTH_SIZE > response.length) throw new SpdmError("MEASUREMENTS response is truncated before the opaque data");
  offset += NONCE_LENGTH;
  const opaqueLength = response[offset]! | (response[offset + 1]! << 8);
  offset += OPAQUE_LENGTH_SIZE;
  if (offset + opaqueLength > response.length) throw new SpdmError("opaque data runs past the end of the report");
  const opaque = response.subarray(offset, offset + opaqueLength);
  const tlvs: [number, Uint8Array][] = [];
  let position = 0;
  while (position < opaque.length) {
    if (position + TLV_HEADER_LENGTH > opaque.length) throw new SpdmError("opaque-data TLV header runs past the opaque block");
    const type = opaque[position]! | (opaque[position + 1]! << 8);
    const size = opaque[position + 2]! | (opaque[position + 3]! << 8);
    position += TLV_HEADER_LENGTH;
    if (position + size > opaque.length) throw new SpdmError(`opaque-data TLV ${type} runs past the opaque block`);
    tlvs.push([type, opaque.subarray(position, position + size)]);
    position += size;
  }
  return tlvs;
}

export interface GpuReport {
  featureFlagValue: bigint | null;
  opaqueDataVersion: bigint | null;
  protectedPcieStatusRaw: Uint8Array | null;
  chipInfoRaw: Uint8Array | null;
  chipInfoOccurrences: number;
  /** The 8-byte PDIs of the NVSwitches the GPU signs links to (``SWITCH_PDI``). */
  switchPdis: Uint8Array[];
}

const ZERO_PDI_HEX = "00".repeat(PDI_LENGTH);

/** ``GpuReport.switch_pdi_set``: the distinct non-zero switch PDIs, in the reference's
 * little-endian hex, sorted (a set compares as its sorted members). */
export function switchPdiSet(report: GpuReport): string[] {
  const set = new Set(report.switchPdis.map((pdi) => toHex(pdi.slice().reverse())).filter((hex) => hex !== ZERO_PDI_HEX));
  return [...set].sort();
}

/** ``GpuReport.feature_flag``: the flag's name, only with OPAQUE_DATA_VERSION >= 1. */
export function featureFlag(report: GpuReport): string | null {
  if (report.featureFlagValue === null) return null;
  if (report.opaqueDataVersion === null || report.opaqueDataVersion < 1n) return null;
  return FEATURE_FLAG_NAMES[report.featureFlagValue.toString()]!;
}

export function protectedPcieStatus(report: GpuReport): bigint | null {
  return statusValue(report.protectedPcieStatusRaw);
}

export function chipName(report: GpuReport): string | null {
  if (report.chipInfoRaw === null || report.chipInfoOccurrences !== 1) return null;
  try {
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(report.chipInfoRaw).split("\u0000")[0]!;
  } catch {
    return null;
  }
}

export function describeReport(report: GpuReport): string {
  return `(feature_flag=${featureFlag(report)}, opaque_data_version=${report.opaqueDataVersion}, protected_pcie_status=${statusHex(report.protectedPcieStatusRaw)})`;
}

export function parseGpuReport(report: Uint8Array): GpuReport {
  const tlvs = opaqueTlvs(report);
  const values = new Map<number, Uint8Array>();
  for (const [type, value] of tlvs) {
    if (GPU_CONSUMED_TYPES.has(type)) {
      if (values.has(type)) throw new SpdmError(`opaque-data type ${type} occurs more than once`);
      values.set(type, value);
    } else if (GPU_RECORDED_TYPES.has(type) && !values.has(type)) {
      values.set(type, value);
    }
  }
  let featureFlagValue: bigint | null = null;
  const flag = values.get(GPU_FEATURE_FLAG);
  if (flag !== undefined) {
    featureFlagValue = leUint(flag, "FEATURE_FLAG");
    if (!Object.hasOwn(FEATURE_FLAG_NAMES, featureFlagValue.toString())) {
      throw new SpdmError(`FEATURE_FLAG ${featureFlagValue} is not a known multi-GPU mode`);
    }
  }
  const version = values.get(GPU_OPAQUE_DATA_VERSION);
  const opaqueDataVersion = version === undefined ? null : leUint(version, "OPAQUE_DATA_VERSION");
  const switchPdi = values.get(GPU_SWITCH_PDI);
  if (switchPdi !== undefined && switchPdi.length % PDI_LENGTH) throw new SpdmError("SWITCH_PDI is not a multiple of 8 bytes");
  const switchPdis: Uint8Array[] = [];
  if (switchPdi !== undefined) {
    for (let index = 0; index < switchPdi.length; index += PDI_LENGTH) switchPdis.push(switchPdi.slice(index, index + PDI_LENGTH));
  }
  return {
    featureFlagValue,
    opaqueDataVersion,
    protectedPcieStatusRaw: values.get(GPU_PROTECTED_PCIE_STATUS) ?? null,
    chipInfoRaw: values.get(GPU_CHIP_INFO) ?? null,
    chipInfoOccurrences: tlvs.filter(([type]) => type === GPU_CHIP_INFO).length,
    switchPdis,
  };
}
