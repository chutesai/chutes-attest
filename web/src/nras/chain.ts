// The device identity of a GPU's NVIDIA certificate chain (nvattest/chain.py).

import { utf8Decode } from "../bytes.js";
import { sha256Hex } from "../sha256.js";
import { CertificateError, extensions, nameValues, namesEqual, OID, parsePemCertificates, type Certificate } from "../x509.js";

const DICE_FWID_OIDS = new Set(["2.23.133.5.4.1", "2.23.133.5.4.1.1"]);
const MAX_CHAIN_LENGTH = 16;
const MAX_SERIAL_HEX = 64;
const MAX_COMMON_NAME = 128;
const MAX_DECIMAL_SERIAL = 60;

export class ChainError extends Error {}

export interface ChainIdentity {
  deviceCertificateSha256: string;
  deviceSerial: string;
  identityCertificateCn: string;
  leafCertificateSha256: string;
  leafCertificateSerial: string;
}

function parsePemChain(pem: Uint8Array): Certificate[] {
  let certificates: Certificate[];
  try {
    certificates = parsePemCertificates(utf8Decode(pem));
  } catch (error) {
    throw new ChainError(`certificate chain is not PEM: ${(error as Error).message}`);
  }
  if (certificates.length < 2) throw new ChainError("certificate chain needs at least two certificates");
  if (certificates.length > MAX_CHAIN_LENGTH) throw new ChainError("certificate chain is too long");
  for (let i = 0; i < certificates.length - 1; i++) {
    if (!namesEqual(certificates[i]!.issuer, certificates[i + 1]!.subject)) {
      throw new ChainError(`certificate ${i} is not issued by certificate ${i + 1}`);
    }
  }
  return certificates;
}

/** ``chain_identity``. Throws ``ChainError``, or ``CertificateError`` for a certificate whose
 * extensions cannot be read (the Python reference's ``DuplicateExtension``). */
export function chainIdentity(pem: Uint8Array): ChainIdentity {
  const certificates = parsePemChain(pem);
  let identity: Certificate | null = null;
  for (const certificate of certificates.slice(1)) {
    const serial = nameValues(certificate.subject, OID.serialNumber)[0];
    if (typeof serial === "string" && !extensions(certificate).some((ext) => DICE_FWID_OIDS.has(ext.oid))) {
      identity = certificate;
      break;
    }
  }
  if (identity === null) throw new ChainError("no serial-bearing, non-DICE certificate above the leaf");
  const serial = (nameValues(identity.subject, OID.serialNumber)[0] as string | undefined) ?? "";
  if (serial.length < 1 || serial.length > MAX_SERIAL_HEX || !/^[0-9A-Fa-f]+$/.test(serial)) {
    throw new ChainError("identity certificate serialNumber is not a hexadecimal device serial");
  }
  const names = nameValues(identity.subject, OID.commonName);
  const commonName = names.length ? names[0] : "";
  if (typeof commonName !== "string" || commonName.length < 1 || [...commonName].length > MAX_COMMON_NAME) {
    throw new ChainError("identity certificate has no usable common name");
  }
  const leaf = certificates[0]!;
  if (leaf.serial < 0n) throw new ChainError("leaf certificate serial is negative");
  const leafSerial = leaf.serial.toString();
  if (leafSerial.length > MAX_DECIMAL_SERIAL) throw new ChainError("leaf certificate serial is too long");
  return {
    deviceCertificateSha256: sha256Hex(identity.der),
    deviceSerial: serial.toUpperCase(),
    identityCertificateCn: commonName,
    leafCertificateSha256: sha256Hex(leaf.der),
    leafCertificateSerial: leafSerial,
  };
}

export { CertificateError };
