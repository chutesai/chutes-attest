// X.509 certificates: the fields the checks read, parsed from DER, and issuer signatures checked
// with WebCrypto. The rules follow the ``cryptography`` calls of the Python reference:
// ``load_der_x509_certificate``, ``verify_directly_issued_by``, ``public_key()``, ``extensions``.

import { b64decodeValidate } from "./b64.js";
import { concat, equal, latin1 } from "./bytes.js";
import * as der from "./der.js";
import { DerError, TAG, type Tlv } from "./der.js";

export class CertificateError extends Error {}

export const OID = {
  basicConstraints: "2.5.29.19",
  keyUsage: "2.5.29.15",
  commonName: "2.5.4.3",
  serialNumber: "2.5.4.5",
  rsaEncryption: "1.2.840.113549.1.1.1",
  ecPublicKey: "1.2.840.10045.2.1",
  p256: "1.2.840.10045.3.1.7",
  p384: "1.3.132.0.34",
  p521: "1.3.132.0.35",
  ecdsaSha256: "1.2.840.10045.4.3.2",
  ecdsaSha384: "1.2.840.10045.4.3.3",
  ecdsaSha512: "1.2.840.10045.4.3.4",
  rsaSha256: "1.2.840.113549.1.1.11",
  rsaSha384: "1.2.840.113549.1.1.12",
  rsaSha512: "1.2.840.113549.1.1.13",
} as const;

export interface NameAttribute {
  oid: string;
  /** The decoded text for the string types, else null (``raw`` compares). */
  text: string | null;
  raw: Uint8Array;
}

export type Name = NameAttribute[][];

export interface Extension {
  oid: string;
  critical: boolean;
  value: Uint8Array;
}

export interface Certificate {
  der: Uint8Array;
  tbs: Uint8Array;
  serial: bigint;
  tbsSignatureAlgorithm: Uint8Array;
  signatureAlgorithm: Uint8Array;
  signatureOid: string;
  issuer: Name;
  issuerDer: Uint8Array;
  subject: Name;
  subjectDer: Uint8Array;
  notBefore: number;
  notAfter: number;
  /** The SubjectPublicKeyInfo element. */
  spki: Uint8Array;
  keyAlgorithm: string;
  /** The named curve of an EC key, else null. */
  keyCurve: string | null;
  /** Why the key cannot be loaded, or null. */
  keyProblem: string | null;
  /** The public key bits (the BIT STRING contents after the unused-bits octet). */
  keyBits: Uint8Array;
  extensions: Extension[];
  signature: Uint8Array;
}

function decodeText(tlv: Tlv): string | null {
  const v = tlv.value;
  switch (tlv.tag) {
    case TAG.UTF8_STRING:
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(v);
    case TAG.PRINTABLE_STRING:
    case TAG.IA5_STRING:
    case TAG.NUMERIC_STRING:
    case TAG.VISIBLE_STRING:
    case TAG.T61_STRING:
      return latin1(v);
    case TAG.BMP_STRING: {
      if (v.length % 2) throw new DerError("bad BMPString");
      let out = "";
      for (let i = 0; i < v.length; i += 2) out += String.fromCharCode((v[i]! << 8) | v[i + 1]!);
      return out;
    }
    case TAG.UNIVERSAL_STRING: {
      if (v.length % 4) throw new DerError("bad UniversalString");
      let out = "";
      for (let i = 0; i < v.length; i += 4) {
        out += String.fromCodePoint(((v[i]! << 24) | (v[i + 1]! << 16) | (v[i + 2]! << 8) | v[i + 3]!) >>> 0);
      }
      return out;
    }
    default:
      return null;
  }
}

function parseName(tlv: Tlv): Name {
  der.expect(tlv, TAG.SEQUENCE, "name");
  return der.children(tlv).map((rdn) => {
    der.expect(rdn, TAG.SET, "relative distinguished name");
    const attributes = der.children(rdn);
    if (attributes.length === 0) throw new DerError("empty relative distinguished name");
    return attributes.map((attribute) => {
      const [type, value, ...rest] = der.children(der.expect(attribute, TAG.SEQUENCE, "attribute"));
      if (rest.length || value === undefined) throw new DerError("bad attribute");
      return { oid: der.oid(type!), text: decodeText(value), raw: value.raw };
    });
  });
}

function attributeEqual(a: NameAttribute, b: NameAttribute): boolean {
  if (a.oid !== b.oid) return false;
  if (a.text !== null || b.text !== null) return a.text === b.text;
  return equal(a.raw, b.raw);
}

/** cryptography's ``Name.__eq__``: the same RDNs in order, each the same set of attributes. */
export function namesEqual(a: Name, b: Name): boolean {
  if (a.length !== b.length) return false;
  return a.every((rdn, i) => {
    const other = b[i]!;
    return (
      rdn.every((x) => other.some((y) => attributeEqual(x, y))) &&
      other.every((y) => rdn.some((x) => attributeEqual(x, y)))
    );
  });
}

/** The text values of ``oid`` in ``name``, in order (``get_attributes_for_oid``). */
export function nameValues(name: Name, oid: string): (string | null)[] {
  return name.flat().filter((a) => a.oid === oid).map((a) => a.text);
}

/** ``x509.load_der_x509_certificate``. Throws ``CertificateError``. */
export function parseCertificate(data: Uint8Array): Certificate {
  try {
    const top = der.readOne(data);
    const [tbsTlv, sigAlg, sigBits, ...rest] = der.children(der.expect(top, TAG.SEQUENCE, "certificate"));
    if (rest.length || tbsTlv === undefined || sigAlg === undefined || sigBits === undefined) {
      throw new DerError("bad certificate");
    }
    der.expect(tbsTlv, TAG.SEQUENCE, "tbsCertificate");
    der.expect(sigAlg, TAG.SEQUENCE, "signatureAlgorithm");
    const fields = der.children(tbsTlv);
    let i = 0;
    if (fields[i]?.tag === 0xa0) {
      const [version, ...more] = der.children(fields[i]!);
      if (more.length || version === undefined) throw new DerError("bad version");
      // cryptography reads v1 (absent: DEFAULT) and v3 only; an encoded v1 breaks DER.
      if (der.integer(version) !== 2n) throw new DerError("not a valid X.509 version");
      i++;
    }
    const serial = der.integer(der.expect(fields[i++], TAG.INTEGER, "serial"));
    const tbsSigAlg = der.expect(fields[i++], TAG.SEQUENCE, "signature");
    const issuerTlv = fields[i++]!;
    const issuer = parseName(issuerTlv);
    const validity = der.children(der.expect(fields[i++], TAG.SEQUENCE, "validity"));
    if (validity.length !== 2) throw new DerError("bad validity");
    const notBefore = der.time(validity[0]!);
    const notAfter = der.time(validity[1]!);
    const subjectTlv = fields[i++]!;
    const subject = parseName(subjectTlv);
    const spkiTlv = der.expect(fields[i++], TAG.SEQUENCE, "subjectPublicKeyInfo");
    const [keyAlg, keyBitsTlv, ...spkiRest] = der.children(spkiTlv);
    if (spkiRest.length || keyAlg === undefined || keyBitsTlv === undefined) throw new DerError("bad key");
    const [keyOidTlv, keyParams, ...keyAlgRest] = der.children(der.expect(keyAlg, TAG.SEQUENCE, "key algorithm"));
    if (keyAlgRest.length) throw new DerError("bad key algorithm");
    const keyAlgorithm = der.oid(keyOidTlv!);
    // cryptography refuses RSA parameters other than NULL (or absent) when it loads the
    // certificate; an EC key without a named curve it loads, and refuses in ``public_key()``:
    // noted here and refused where the key is used, as there.
    if (keyAlgorithm === OID.rsaEncryption && keyParams !== undefined && !(keyParams.tag === TAG.NULL && keyParams.value.length === 0)) {
      throw new DerError("RSA key parameters are not NULL");
    }
    let keyProblem: string | null = null;
    if (keyAlgorithm === OID.ecPublicKey && keyParams?.tag !== TAG.OID) keyProblem = "EC key without a named curve";
    const keyCurve = keyAlgorithm === OID.ecPublicKey && keyParams?.tag === TAG.OID ? der.oid(keyParams) : null;
    const keyBits = der.bitString(keyBitsTlv);
    if (keyBits.unused !== 0) throw new DerError("public key bits not whole octets");
    if (fields[i]?.tag === 0x81) i++;
    if (fields[i]?.tag === 0x82) i++;
    const extensions: Extension[] = [];
    if (fields[i]?.tag === 0xa3) {
      const [list, ...more] = der.children(fields[i]!);
      if (more.length || list === undefined) throw new DerError("bad extensions");
      for (const item of der.children(der.expect(list, TAG.SEQUENCE, "extensions"))) {
        const parts = der.children(der.expect(item, TAG.SEQUENCE, "extension"));
        const extOid = der.oid(parts[0]!);
        let critical = false;
        let at = 1;
        if (parts[at]?.tag === TAG.BOOLEAN) {
          critical = der.boolean(parts[at]!);
          if (!critical) throw new DerError("DEFAULT value encoded");
          at++;
        }
        const value = der.expect(parts[at], TAG.OCTET_STRING, "extension value");
        if (parts.length !== at + 1) throw new DerError("bad extension");
        extensions.push({ oid: extOid, critical, value: value.value });
      }
      i++;
    }
    if (i !== fields.length) throw new DerError("unexpected tbsCertificate field");
    return {
      der: data,
      tbs: tbsTlv.raw,
      serial,
      tbsSignatureAlgorithm: tbsSigAlg.raw,
      signatureAlgorithm: sigAlg.raw,
      signatureOid: der.oid(der.children(sigAlg)[0]!),
      issuer,
      issuerDer: issuerTlv.raw,
      subject,
      subjectDer: subjectTlv.raw,
      notBefore,
      notAfter,
      spki: spkiTlv.raw,
      keyAlgorithm,
      keyCurve,
      keyProblem,
      keyBits: keyBits.bytes,
      extensions,
      signature: der.bitString(sigBits).bytes,
    };
  } catch (error) {
    if (error instanceof CertificateError) throw error;
    throw new CertificateError(`not a DER certificate: ${(error as Error).message}`);
  }
}

/**
 * ``certificate.extensions``: every extension, refusing one named twice (cryptography's
 * ``DuplicateExtension``) and a malformed basic constraints or key usage extension.
 */
export function extensions(certificate: Certificate): Extension[] {
  const seen = new Set<string>();
  for (const ext of certificate.extensions) {
    if (seen.has(ext.oid)) throw new CertificateError(`duplicate extension ${ext.oid}`);
    seen.add(ext.oid);
    if (ext.oid === OID.basicConstraints) basicConstraintsOf(ext);
    if (ext.oid === OID.keyUsage) keyUsageOf(ext);
  }
  return certificate.extensions;
}

function basicConstraintsOf(ext: Extension): { ca: boolean; pathLength: bigint | null } {
  const parts = der.children(der.expect(der.readOne(ext.value), TAG.SEQUENCE, "basic constraints"));
  let ca = false;
  let pathLength: bigint | null = null;
  let at = 0;
  if (parts[at]?.tag === TAG.BOOLEAN) {
    ca = der.boolean(parts[at]!);
    if (!ca) throw new CertificateError("DEFAULT value encoded");
    at++;
  }
  if (parts[at]?.tag === TAG.INTEGER) {
    pathLength = der.integer(parts[at]!);
    if (pathLength < 0n) throw new CertificateError("negative path length");
    at++;
  }
  if (at !== parts.length) throw new CertificateError("bad basic constraints");
  return { ca, pathLength };
}

function keyUsageOf(ext: Extension): { digitalSignature: boolean; keyCertSign: boolean } {
  const bits = der.bitString(der.readOne(ext.value)).bytes;
  const bit = (n: number): boolean => n >> 3 < bits.length && !!(bits[n >> 3]! & (0x80 >> (n & 7)));
  return { digitalSignature: bit(0), keyCertSign: bit(5) };
}

/** ``get_extension_for_class(BasicConstraints)`` (null when absent). */
export function basicConstraints(certificate: Certificate): { ca: boolean; pathLength: bigint | null } | null {
  const ext = extensions(certificate).find((e) => e.oid === OID.basicConstraints);
  return ext ? basicConstraintsOf(ext) : null;
}

/** ``get_extension_for_class(KeyUsage)`` (null when absent). */
export function keyUsage(certificate: Certificate): { digitalSignature: boolean; keyCertSign: boolean } | null {
  const ext = extensions(certificate).find((e) => e.oid === OID.keyUsage);
  return ext ? keyUsageOf(ext) : null;
}

// ------------------------------------------------------------------------- PEM and keys

const PEM_BLOCK = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;

/** ``x509.load_pem_x509_certificates``: every ``CERTIFICATE`` block, in order; none is an error. */
export function parsePemCertificates(text: string): Certificate[] {
  const out: Certificate[] = [];
  for (const match of text.matchAll(PEM_BLOCK)) {
    if (match[1] !== "CERTIFICATE" && match[1] !== "X509 CERTIFICATE") continue;
    const body = match[2]!.replace(/[ \t\r\n]/g, "");
    let bytes: Uint8Array;
    try {
      bytes = b64decodeValidate(body);
    } catch {
      throw new CertificateError("a PEM certificate is not base64");
    }
    out.push(parseCertificate(bytes));
  }
  if (out.length === 0) throw new CertificateError("no certificates found");
  return out;
}

const CURVES: Record<string, { name: string; size: number }> = {
  [OID.p256]: { name: "P-256", size: 32 },
  [OID.p384]: { name: "P-384", size: 48 },
  [OID.p521]: { name: "P-521", size: 66 },
};

function subtle(): SubtleCrypto {
  const value = globalThis.crypto?.subtle;
  if (value === undefined) throw new CertificateError("WebCrypto is not available");
  return value;
}

/** A DER ECDSA-Sig-Value as WebCrypto's ``r || s`` of ``size``-byte halves (null if it is not one). */
function ecdsaRaw(signature: Uint8Array, size: number): Uint8Array | null {
  try {
    const [r, s, ...rest] = der.children(der.expect(der.readOne(signature), TAG.SEQUENCE, "signature"));
    if (rest.length || r === undefined || s === undefined) return null;
    const out = new Uint8Array(2 * size);
    for (const [index, part] of [r, s].entries()) {
      const bytes = der.unsignedBytes(part);
      if (bytes.length > size) return null;
      out.set(bytes, index * size + size - bytes.length);
    }
    return out;
  } catch {
    return null;
  }
}

/** An ECDSA verification of a raw ``r || s`` signature under an SPKI's key. */
export async function verifyEcdsaRaw(
  spki: Uint8Array,
  curveOid: string | null,
  hash: "SHA-256" | "SHA-384" | "SHA-512",
  data: Uint8Array,
  raw: Uint8Array,
): Promise<boolean> {
  const curve = curveOid === null ? undefined : CURVES[curveOid];
  if (curve === undefined) throw new CertificateError("unsupported elliptic curve");
  if (raw.length !== 2 * curve.size) return false;
  let key: CryptoKey;
  try {
    key = await subtle().importKey("spki", spki as BufferSource, { name: "ECDSA", namedCurve: curve.name }, false, ["verify"]);
  } catch (error) {
    throw new CertificateError(`the EC public key cannot be read: ${(error as Error).name}`);
  }
  return subtle().verify({ name: "ECDSA", hash }, key, raw as BufferSource, data as BufferSource);
}

export async function verifyRsaPkcs1(
  spki: Uint8Array,
  hash: "SHA-256" | "SHA-384" | "SHA-512",
  data: Uint8Array,
  signature: Uint8Array,
): Promise<boolean> {
  let key: CryptoKey;
  try {
    key = await subtle().importKey("spki", spki as BufferSource, { name: "RSASSA-PKCS1-v1_5", hash }, false, ["verify"]);
  } catch (error) {
    throw new CertificateError(`the RSA public key cannot be read: ${(error as Error).name}`);
  }
  return subtle().verify("RSASSA-PKCS1-v1_5", key, signature as BufferSource, data as BufferSource);
}

const SIGNATURE_ALGORITHMS: Record<string, { kind: "ecdsa" | "rsa"; hash: "SHA-256" | "SHA-384" | "SHA-512" }> = {
  [OID.ecdsaSha256]: { kind: "ecdsa", hash: "SHA-256" },
  [OID.ecdsaSha384]: { kind: "ecdsa", hash: "SHA-384" },
  [OID.ecdsaSha512]: { kind: "ecdsa", hash: "SHA-512" },
  [OID.rsaSha256]: { kind: "rsa", hash: "SHA-256" },
  [OID.rsaSha384]: { kind: "rsa", hash: "SHA-384" },
  [OID.rsaSha512]: { kind: "rsa", hash: "SHA-512" },
};

export class InvalidSignature extends Error {}

/**
 * ``certificate.verify_directly_issued_by(issuer)``: the same inner and outer signature
 * algorithm, the certificate's issuer equal to the issuer's subject (as encoded), and the
 * issuer's key verifying the signature over the TBS certificate. Throws ``CertificateError``
 * (a refusal of the inputs) or ``InvalidSignature``.
 */
export async function verifyDirectlyIssuedBy(certificate: Certificate, issuer: Certificate): Promise<void> {
  if (!equal(certificate.tbsSignatureAlgorithm, certificate.signatureAlgorithm)) {
    throw new CertificateError("Inner and outer signature algorithms do not match");
  }
  if (!equal(certificate.issuerDer, issuer.subjectDer)) {
    throw new CertificateError("Issuer certificate subject does not match certificate issuer");
  }
  const algorithm = SIGNATURE_ALGORITHMS[certificate.signatureOid];
  if (algorithm === undefined) throw new CertificateError(`unsupported signature algorithm ${certificate.signatureOid}`);
  if (issuer.keyProblem !== null) throw new CertificateError(`the issuer's key cannot be read: ${issuer.keyProblem}`);
  let ok: boolean;
  if (algorithm.kind === "ecdsa") {
    if (issuer.keyAlgorithm !== OID.ecPublicKey) throw new CertificateError("the issuer's key is not an EC key");
    const curve = issuer.keyCurve === null ? undefined : CURVES[issuer.keyCurve];
    if (curve === undefined) throw new CertificateError("unsupported elliptic curve");
    const raw = ecdsaRaw(certificate.signature, curve.size);
    ok = raw !== null && (await verifyEcdsaRaw(issuer.spki, issuer.keyCurve, algorithm.hash, certificate.tbs, raw));
  } else {
    if (issuer.keyAlgorithm !== OID.rsaEncryption) throw new CertificateError("the issuer's key is not an RSA key");
    ok = await verifyRsaPkcs1(issuer.spki, algorithm.hash, certificate.tbs, certificate.signature);
  }
  if (!ok) throw new InvalidSignature("the signature does not verify");
}

/**
 * The DER SubjectPublicKeyInfo ``cryptography`` writes for the certificate's key
 * (``public_key().public_bytes(DER, SubjectPublicKeyInfo)``): an RSA key re-encoded from its
 * modulus and exponent with NULL parameters; any other key as the certificate encodes it.
 * Throws ``CertificateError`` for an RSA key that cannot be read.
 */
export function canonicalSpki(certificate: Certificate): Uint8Array {
  if (certificate.keyProblem !== null) throw new CertificateError(`the key cannot be read: ${certificate.keyProblem}`);
  if (certificate.keyAlgorithm !== OID.rsaEncryption) return certificate.spki;
  try {
    const [n, e, ...rest] = der.children(der.expect(der.readOne(certificate.keyBits), TAG.SEQUENCE, "RSA key"));
    if (rest.length || n === undefined || e === undefined) throw new DerError("bad RSA key");
    const modulus = der.integer(n);
    const exponent = der.integer(e);
    if (modulus <= 0n || exponent <= 0n) throw new DerError("bad RSA key");
    const rsaKey = encode(0x30, concat(n.raw, e.raw));
    const algorithm = encode(0x30, concat(encodeOid(OID.rsaEncryption), new Uint8Array([0x05, 0x00])));
    return encode(0x30, concat(algorithm, encode(0x03, concat(new Uint8Array([0]), rsaKey))));
  } catch (error) {
    throw new CertificateError(`the RSA key cannot be read: ${(error as Error).message}`);
  }
}

function encode(tag: number, value: Uint8Array): Uint8Array {
  const length = value.length;
  let header: number[];
  if (length < 0x80) header = [tag, length];
  else {
    const bytes: number[] = [];
    for (let v = length; v > 0; v = Math.floor(v / 256)) bytes.unshift(v & 0xff);
    header = [tag, 0x80 | bytes.length, ...bytes];
  }
  return concat(Uint8Array.from(header), value);
}

function encodeOid(dotted: string): Uint8Array {
  const arcs = dotted.split(".").map(BigInt);
  const values = [arcs[0]! * 40n + arcs[1]!, ...arcs.slice(2)];
  const out: number[] = [];
  for (const value of values) {
    const chunk: number[] = [];
    let v = value;
    do {
      chunk.unshift(Number(v & 0x7fn));
      v >>= 7n;
    } while (v > 0n);
    for (let i = 0; i < chunk.length - 1; i++) chunk[i] = chunk[i]! | 0x80;
    out.push(...chunk);
  }
  return encode(0x06, Uint8Array.from(out));
}
