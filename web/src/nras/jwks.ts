// NRAS token verification against NVIDIA's key set up to a pinned anchor (nvattest/jwks.py
// ``verify_token``, with PyJWT 2.15's ``decode`` for ES384).

import { b64decodeValidate, jwtSegmentDecode } from "../b64.js";
import { asciiBytes, isAscii } from "../bytes.js";
import { get, isInt, isList, isObject, parseBytes, pyEquals, type JsonObject, type JsonValue } from "../json.js";
import { sha256Hex } from "../sha256.js";
import {
  basicConstraints,
  CertificateError,
  InvalidSignature,
  keyUsage,
  OID,
  parseCertificate,
  verifyDirectlyIssuedBy,
  verifyEcdsaRaw,
  type Certificate,
} from "../x509.js";

const MAX_KID_LENGTH = 256;
const MAX_X5C = 8;

/** A token that does not verify (a decided negative). */
export class TokenError extends Error {}

/** Bytes the reference's certificate library cannot read (``DuplicateExtension`` and friends):
 * also a decided negative, reported as such by the appraisal. */
export class Unreadable extends Error {}

export interface VerifiedToken {
  claims: JsonObject;
  kid: string;
  signerX5cSha256: string;
  anchorX5cSha256: string;
}

interface Loaded {
  header: JsonObject;
  payload: Uint8Array;
  signingInput: Uint8Array;
  signature: Uint8Array;
}

class DecodeError extends Error {}

/** PyJWT's ``_load`` and ``_validate_headers``. */
function load(token: string): Loaded {
  const text = token;
  const last = text.lastIndexOf(".");
  if (last < 0) throw new DecodeError("Not enough segments");
  const signingText = text.slice(0, last);
  const first = signingText.indexOf(".");
  if (first < 0) throw new DecodeError("Not enough segments");
  let headerBytes: Uint8Array;
  let header: JsonValue;
  try {
    headerBytes = jwtSegmentDecode(signingText.slice(0, first));
  } catch {
    throw new DecodeError("Invalid header padding");
  }
  try {
    header = parseBytes(headerBytes);
  } catch {
    throw new DecodeError("Invalid header string");
  }
  if (!isObject(header)) throw new DecodeError("Invalid header string: must be a json object");
  if (header.get("b64") === false) throw new DecodeError("detached payloads are not read");
  let payload: Uint8Array;
  let signature: Uint8Array;
  try {
    payload = jwtSegmentDecode(signingText.slice(first + 1));
  } catch {
    throw new DecodeError("Invalid payload padding");
  }
  try {
    signature = jwtSegmentDecode(text.slice(last + 1));
  } catch {
    throw new DecodeError("Invalid crypto padding");
  }
  if (header.has("kid") && typeof header.get("kid") !== "string") throw new DecodeError("Key ID header parameter must be a string");
  if (header.has("crit")) {
    const crit = header.get("crit");
    if (!isList(crit) || crit.length === 0) throw new DecodeError("Invalid 'crit' header");
    for (const ext of crit) {
      if (typeof ext !== "string") throw new DecodeError("Invalid 'crit' header");
      if (ext !== "b64") throw new DecodeError(`Unsupported critical extension: ${ext}`);
      if (!header.has(ext)) throw new DecodeError(`Critical extension '${ext}' is missing from headers`);
    }
  }
  // Only ASCII tokens can verify (every segment is base64url), so the signing input is its ASCII.
  if (!isAscii(signingText)) throw new DecodeError("Invalid token");
  return { header, payload, signingInput: asciiBytes(signingText), signature };
}

function integer(value: JsonValue | undefined): bigint | null {
  return isInt(value) ? BigInt(value) : null;
}

export function keyFor(jwks: JsonValue, kid: string): JsonObject {
  const keys = get(jwks, "keys");
  if (!isList(keys)) throw new TokenError("the key set is not a JSON key set");
  const matching = keys.filter((key) => isObject(key) && pyEquals(key.get("kid"), kid)) as JsonObject[];
  if (matching.length === 0) throw new TokenError(`no key for kid '${kid}'`);
  if (matching.length > 1) throw new TokenError(`the key set names kid '${kid}' more than once`);
  return matching[0]!;
}

export function certificatesOf(key: JsonObject, kid: string): [Certificate[], string[]] {
  const chain = key.get("x5c");
  if (!isList(chain) || chain.length < 1 || chain.length > MAX_X5C) throw new TokenError(`the key of kid '${kid}' has no x5c of 1..${MAX_X5C} certificates`);
  const certificates: Certificate[] = [];
  const digests: string[] = [];
  chain.forEach((text, position) => {
    let der: Uint8Array;
    try {
      if (typeof text !== "string") throw new Error("not text");
      der = b64decodeValidate(text);
      certificates.push(parseCertificate(der));
    } catch {
      throw new TokenError(`x5c[${position}] of kid '${kid}' is not a DER certificate`);
    }
    digests.push(sha256Hex(der));
  });
  return [certificates, digests];
}

function readable<T>(fn: () => T): T {
  try {
    return fn();
  } catch (error) {
    if (error instanceof CertificateError) throw new Unreadable(error.message);
    throw error;
  }
}

async function verifyLinks(certificates: Certificate[], kid: string): Promise<void> {
  for (let position = 0; position < certificates.length - 1; position++) {
    const subject = certificates[position]!;
    const issuer = certificates[position + 1]!;
    try {
      await verifyDirectlyIssuedBy(subject, issuer);
    } catch (error) {
      if (error instanceof CertificateError || error instanceof InvalidSignature) {
        throw new TokenError(`x5c[${position}] of kid '${kid}' is not issued by x5c[${position + 1}]: ${error.name}`);
      }
      throw error;
    }
    const constraints = readable(() => basicConstraints(issuer));
    if (constraints === null || !constraints.ca) throw new TokenError(`x5c[${position + 1}] of kid '${kid}' issues a certificate but is not a CA`);
    if (constraints.pathLength !== null && BigInt(position) > constraints.pathLength) {
      throw new TokenError(`x5c[${position + 1}] of kid '${kid}' exceeds its path length constraint`);
    }
    const usage = readable(() => keyUsage(issuer));
    if (usage !== null && !usage.keyCertSign) throw new TokenError(`x5c[${position + 1}] of kid '${kid}' may not sign certificates`);
  }
}

/** ``verify_token(token, jwks, anchors=..., now=...)``. Throws ``TokenError`` or ``Unreadable``. */
export async function verifyToken(token: unknown, jwks: JsonValue, anchors: ReadonlySet<string>, now: number): Promise<VerifiedToken> {
  if (anchors.size === 0) throw new TokenError("no x5c anchor is pinned");
  if (typeof token !== "string" || token.length === 0) throw new TokenError("token is not a string");
  let loaded: Loaded;
  try {
    loaded = load(token);
  } catch (error) {
    throw new TokenError(`token header is unreadable: ${(error as Error).name}`);
  }
  const kid = loaded.header.get("kid");
  if (typeof kid !== "string" || kid.length < 1 || [...kid].length > MAX_KID_LENGTH) throw new TokenError("token carries no usable kid");
  const key = keyFor(jwks, kid);
  const [certificates, digests] = certificatesOf(key, kid);
  await verifyLinks(certificates, kid);
  const anchor = digests.find((digest) => anchors.has(digest));
  if (anchor === undefined) throw new TokenError(`the x5c of kid '${kid}' reaches no pinned anchor`);
  const signer = certificates[0]!;
  if (signer.keyProblem !== null) throw new Unreadable(`the signing certificate's key cannot be read: ${signer.keyProblem}`);
  if (signer.keyAlgorithm !== OID.ecPublicKey || signer.keyCurve !== OID.p384) throw new TokenError(`the signing certificate of kid '${kid}' holds no P-384 key`);
  const usage = readable(() => keyUsage(signer));
  if (usage !== null && !usage.digitalSignature) throw new TokenError(`the signing certificate of kid '${kid}' may not sign`);
  // PyJWT ``decode(token, key, algorithms=["ES384"])``: the header's alg, the signature, then the
  // payload (a JSON object) and its sub and jti claims (text when present).
  if (!pyEquals(loaded.header.get("alg"), "ES384")) throw new TokenError("token signature is invalid: InvalidAlgorithmError");
  let valid: boolean;
  try {
    valid = await verifyEcdsaRaw(signer.spki, signer.keyCurve, "SHA-384", loaded.signingInput, loaded.signature);
  } catch {
    valid = false;
  }
  if (!valid) throw new TokenError("token signature is invalid: InvalidSignatureError");
  let claims: JsonValue;
  try {
    claims = parseBytes(loaded.payload);
  } catch {
    throw new TokenError("token signature is invalid: DecodeError");
  }
  if (!isObject(claims)) throw new TokenError("token signature is invalid: DecodeError");
  if (claims.has("sub") && typeof claims.get("sub") !== "string") throw new TokenError("token signature is invalid: InvalidSubjectError");
  if (claims.has("jti") && typeof claims.get("jti") !== "string") throw new TokenError("token signature is invalid: InvalidJTIError");
  const issued = integer(claims.get("iat"));
  const expires = integer(claims.get("exp"));
  if (issued === null || expires === null) throw new TokenError("token iat or exp is not an integer");
  certificates.forEach((certificate, position) => {
    if (!(BigInt(certificate.notBefore) <= issued && issued <= BigInt(certificate.notAfter))) {
      throw new TokenError(`x5c[${position}] of kid '${kid}' is not valid at the token's iat`);
    }
  });
  if (BigInt(now) >= expires) throw new TokenError("token has expired");
  return { claims, kid, signerX5cSha256: digests[0]!, anchorX5cSha256: anchor };
}
