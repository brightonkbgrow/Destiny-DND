// node_modules/jose/dist/webapi/lib/buffer_utils.js
var encoder = new TextEncoder();
var decoder = new TextDecoder();
var strictDecoder = new TextDecoder("utf-8", { fatal: true });
var UINT32_RANGE = 2 ** 32;
function concat(...buffers) {
  const size = buffers.reduce((acc, { length }) => acc + length, 0), buf = new Uint8Array(size);
  let i = 0;
  for (const buffer of buffers)
    buf.set(buffer, i), i += buffer.length;
  return buf;
}
var NON_ASCII = /[^\x00-\x7f]/;
function encode(string) {
  if (typeof string == "string" && string.length >= 128) {
    if (NON_ASCII.test(string))
      throw new TypeError("non-ASCII string encountered in encode()");
    return encoder.encode(string);
  }
  const bytes = new Uint8Array(string.length);
  for (let i = 0; i < string.length; i++) {
    const code = string.charCodeAt(i);
    if (code > 127)
      throw new TypeError("non-ASCII string encountered in encode()");
    bytes[i] = code;
  }
  return bytes;
}
function decodeBase64(encoded, url = false) {
  if (Uint8Array.fromBase64)
    return Uint8Array.fromBase64(encoded, { alphabet: url ? "base64url" : "base64" });
  if (url) {
    if (encoded.includes("+") || encoded.includes("/"))
      throw new TypeError("Invalid base64url");
    encoded = encoded.replace(/-/g, "+").replace(/_/g, "/");
  }
  const binary = atob(encoded), bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++)
    bytes[i] = binary.charCodeAt(i);
  return bytes;
}

// node_modules/jose/dist/webapi/util/errors.js
var JOSEError = class extends Error {
  static code = "ERR_JOSE_GENERIC";
  code = "ERR_JOSE_GENERIC";
  constructor(message2, options) {
    super(message2, options), this.name = this.constructor.name, Error.captureStackTrace?.(this, this.constructor);
  }
};
var JWTClaimValidationFailed = class extends JOSEError {
  static code = "ERR_JWT_CLAIM_VALIDATION_FAILED";
  code = "ERR_JWT_CLAIM_VALIDATION_FAILED";
  claim;
  reason;
  payload;
  constructor(message2, payload, claim = "unspecified", reason = "unspecified") {
    super(message2, { cause: { claim, reason, payload } }), this.claim = claim, this.reason = reason, this.payload = payload;
  }
};
var JWTExpired = class extends JOSEError {
  static code = "ERR_JWT_EXPIRED";
  code = "ERR_JWT_EXPIRED";
  claim;
  reason;
  payload;
  constructor(message2, payload, claim = "unspecified", reason = "unspecified") {
    super(message2, { cause: { claim, reason, payload } }), this.claim = claim, this.reason = reason, this.payload = payload;
  }
};
var JOSEAlgNotAllowed = class extends JOSEError {
  static code = "ERR_JOSE_ALG_NOT_ALLOWED";
  code = "ERR_JOSE_ALG_NOT_ALLOWED";
};
var JOSENotSupported = class extends JOSEError {
  static code = "ERR_JOSE_NOT_SUPPORTED";
  code = "ERR_JOSE_NOT_SUPPORTED";
};
var JWSInvalid = class extends JOSEError {
  static code = "ERR_JWS_INVALID";
  code = "ERR_JWS_INVALID";
};
var JWTInvalid = class extends JOSEError {
  static code = "ERR_JWT_INVALID";
  code = "ERR_JWT_INVALID";
};
var JWKSInvalid = class extends JOSEError {
  static code = "ERR_JWKS_INVALID";
  code = "ERR_JWKS_INVALID";
};
var JWKSNoMatchingKey = class extends JOSEError {
  static code = "ERR_JWKS_NO_MATCHING_KEY";
  code = "ERR_JWKS_NO_MATCHING_KEY";
  constructor(message2 = "no applicable key found in the JSON Web Key Set", options) {
    super(message2, options);
  }
};
var JWKSMultipleMatchingKeys = class extends JOSEError {
  [Symbol.asyncIterator] = async function* () {
  };
  static code = "ERR_JWKS_MULTIPLE_MATCHING_KEYS";
  code = "ERR_JWKS_MULTIPLE_MATCHING_KEYS";
  constructor(message2 = "multiple matching keys found in the JSON Web Key Set", options) {
    super(message2, options);
  }
};
var JWKSTimeout = class extends JOSEError {
  static code = "ERR_JWKS_TIMEOUT";
  code = "ERR_JWKS_TIMEOUT";
  constructor(message2 = "request timed out", options) {
    super(message2, options);
  }
};
var JWSSignatureVerificationFailed = class extends JOSEError {
  static code = "ERR_JWS_SIGNATURE_VERIFICATION_FAILED";
  code = "ERR_JWS_SIGNATURE_VERIFICATION_FAILED";
  constructor(message2 = "signature verification failed", options) {
    super(message2, options);
  }
};

// node_modules/jose/dist/webapi/util/base64url.js
var invalid = "The input to be decoded is not correctly encoded.";
function decode(input) {
  try {
    return decodeBase64(typeof input == "string" ? input : decoder.decode(input), true);
  } catch (cause) {
    throw new TypeError(invalid, { cause });
  }
}

// node_modules/jose/dist/webapi/lib/validate.js
function isObject(input) {
  if (typeof input != "object" || input === null || Object.prototype.toString.call(input) !== "[object Object]")
    return false;
  const prototype = Object.getPrototypeOf(input);
  return prototype === null || Object.getPrototypeOf(prototype) === null;
}
function isJwkSet(input) {
  return isObject(input) && Array.isArray(input.keys) && Array.from(input.keys).every(isObject);
}
function isDisjoint(...headers) {
  const parameters = /* @__PURE__ */ new Set();
  for (const header of headers)
    if (header)
      for (const parameter of Object.keys(header)) {
        if (parameters.has(parameter))
          return false;
        parameters.add(parameter);
      }
  return true;
}
function decodeBase64url(value, label, ErrorClass) {
  try {
    return decode(value);
  } catch (cause) {
    throw new ErrorClass(`Failed to base64url decode the ${label}`, { cause });
  }
}
function encodeAsciiMember(value, label, ErrorClass) {
  try {
    return encode(value);
  } catch (cause) {
    throw new ErrorClass(`The ${label} is not a valid base64url string`, { cause });
  }
}
function parseJoseHeader(encodedProtectedHeader, ErrorClass, message2) {
  let parsed;
  try {
    parsed = JSON.parse(strictDecoder.decode(decode(encodedProtectedHeader)));
  } catch (cause) {
    throw new ErrorClass(message2, { cause });
  }
  if (!isObject(parsed))
    throw new ErrorClass(message2);
  return parsed;
}
var JWS_RECOGNIZED = { __proto__: null, b64: true };
function validateAlgorithms(option, algorithms) {
  if (algorithms !== void 0 && (!Array.isArray(algorithms) || algorithms.some((s) => typeof s != "string")))
    throw new TypeError(`"${option}" option must be an array of strings`);
  return algorithms === void 0 ? void 0 : new Set(algorithms);
}
function validateCrit(Err, recognizedDefault, recognizedOption, protectedHeader, joseHeader) {
  if (joseHeader.crit !== void 0 && protectedHeader?.crit === void 0)
    throw new Err('"crit" (Critical) Header Parameter MUST be integrity protected');
  if (!protectedHeader || protectedHeader.crit === void 0)
    return [];
  if (!Array.isArray(protectedHeader.crit) || protectedHeader.crit.length === 0 || protectedHeader.crit.some((input) => typeof input != "string" || input.length === 0))
    throw new Err('"crit" (Critical) Header Parameter MUST be an array of non-empty strings when present');
  const recognized = recognizedOption === void 0 ? recognizedDefault : { __proto__: null, ...recognizedOption, ...recognizedDefault };
  for (const parameter of protectedHeader.crit) {
    if (!(parameter in recognized))
      throw new JOSENotSupported(`Extension Header Parameter "${parameter}" is not recognized`);
    if (!Object.hasOwn(joseHeader, parameter) || joseHeader[parameter] === void 0)
      throw new Err(`Extension Header Parameter "${parameter}" is missing`);
    if (recognized[parameter] && (!Object.hasOwn(protectedHeader, parameter) || protectedHeader[parameter] === void 0))
      throw new Err(`Extension Header Parameter "${parameter}" MUST be integrity protected`);
  }
  return protectedHeader.crit;
}
function validateB64(protectedHeader, extensions) {
  if (extensions.includes("b64")) {
    const b64 = protectedHeader.b64;
    if (typeof b64 != "boolean")
      throw new JWSInvalid('The "b64" (base64url-encode payload) Header Parameter must be a boolean');
    return b64;
  }
  return true;
}

// node_modules/jose/dist/webapi/lib/key.js
var tag = (key) => key[Symbol.toStringTag];
var jwkMatchesOp = (entry, key, usage) => {
  const { alg } = entry;
  if (key.use !== void 0) {
    const expected = usage === "sign" || usage === "verify" ? "sig" : "enc";
    if (key.use !== expected)
      throw new TypeError(`Invalid key for this operation, its "use" must be "${expected}" when present`);
  }
  if (key.alg !== void 0 && key.alg !== alg)
    throw new TypeError(`Invalid key for this operation, its "alg" must be "${alg}" when present`);
  if (Array.isArray(key.key_ops)) {
    const expectedKeyOp = usage === "encrypt" || usage === "decrypt" ? entry.ops?.[usage === "encrypt" ? 0 : 1] : usage;
    if (expectedKeyOp && !key.key_ops.includes(expectedKeyOp))
      throw new TypeError(`Invalid key for this operation, its "key_ops" must include "${expectedKeyOp}" when present`);
  }
};
async function prepareKey(entry, key, usage) {
  const { alg, secret } = entry, requiresPrivateKey = usage === "decrypt" || usage === "sign";
  if (secret && key instanceof Uint8Array)
    return key;
  let normalized, keyObject;
  if (isObject(key)) {
    if (normalized = normalizeJwk(key), typeof normalized.kty != "string")
      throw invalidKeyType(alg, key, secret);
    if (!(secret ? normalized.kty === "oct" && typeof normalized.k == "string" : normalized.kty !== "oct" && (requiresPrivateKey ? normalized.kty === "AKP" && typeof normalized.priv == "string" || typeof normalized.d == "string" : normalized.d === void 0 && normalized.priv === void 0)))
      throw new TypeError(secret ? 'JSON Web Key for symmetric algorithms must have JWK "kty" (Key Type) equal to "oct" and the JWK "k" (Key Value) present' : `JSON Web Key for this operation must be a ${requiresPrivateKey ? "private" : "public"} JWK`);
    if (jwkMatchesOp(entry, normalized, usage), normalized.kty === "oct")
      return decode(normalized.k);
    if (!Object.isFrozen(key)) {
      const { key_ops } = key;
      Array.isArray(key_ops) && Object.freeze(key_ops), Object.freeze(key);
    }
  } else {
    if (!isKeyLike(key))
      throw invalidKeyType(alg, key, secret);
    const expectedType = secret ? "secret" : requiresPrivateKey ? "private" : "public";
    if (key.type !== expectedType && (secret || ["secret", "public", "private"].includes(key.type)))
      throw new TypeError(`${tag(key)} instances must be of type "${expectedType}" for the ${alg} algorithm`);
    if (isCryptoKey(key))
      return key;
    if (keyObject = key, keyObject.type === "secret")
      return keyObject.export();
  }
  cache ||= /* @__PURE__ */ new WeakMap();
  const cacheKey = key;
  let cached = cache.get(cacheKey);
  if (cached?.[alg])
    return cached[alg];
  if (cached || cache.set(cacheKey, cached = {}), keyObject && typeof keyObject.toCryptoKey == "function") {
    const isPublic = keyObject.type === "public", crv = nist[keyObject.asymmetricKeyDetails?.namedCurve], params = entry.resolve?.({ crv, asymmetricKeyType: keyObject.asymmetricKeyType }) ?? entry.subtle;
    return cached[alg] = keyObject.toCryptoKey(params, isPublic, entry.usages[isPublic ? 0 : 1]);
  }
  return normalized ??= keyObject.export({ format: "jwk" }), normalized.alg = alg, cached[alg] = await jwkToKey(entry, normalized);
}
var cache;
var nist = {
  __proto__: null,
  prime256v1: "P-256",
  secp384r1: "P-384",
  secp521r1: "P-521"
};
var isCryptoKey = (key) => {
  if (key?.[Symbol.toStringTag] === "CryptoKey")
    return true;
  try {
    return key instanceof CryptoKey;
  } catch {
    return false;
  }
};
var isKeyObject = (key) => key?.[Symbol.toStringTag] === "KeyObject";
var isKeyLike = (key) => isCryptoKey(key) || isKeyObject(key);
function message(msg, actual, ...types) {
  if (types.length > 2) {
    const last = types.pop();
    msg += `one of type ${types.join(", ")}, or ${last}.`;
  } else types.length === 2 ? msg += `one of type ${types[0]} or ${types[1]}.` : msg += `of type ${types[0]}.`;
  return actual == null ? msg += ` Received ${actual}` : typeof actual == "function" && actual.name ? msg += ` Received function ${actual.name}` : typeof actual == "object" && actual != null && actual.constructor?.name && (msg += ` Received an instance of ${actual.constructor.name}`), msg;
}
function invalidKeyType(alg, actual, secret) {
  const types = ["CryptoKey", "KeyObject", "JSON Web Key"];
  return secret && types.push("Uint8Array"), new TypeError(message(`Key for the ${alg} algorithm must be `, actual, ...types));
}
var unusable = (name, prop = "algorithm.name") => new TypeError(`CryptoKey does not support this operation, its ${prop} must be ${name}`);
function checkUsage(key, usage) {
  if (usage && !key.usages.includes(usage))
    throw new TypeError(`CryptoKey does not support this operation, its usages must include ${usage}.`);
}
function checkModulusLength(alg, key) {
  const { modulusLength } = key.algorithm;
  if (typeof modulusLength != "number" || modulusLength < 2048)
    throw new TypeError(`${alg} requires key modulusLength to be 2048 bits or larger`);
}
function checkCryptoKey(key, expected, usage) {
  const algorithm = key.algorithm;
  if (algorithm.name !== expected.name)
    throw unusable(expected.name);
  if (expected.hash && algorithm.hash?.name !== expected.hash)
    throw unusable(expected.hash, "algorithm.hash");
  if (expected.namedCurve && algorithm.namedCurve !== expected.namedCurve)
    throw unusable(expected.namedCurve, "algorithm.namedCurve");
  if (expected.length !== void 0 && algorithm.length !== expected.length)
    throw unusable(expected.length, "algorithm.length");
  checkUsage(key, usage);
}
function snapshotJwk(jwk) {
  return { __proto__: null, ...jwk };
}
function normalizeJwk(jwk) {
  const normalized = snapshotJwk(jwk);
  if (normalized.ext !== void 0 && typeof normalized.ext != "boolean")
    throw new TypeError('"ext" (Extractable) Parameter must be a boolean');
  if (normalized.key_ops !== void 0) {
    const value = normalized.key_ops, keyOps = Array.isArray(value) ? [...value] : void 0;
    if (!keyOps || keyOps.some((operation) => typeof operation != "string") || new Set(keyOps).size !== keyOps.length)
      throw new TypeError('"key_ops" (Key Operations) Parameter must be an array of unique strings');
    normalized.key_ops = keyOps;
  }
  return normalized;
}
async function jwkToKey(entry, jwk, extractable) {
  if (!entry.kty.includes(jwk.kty))
    throw new JOSENotSupported('Invalid or unsupported JWK "alg" (Algorithm) Parameter value');
  const algorithm = entry.resolve?.({ kty: jwk.kty, crv: jwk.crv }) ?? entry.subtle, isPrivate = !!(jwk.d || jwk.priv), keyData = { ...jwk, ext: extractable ?? jwk.ext };
  return keyData.kty !== "AKP" && delete keyData.alg, delete keyData.use, crypto.subtle.importKey("jwk", keyData, algorithm, keyData.ext ?? !isPrivate, jwk.key_ops ?? entry.usages[isPrivate ? 1 : 0]);
}
async function rawKey(key, expected, usage, extractable = false) {
  return key instanceof Uint8Array && (key = await crypto.subtle.importKey("raw", key, expected, extractable, [usage])), checkCryptoKey(key, expected, usage), key;
}

// node_modules/jose/dist/webapi/lib/key_descriptor.js
function table(entries) {
  const out = { __proto__: null };
  for (const alg in entries)
    out[alg] = { ...entries[alg], alg };
  return out;
}

// node_modules/jose/dist/webapi/lib/jws_algorithms.js
var sig = [["verify"], ["sign"]];
function hmac(bits) {
  const subtle = { name: "HMAC", hash: `SHA-${bits}` };
  return { kty: ["oct"], secret: true, subtle, signing: subtle, usages: sig };
}
function rsa(bits, saltLength) {
  const subtle = { name: saltLength ? "RSA-PSS" : "RSASSA-PKCS1-v1_5", hash: `SHA-${bits}` };
  return {
    kty: ["RSA"],
    subtle,
    signing: saltLength ? { ...subtle, saltLength } : subtle,
    usages: sig,
    minRsaBits: 2048
  };
}
function ecdsa(crv, bits) {
  return {
    kty: ["EC"],
    crv,
    subtle: { name: "ECDSA", namedCurve: crv },
    signing: { name: "ECDSA", hash: `SHA-${bits}` },
    usages: sig
  };
}
function eddsa() {
  const subtle = { name: "Ed25519" };
  return {
    kty: ["OKP"],
    crv: "Ed25519",
    subtle,
    signing: subtle,
    usages: sig
  };
}
function mldsa(parameterSet) {
  const subtle = { name: `ML-DSA-${parameterSet}` };
  return {
    kty: ["AKP"],
    subtle,
    signing: subtle,
    usages: sig
  };
}
var JWS = table({
  HS256: hmac(256),
  HS384: hmac(384),
  HS512: hmac(512),
  RS256: rsa(256),
  RS384: rsa(384),
  RS512: rsa(512),
  PS256: rsa(256, 32),
  PS384: rsa(384, 48),
  PS512: rsa(512, 64),
  ES256: ecdsa("P-256", 256),
  ES384: ecdsa("P-384", 384),
  ES512: ecdsa("P-521", 512),
  EdDSA: eddsa(),
  Ed25519: eddsa(),
  "ML-DSA-44": mldsa(44),
  "ML-DSA-65": mldsa(65),
  "ML-DSA-87": mldsa(87)
});
function jwsAlgorithm(alg) {
  const entry = typeof alg == "string" ? JWS[alg] : void 0;
  if (!entry)
    throw new JOSENotSupported(`alg ${alg} is not supported either by JOSE or your javascript runtime`);
  return entry;
}

// node_modules/jose/dist/webapi/lib/jws_verify.js
function prepareVerify(options) {
  return [options && validateAlgorithms("algorithms", options.algorithms), options?.crit];
}
function parseProtectedHeader(encodedProtectedHeader) {
  return encodedProtectedHeader === void 0 ? {} : parseJoseHeader(encodedProtectedHeader, JWSInvalid, "JWS Protected Header is invalid");
}
function encodeCompactUnencodedPayload(payload) {
  try {
    return encode(payload);
  } catch (cause) {
    throw new JWSInvalid("JWS Compact Serialization payload must use only ASCII characters", {
      cause
    });
  }
}
async function verifySignature(jws, shared, key, encodeUnencodedPayload, parsedProtected) {
  const { protected: encodedProtectedHeader, header, payload: inputPayload } = jws, protectedHeader = parsedProtected ?? parseProtectedHeader(encodedProtectedHeader);
  if (!isDisjoint(protectedHeader, header))
    throw new JWSInvalid("JWS Protected and JWS Unprotected Header Parameter names must be disjoint");
  const joseHeader = { ...protectedHeader, ...header }, b64 = validateB64(protectedHeader, validateCrit(JWSInvalid, JWS_RECOGNIZED, shared[1], protectedHeader, joseHeader)), { alg } = joseHeader;
  if (typeof alg != "string" || !alg)
    throw new JWSInvalid('JWS "alg" (Algorithm) Header Parameter missing or invalid');
  if (shared[0] && !shared[0].has(alg))
    throw new JOSEAlgNotAllowed('"alg" (Algorithm) Header Parameter value not allowed');
  if (b64) {
    if (typeof inputPayload != "string")
      throw new JWSInvalid("JWS Payload must be a string");
  } else if (typeof inputPayload != "string" && !(inputPayload instanceof Uint8Array))
    throw new JWSInvalid("JWS Payload must be a string or an Uint8Array instance");
  const signingPayload = b64 || typeof inputPayload != "string" ? inputPayload : encodeUnencodedPayload(inputPayload);
  let resolvedKey = false;
  typeof key == "function" && (key = await key(protectedHeader, jws), resolvedKey = true);
  const entry = jwsAlgorithm(alg), signingInput = concat(encodedProtectedHeader !== void 0 ? encode(encodedProtectedHeader) : new Uint8Array(), encode("."), typeof signingPayload == "string" ? shared[2] ??= encodeAsciiMember(signingPayload, "payload", JWSInvalid) : signingPayload), signature = decodeBase64url(jws.signature, "signature", JWSInvalid), verificationKey = await prepareKey(entry, key, "verify"), cryptoKey = await rawKey(verificationKey, entry.subtle, "verify");
  entry.minRsaBits && checkModulusLength(entry.alg, cryptoKey);
  let verified = false;
  try {
    verified = await crypto.subtle.verify(entry.signing, cryptoKey, signature, signingInput);
  } catch (cause) {
    throw new JWSSignatureVerificationFailed(void 0, { cause });
  }
  if (!verified)
    throw new JWSSignatureVerificationFailed();
  const result = { payload: typeof signingPayload == "string" ? decodeBase64url(signingPayload, "payload", JWSInvalid) : signingPayload };
  return encodedProtectedHeader !== void 0 && (result.protectedHeader = protectedHeader), header !== void 0 && (result.unprotectedHeader = header), resolvedKey ? [{ ...result, key: verificationKey }, b64] : [result, b64];
}
async function verifyCompact(jws, shared, key) {
  if (jws instanceof Uint8Array && (jws = decoder.decode(jws)), typeof jws != "string")
    throw new JWSInvalid("Compact JWS must be a string or Uint8Array");
  const { 0: protectedHeader, 1: payload, 2: signature, length } = jws.split(".");
  if (length !== 3)
    throw new JWSInvalid("Invalid Compact JWS");
  return verifySignature({ payload, protected: protectedHeader, signature }, shared, key, encodeCompactUnencodedPayload);
}

// node_modules/jose/dist/webapi/lib/jwt_claims_set.js
var epoch = (date) => Math.floor(date.getTime() / 1e3);
var multipliers = {
  s: 1,
  m: 60,
  h: 3600,
  d: 86400,
  w: 604800,
  y: 31557600
};
var REGEX = /^(\+|\-)? ?(\d+|\d+\.\d+) ?(seconds?|secs?|s|minutes?|mins?|m|hours?|hrs?|h|days?|d|weeks?|w|years?|yrs?|y)(?: (ago|from now))?$/i;
var checkFailed = "check_failed";
function invalidDuration() {
  throw new TypeError("Invalid time period format");
}
function secs(str) {
  typeof str != "string" && invalidDuration();
  const matched = REGEX.exec(str);
  (!matched || matched[4] && matched[1]) && invalidDuration();
  const value = parseFloat(matched[2]), durationSeconds = Math.round(value * multipliers[matched[3][0].toLowerCase()]);
  return Number.isFinite(durationSeconds) || invalidDuration(), matched[1] === "-" || matched[4] === "ago" ? -durationSeconds : durationSeconds;
}
function validateInput(label, input) {
  if (!Number.isFinite(input))
    throw new TypeError(`Invalid ${label} input`);
  return input;
}
var normalizeTyp = (value) => {
  const normalized = value.toLowerCase();
  return value.includes("/") ? normalized : `application/${normalized}`;
};
var checkAudiencePresence = (audPayload, audOption) => typeof audPayload == "string" ? audOption.includes(audPayload) : Array.isArray(audPayload) ? audOption.some((aud) => audPayload.includes(aud)) : false;
function validateNumericDate(claimsSet, claim, required = false) {
  const value = claimsSet[claim];
  if (!(value === void 0 && !required)) {
    if (typeof value != "number")
      throw new JWTClaimValidationFailed(`"${claim}" claim must be a number`, claimsSet, claim, "invalid");
    return value;
  }
}
function unexpectedClaim(claimsSet, claim) {
  throw new JWTClaimValidationFailed(`unexpected "${claim}" claim value`, claimsSet, claim, checkFailed);
}
function validateClaimsSet(protectedHeader, claimsSetBytes, options = {}) {
  let claimsSet;
  try {
    claimsSet = JSON.parse(strictDecoder.decode(claimsSetBytes));
  } catch (cause) {
    throw new JWTInvalid("JWT Claims Set must be a top-level JSON object", { cause });
  }
  if (!isObject(claimsSet))
    throw new JWTInvalid("JWT Claims Set must be a top-level JSON object");
  const { typ } = options;
  if (typ !== void 0 && (typeof protectedHeader.typ != "string" || normalizeTyp(protectedHeader.typ) !== normalizeTyp(typ)))
    throw new JWTClaimValidationFailed('unexpected "typ" JWT header value', claimsSet, "typ", checkFailed);
  const { requiredClaims = [], issuer, subject, audience, maxTokenAge } = options, presenceCheck = [...requiredClaims];
  maxTokenAge !== void 0 && presenceCheck.push("iat"), audience !== void 0 && presenceCheck.push("aud"), subject !== void 0 && presenceCheck.push("sub"), issuer !== void 0 && presenceCheck.push("iss");
  for (const claim of new Set(presenceCheck.reverse()))
    if (!Object.hasOwn(claimsSet, claim))
      throw new JWTClaimValidationFailed(`missing required "${claim}" claim`, claimsSet, claim, "missing");
  issuer !== void 0 && !(Array.isArray(issuer) ? issuer : [issuer]).includes(claimsSet.iss) && unexpectedClaim(claimsSet, "iss"), subject !== void 0 && claimsSet.sub !== subject && unexpectedClaim(claimsSet, "sub"), audience !== void 0 && !checkAudiencePresence(claimsSet.aud, typeof audience == "string" ? [audience] : audience) && unexpectedClaim(claimsSet, "aud");
  const { clockTolerance } = options;
  let tolerance = 0;
  if (typeof clockTolerance == "string")
    tolerance = secs(clockTolerance);
  else if (clockTolerance !== void 0) {
    if (typeof clockTolerance != "number")
      throw new TypeError("Invalid clockTolerance option type");
    tolerance = clockTolerance;
  }
  if (validateInput("clockTolerance option", tolerance), tolerance < 0)
    throw new TypeError("Invalid clockTolerance option input");
  const { currentDate } = options, now = validateInput("currentDate option", epoch(currentDate === void 0 ? /* @__PURE__ */ new Date() : currentDate)), iat = validateNumericDate(claimsSet, "iat", maxTokenAge !== void 0), nbf = validateNumericDate(claimsSet, "nbf");
  if (nbf !== void 0 && nbf > now + tolerance)
    throw new JWTClaimValidationFailed('"nbf" claim timestamp check failed', claimsSet, "nbf", checkFailed);
  const exp = validateNumericDate(claimsSet, "exp");
  if (exp !== void 0 && exp <= now - tolerance)
    throw new JWTExpired('"exp" claim timestamp check failed', claimsSet, "exp", checkFailed);
  if (maxTokenAge !== void 0) {
    const age = now - iat, max = validateInput("maxTokenAge option", typeof maxTokenAge == "number" ? maxTokenAge : secs(maxTokenAge));
    if (max < 0)
      throw new TypeError("Invalid maxTokenAge option input");
    if (age - tolerance > max)
      throw new JWTExpired('"iat" claim timestamp check failed (too far in the past)', claimsSet, "iat", checkFailed);
    if (age < -tolerance)
      throw new JWTClaimValidationFailed('"iat" claim timestamp check failed (it should be in the past)', claimsSet, "iat", checkFailed);
  }
  return claimsSet;
}

// node_modules/jose/dist/webapi/jwt/verify.js
async function jwtVerify(jwt, key, options) {
  const [verified, b64] = await verifyCompact(jwt, prepareVerify(options), key);
  if (!b64)
    throw new JWTInvalid("JWTs MUST NOT use unencoded payload");
  const payload = validateClaimsSet(verified.protectedHeader, verified.payload, options);
  return { ...verified, payload };
}

// node_modules/jose/dist/webapi/jwks/local.js
function isUsableJWK(jwk, entry, alg, kid) {
  const { kty, key_ops: keyOps, ext, kid: jwkKid, alg: jwkAlg, use, crv } = jwk;
  return (ext === void 0 || typeof ext == "boolean") && (keyOps === void 0 || Array.isArray(keyOps) && keyOps.every((operation, index) => typeof operation == "string" && keyOps.indexOf(operation) === index) && keyOps.includes("verify")) && entry.kty.includes(kty) && (kid === void 0 || typeof kid == "string" && kid === jwkKid) && (jwkAlg === void 0 ? kty !== "AKP" : alg === jwkAlg) && (use === void 0 || use === "sig") && (!entry.crv || crv === entry.crv);
}
async function importWithAlgCache(cache2, jwk, entry) {
  const cached = cache2.get(jwk) || cache2.set(jwk, {}).get(jwk), { alg } = entry;
  if (cached[alg] === void 0) {
    const pending = jwkToKey(entry, jwk, true).then((key) => {
      if (key.type !== "public")
        throw new JWKSInvalid("JSON Web Key Set members must be public keys");
      return cached[alg] = key, key;
    }).catch((error2) => {
      throw cached[alg] === pending && delete cached[alg], error2;
    });
    cached[alg] = pending;
  }
  return cached[alg];
}
function createLocalJWKSet(jwks) {
  let snapshot;
  try {
    snapshot = structuredClone(jwks);
  } catch (cause) {
    throw new JWKSInvalid("JSON Web Key Set malformed", { cause });
  }
  if (!isJwkSet(snapshot))
    throw new JWKSInvalid("JSON Web Key Set malformed");
  const metadata = snapshot.keys.map((jwk) => {
    const normalized = snapshotJwk(jwk);
    return Array.isArray(normalized.key_ops) && (normalized.key_ops = [...normalized.key_ops]), normalized;
  }), cached = /* @__PURE__ */ new WeakMap();
  return Object.defineProperty(async (protectedHeader, token) => {
    const { alg, kid } = { ...protectedHeader, ...token?.header }, entry = typeof alg == "string" ? JWS[alg] : void 0;
    if (!entry || entry.secret)
      throw new JOSENotSupported('Unsupported "alg" value for a JSON Web Key Set');
    const candidates = snapshot.keys.filter((_, index) => isUsableJWK(metadata[index], entry, alg, kid)), { 0: jwk, length } = candidates;
    if (!length)
      throw new JWKSNoMatchingKey();
    if (length !== 1) {
      const error2 = new JWKSMultipleMatchingKeys();
      throw error2[Symbol.asyncIterator] = async function* () {
        for (const jwk2 of candidates)
          try {
            yield await importWithAlgCache(cached, jwk2, entry);
          } catch {
          }
      }, error2;
    }
    return importWithAlgCache(cached, jwk, entry);
  }, "jwks", {
    value: () => structuredClone(snapshot)
  });
}

// node_modules/jose/dist/webapi/jwks/remote.js
function isCloudflareWorkers() {
  return typeof WebSocketPair < "u" || typeof navigator < "u" && navigator.userAgent === "Cloudflare-Workers" || typeof EdgeRuntime < "u" && EdgeRuntime === "vercel";
}
var USER_AGENT;
(typeof navigator > "u" || !navigator.userAgent?.startsWith?.("Mozilla/5.0 ")) && (USER_AGENT = "jose/v6.2.17");
var customFetch = /* @__PURE__ */ Symbol();
async function fetchJwks(url, headers, signal, fetchImpl = fetch) {
  const response = await fetchImpl(url, {
    method: "GET",
    signal,
    redirect: "manual",
    headers
  }).catch((err) => {
    throw err.name === "TimeoutError" ? new JWKSTimeout(void 0, { cause: err }) : err;
  });
  if (response.status !== 200)
    throw new JOSEError("Expected 200 OK from the JSON Web Key Set HTTP response");
  try {
    return await response.json();
  } catch (cause) {
    throw new JOSEError("Failed to parse the JSON Web Key Set HTTP response as JSON", { cause });
  }
}
var jwksCache = /* @__PURE__ */ Symbol();
function isFreshFor(timestamp, duration) {
  return Number.isFinite(timestamp) && Date.now() < timestamp + duration;
}
function validateDuration(value, fallback, option) {
  if (Number.isNaN(value))
    throw new TypeError(`"${option}" option must not be NaN`);
  if (typeof value == "number" && value < 0)
    throw new TypeError(`"${option}" option must not be negative`);
  return typeof value == "number" ? value : fallback;
}
function createRemoteJWKSet(url, options) {
  if (!(url instanceof URL))
    throw new TypeError("url must be an instance of URL");
  const href = new URL(url.href).href, opts = options ?? {}, timeoutOption = opts.timeoutDuration;
  if (typeof timeoutOption == "number" && (!Number.isInteger(timeoutOption) || timeoutOption < 0))
    throw new TypeError('"timeoutDuration" option must be a non-negative integer');
  const timeoutDuration = typeof timeoutOption == "number" ? timeoutOption : 5e3, cooldownDuration = validateDuration(opts.cooldownDuration, 3e4, "cooldownDuration"), cacheMaxAge = validateDuration(opts.cacheMaxAge, 6e5, "cacheMaxAge"), headers = new Headers(opts.headers);
  USER_AGENT && !headers.has("User-Agent") && headers.set("User-Agent", USER_AGENT), headers.has("accept") || headers.set("accept", "application/json, application/jwk-set+json");
  const fetchImpl = opts[customFetch], cache2 = opts[jwksCache];
  let jwksTimestamp, pendingFetch, reloadSequence = 0, appliedSequence = 0, local;
  if (cache2 && typeof cache2 == "object") {
    const { uat, jwks } = cache2;
    isFreshFor(uat, cacheMaxAge) && isJwkSet(jwks) && (jwksTimestamp = uat, local = createLocalJWKSet(jwks));
  }
  const reload = async () => {
    if (pendingFetch && isCloudflareWorkers() && (pendingFetch = void 0), !pendingFetch) {
      const sequence = ++reloadSequence, current = pendingFetch = fetchJwks(href, headers, AbortSignal.timeout(timeoutDuration), fetchImpl).then((json2) => {
        const next = createLocalJWKSet(json2);
        if (sequence <= appliedSequence)
          return;
        local = next;
        const updatedAt = Date.now();
        cache2 && (cache2.uat = updatedAt, cache2.jwks = json2), jwksTimestamp = updatedAt, appliedSequence = sequence;
      }).finally(() => {
        pendingFetch === current && (pendingFetch = void 0);
      });
    }
    await pendingFetch;
  };
  return Object.defineProperties(async (protectedHeader, token) => {
    (!local || !isFreshFor(jwksTimestamp, cacheMaxAge)) && await reload();
    try {
      return await local(protectedHeader, token);
    } catch (err) {
      if (err instanceof JWKSNoMatchingKey && !isFreshFor(jwksTimestamp, cooldownDuration))
        return await reload(), local(protectedHeader, token);
      throw err;
    }
  }, {
    coolingDown: {
      get: () => isFreshFor(jwksTimestamp, cooldownDuration),
      enumerable: true
    },
    fresh: {
      get: () => isFreshFor(jwksTimestamp, cacheMaxAge),
      enumerable: true
    },
    reload: {
      value: reload,
      enumerable: true
    },
    reloading: {
      get: () => !!pendingFetch,
      enumerable: true
    },
    jwks: {
      value: () => local?.jwks(),
      enumerable: true
    }
  });
}

// phase6-build/worker.mjs
var BODY_MAX = 16 * 1024 * 1024;
var ID_RE = /^[a-zA-Z0-9-]{8,100}$/;
var TE = new TextEncoder();
function json(value, status = 200, additional = {}) {
  return new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff", "Referrer-Policy": "no-referrer", ...additional } });
}
function error(message2, status = 400) {
  return json({ error: message2 }, status);
}
function ready(env) {
  return !!(env.CAMPAIGN_DB && env.SSO_DB && env.FIREBASE_PROJECT_ID === "dnd-destiny" && env.CLOUD_SYNC_ENABLED === "true");
}
function hex(bytes) {
  return [...bytes].map((b) => b.toString(16).padStart(2, "0")).join("");
}
async function sha256(value) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", TE.encode(value))));
}
function strictOrigin(req) {
  const origin = req.headers.get("Origin");
  const site = req.headers.get("Sec-Fetch-Site");
  return !!origin && origin === new URL(req.url).origin && (!site || site === "same-origin");
}
async function bodyJSON(req) {
  const n = Number(req.headers.get("Content-Length") || 0);
  if (n > BODY_MAX) return null;
  const text = await req.text();
  if (text.length > BODY_MAX) return null;
  try {
    const parsed = JSON.parse(text);
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : null;
  } catch (_) {
    return null;
  }
}
var googleKeys = createRemoteJWKSet(new URL("https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com"));
async function verifyIdentity(token, projectId, keySet = googleKeys) {
  const { payload: p } = await jwtVerify(token, keySet, { algorithms: ["RS256"], issuer: "https://securetoken.google.com/" + projectId, audience: projectId, requiredClaims: ["exp", "iat", "sub", "auth_time"] });
  const now = Math.floor(Date.now() / 1e3);
  if (typeof p.sub !== "string" || !p.sub.length || p.sub.length > 128 || !Number.isFinite(p.iat) || p.iat > now || !Number.isFinite(p.auth_time) || p.auth_time > now || p.auth_time < 0) throw Error("invalid-identity");
  return { id: "firebase:" + projectId + ":" + p.sub, uid: p.sub, email: typeof p.email === "string" ? p.email : "", sid: p.vanguard_sid };
}
async function currentAccount(req, env) {
  const header = req.headers.get("Authorization") || "";
  if (!header.startsWith("Bearer ") || header.length > 16384) return null;
  try {
    const a = await verifyIdentity(header.slice(7), env.FIREBASE_PROJECT_ID);
    if (!env.SSO_DB || typeof a.sid !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(a.sid)) return null;
    const row = await env.SSO_DB.prepare('SELECT sid FROM sso_sessions WHERE sid=? AND uid=? AND revoked=0 AND expires_at>?').bind(a.sid,a.uid,Date.now()).first();
    return row ? a : null;
  } catch (_) {
    return null;
  }
}
async function limiter(db, key, cap, windowMs) {
  const now = Date.now(), reset = now + windowMs;
  const row = await db.prepare("INSERT INTO rate_limits(key,counter,reset_at) VALUES(?,1,?) ON CONFLICT(key) DO UPDATE SET counter=CASE WHEN reset_at<? THEN 1 ELSE counter+1 END, reset_at=CASE WHEN reset_at<? THEN excluded.reset_at ELSE reset_at END RETURNING counter").bind(key, reset, now, now).first();
  return Number(row?.counter || 999) <= cap;
}
// Director Preview 17: use the existing production CAMPAIGN_DB schema.
// Revisioned snapshots are split into bounded chunks. A pointer is published only
// after every chunk has been committed; stale writes cannot replace a newer pointer.
// No new storage binding, bucket, or destructive schema migration is required.
async function boundedJSON(req){
  const size=Number(req.headers.get('Content-Length')||0);
  if(size>BODY_MAX)return {error:'campaign-too-large',status:413};
  if(!req.body)return {error:'missing-campaign',status:400};
  const reader=req.body.getReader(), chunks=[]; let bytes=0;
  try{while(true){const {done,value}=await reader.read();if(done)break;bytes+=value.byteLength;if(bytes>BODY_MAX){await reader.cancel();return {error:'campaign-too-large',status:413};}chunks.push(value);}}
  finally{reader.releaseLock();}
  const raw=new Uint8Array(bytes);let offset=0;for(const c of chunks){raw.set(c,offset);offset+=c.byteLength;}
  try{return {data:JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw))};}catch{return {error:'invalid-json',status:400};}
}
function validCampaign(c,id){return !!c&&typeof c==='object'&&!Array.isArray(c)&&c.id===id&&typeof c.name==='string'&&c.name.trim().length>0&&c.name.length<=100&&Array.isArray(c.sessions)&&c.setup&&Number.isInteger(c.setup.version)&&c.setup.version>=1&&c.setup.version<=32&&Array.isArray(c.setup.maps)&&typeof c.deleted==='boolean'&&typeof c.archived==='boolean';}

// Release 9.3.0: validate new writes before staging any campaign chunks.
const directorSchema={"builtins":["cosmodrome","titan","mercury","io","mars","tangled-shore","europa","nessus","edz","dreadnaught","venus","plaguelands","europa-legacy-r8"],"icons":["lost_sector","beacon","landing","relay","event","world_event","transmat","scan","launcher"],"dirs":{"titan":{"size":[1893,1120],"ids":["TIT-SINKING-DOCKS","TIT-SIRENS-WATCH","TIT-THE-RIG","TIT-SOLARIUM","TIT-TIDAL-ANCHOR","TIT-ARBORETUM","TIT-FESTERING-HALLS"]},"mercury":{"size":[785,948],"ids":["MER-FIELDS-OF-GLASS"]},"io":{"size":[1307,1078],"ids":["IO-LOST-OASIS","IO-GIANTS-SCAR","IO-THE-RUPTURE","IO-TERRABASE-CHARON","IO-SPINE-BURROWS","IO-THE-WRAITH-MINES"]},"mars":{"size":[1137,1179],"ids":["MAR-GLACIAL-DRIFT","MAR-BRAYTECH-FUTURESCAPE","local-e4082ef9-178f-4e3e-9b20-e6b99208b253","local-fdaff13e-08c5-4d57-af6f-ea65dcb88299"]},"tangled-shore":{"size":[1450,1173],"ids":["TS-SORIKS-CUT","TS-JETSAM-OF-SATURN","TS-THIEVES-LANDING","TS-FOUR-HORN-GULCH","local-f21ebf31-afe4-4d01-88ee-6e0e11c66a60","local-3e954086-97f8-4a51-b951-d29255864eda"]},"europa":{"size":[1423,1105],"ids":["EUR-EVENTIDE-RUINS","EUR-CADMUS-RIDGE","EUR-ASTERION-ABYSS","EUR-CHARONS-CROSSING","EUR-BRAY-EXOSCIENCE","EUR-NEXUS"]},"nessus":{"size":[1505,1080],"ids":["NES-THE-TANGLE","NES-WATCHERS-GRAVE","NES-ARTIFACTS-EDGE","NES-HALLOWS","NES-EXODUS-BLACK","NES-THE-CISTERN","NES-GLADE-OF-ECHOES","local-04f2acbd-6272-4c1f-809d-5cc5314a69ea"]},"edz":{"size":[1640,1467],"ids":["EDZ-SUNKEN-ISLES","EDZ-FIREBASE-HADES","EDZ-THE-GULCH","EDZ-THE-SLUDGE","EDZ-WINDING-COVE","EDZ-OUTSKIRTS","EDZ-TROSTLAND","EDZ-SALT-MINES","EDZ-THE-TUNNELS","local-563c6470-2505-4e3f-9dc5-149fe6f1ea67"]},"dreadnaught":{"size":[1448,1086],"ids":["DRN-HULL-BREACH","DRN-THE-BRIDGE","DRN-THE-NARTHEX","DRN-GATEWAY","DRN-MAUSOLEUM","DRN-THE-FOUNTS","DRN-COURT-OF-ORYX","DRN-ALTAR-OF-ORYX","DRN-THE-ASYLUM"]},"venus":{"size":[1000,563],"ids":["VEN-THE-CINDERS","VEN-WINTERS-LAIR","VEN-THE-TERMINUS","VEN-THE-CITADEL","VEN-ENDLESS-STEPS","VEN-ISHTAR-ACADEMY","VEN-THE-SHATTERED-COAST"]},"plaguelands":{"size":[1536,1024],"ids":["PL-LORDS-WATCH","PL-BUNKER-TRIGLAV","PL-FORGOTTEN-PASS","PL-ARCHONS-KEEP","PL-FOUNDRY-113","PL-GIANTS-HUSK"]},"cosmodrome":{"size":[1396,1174],"ids":["forgotten-shore","skywatch","mothyards","the-steppes","dock-13-divide"]},"europa-legacy-r8":{"size":[1897,1700],"ids":["EUR-EVENTIDE-RUINS","EUR-CADMUS-RIDGE","EUR-ASTERION-ABYSS","EUR-CHARONS-CROSSING","EUR-BEYOND"]}},"retired":{"io":["IO-WARMIND-VAULT-JYS-2"],"venus":["VEN-EMBER-CAVES","VEN-HEADLANDS","VEN-WAKING-RUINS"],"europa":["EUR-TECHNOCRATS-IRON","EUR-GALES-WATCH","EUR-KELLS-RISING","EUR-CREATION","EUR-ETERNITY","EUR-GLASSWAY","EUR-WELL-OF-INFINITUDE","EUR-RIIS-REBORN-APPROACH","EUR-BEYOND"],"plaguelands":["PL-DOOMED-SEA"]},"custom":{"c34a4e21-c06f-40a0-980c-46273e5f5cbe":{"size":[1024,958],"ids":["local-e9ad9259-da72-4f9e-a206-977e42c0dd38"]}},"oldEuropa":{"size":[1575,1223],"ids":["EUR-EVENTIDE-RUINS","EUR-CADMUS-RIDGE","EUR-ASTERION-ABYSS","EUR-CHARONS-CROSSING","EUR-BEYOND","EUR-RIIS-REBORN-APPROACH","EUR-BRAY-EXOSCIENCE","EUR-NEXUS"]},"oldDreadnaught":{"size":[1452,841],"ids":["DRN-HULL-BREACH","DRN-THE-BRIDGE","DRN-THE-NARTHEX","DRN-GATEWAY","DRN-MAUSOLEUM","DRN-THE-FOUNTS","DRN-COURT-OF-ORYX","DRN-ALTAR-OF-ORYX","DRN-THE-ASYLUM"]}};
function directorValidPoints(points,size){
 const [w,h]=size;if(!Array.isArray(points)||points.length<3||points.length>2000||points.some(p=>!Array.isArray(p)||p.length!==2||p.some(v=>typeof v!=='number'||!Number.isFinite(v))||p[0]<0||p[1]<0||p[0]>w||p[1]>h))return false;
 let area=0;for(let i=0;i<points.length;i++){const a=points[i],b=points[(i+1)%points.length];area+=a[0]*b[1]-a[1]*b[0];}if(Math.abs(area)<=10)return false;
 const n=points.length;const cross=(a,b,c)=>(b[0]-a[0])*(c[1]-a[1])-(b[1]-a[1])*(c[0]-a[0]);
 const on=(a,b,c)=>Math.abs(cross(a,b,c))<1e-7&&c[0]>=Math.min(a[0],b[0])-1e-7&&c[0]<=Math.max(a[0],b[0])+1e-7&&c[1]>=Math.min(a[1],b[1])-1e-7&&c[1]<=Math.max(a[1],b[1])+1e-7;
 for(let i=0;i<n;i++){const a=points[i],b=points[(i+1)%n];if(Math.hypot(a[0]-b[0],a[1]-b[1])<.01)return false;for(let k=i+2;k<n;k++){if(i===0&&k===n-1)continue;const c=points[k],d=points[(k+1)%n];if(Math.max(a[0],b[0])+1e-7<Math.min(c[0],d[0])||Math.max(c[0],d[0])+1e-7<Math.min(a[0],b[0])||Math.max(a[1],b[1])+1e-7<Math.min(c[1],d[1])||Math.max(c[1],d[1])+1e-7<Math.min(a[1],b[1]))continue;const ab1=cross(a,b,c),ab2=cross(a,b,d),cd1=cross(c,d,a),cd2=cross(c,d,b);if((ab1*ab2<0&&cd1*cd2<0)||on(a,b,c)||on(a,b,d)||on(c,d,a)||on(c,d,b))return false;}}
 return true;
}
const directorObject=v=>!!v&&typeof v==='object'&&!Array.isArray(v);
// The client converts optional text to strings; reject values that would throw.
const directorText=v=>{try{String(v||'');return true;}catch{return false;}};
const directorImage=/^data:image\/(?:png|jpeg|webp);base64,[A-Za-z0-9+/=]+$/;
const directorRegionId=/^[a-zA-Z0-9-]{1,120}$/;
const directorLocalRegion=/^local-[a-zA-Z0-9-]{8,100}$/;
const directorCustomType=/^custom-[a-zA-Z0-9-]{8,100}$/;
function directorMapValid(map,version){
 if(!directorObject(map)||typeof map.id!=='string'||!/^[a-zA-Z0-9-]+$/.test(map.id)||typeof map.name!=='string'||!map.name.trim()||!Array.isArray(map.markers))return false;
 if(map.image===null?!directorSchema.builtins.includes(map.id):typeof map.image!=='string'||!directorImage.test(map.image))return false;
 const size=Array.isArray(map.referenceSize)&&map.referenceSize.length===2&&map.referenceSize.every(v=>Number.isFinite(v)&&v>=1&&v<=30000)?map.referenceSize:[1000,1000];
 const master=Object.hasOwn(directorSchema.custom,map.id)?directorSchema.custom[map.id]:null;
 const dir=map.image?(master&&master.size[0]===size[0]&&master.size[1]===size[1]?master:{size,ids:[]}):map.id==='europa'&&version<27?directorSchema.oldEuropa:map.id==='dreadnaught'&&version<26?directorSchema.oldDreadnaught:directorSchema.dirs[map.id];
 const validTypes=new Set(directorSchema.icons);
 if(directorObject(map.customTypes))for(const [id,t] of Object.entries(map.customTypes).slice(0,100))if(directorCustomType.test(id)&&typeof t?.label==='string'&&t.label.trim()&&typeof t.src==='string'&&t.src.length<100000&&/^data:image\/png;base64,[A-Za-z0-9+/=]+$/.test(t.src))validTypes.add(id);
 const markers=new Set();for(const m of map.markers){if(!directorObject(m)||typeof m.id!=='string'||markers.has(m.id)||!validTypes.has(m.type)||!Number.isFinite(m.x)||!Number.isFinite(m.y)||m.x<0||m.x>1||m.y<0||m.y>1||typeof m.title!=='string'||typeof m.visible!=='boolean'||![m.notes,m.code,m.area].every(directorText))return false;markers.add(m.id);}
 if(map.locationNotes!==undefined&&(!directorObject(map.locationNotes)||Object.entries(map.locationNotes).some(([k,v])=>!directorRegionId.test(k)||typeof v!=='string'||v.length>20000)))return false;
 if(map.fog!==undefined){const f=map.fog;if(!directorObject(f)||typeof f.enabled!=='boolean'||typeof f.background!=='boolean'||!Array.isArray(f.revealed)||f.revealed.length>500||f.revealed.some(id=>typeof id!=='string'||!directorRegionId.test(id)))return false;}
 if(map.grid!==undefined){const g=map.grid;if(!directorObject(g)||!Number.isFinite(g.cell)||g.cell<0.00001||g.cell>30000||!Number.isFinite(g.x)||!Number.isFinite(g.y)||Math.abs(g.x)>30000||Math.abs(g.y)>30000||typeof g.show!=='boolean'||(g.angle!==undefined&&!Number.isFinite(g.angle))||(g.shape!==undefined&&!['square','hex'].includes(g.shape)))return false;}
 const ids=new Set(dir?.ids||[]),retired=new Set(Object.hasOwn(directorSchema.retired,map.id)?directorSchema.retired[map.id]:[]),dimensions=dir?.size||[1,1];
 if(dir&&map.regionOverrides!==undefined){if(!directorObject(map.regionOverrides)||Object.keys(map.regionOverrides).length>250)return false;for(const [id,o] of Object.entries(map.regionOverrides)){const original=ids.has(id)||retired.has(id);if(!directorObject(o)||(!original&&!directorLocalRegion.test(id))||!directorValidPoints(o.points,dimensions)||(!original&&(typeof o.title!=='string'||!o.title.trim()||o.title.length>100)))return false;ids.add(id);}}
 if(map.deletedRegions!==undefined&&(!Array.isArray(map.deletedRegions)||map.deletedRegions.length>500||map.deletedRegions.some(id=>typeof id!=='string'||(!ids.has(id)&&!retired.has(id)))))return false;
 if(map.regionLabels!==undefined){if(!directorObject(map.regionLabels)||Object.keys(map.regionLabels).length>500)return false;for(const [id,p] of Object.entries(map.regionLabels)){if((!ids.has(id)&&!retired.has(id))||!Array.isArray(p)||p.length!==2||!p.every(Number.isFinite)||p[0]<0||p[1]<0||p[0]>dimensions[0]||p[1]>dimensions[1])return false;}}
 return true;
}
function directorValidNewCampaign(c,id){
 if(!validCampaign(c,id)||!directorObject(c.setup)||(c.setup.version<21&&!c.setup.maps.length)||c.sessions.some(s=>!directorObject(s)||typeof s.title!=='string'||![s.date,s.description].every(directorText))||![c.description,c.roster,c.notes].every(directorText))return false;
 const ids=new Set();for(const map of c.setup.maps){if(!directorMapValid(map,c.setup.version)||ids.has(map.id))return false;ids.add(map.id);}return true;
}
const CHUNK_CHARS=250000, BATCH_BYTES=750000;
async function lookup(db,uid,id){return db.prepare('SELECT revision,updated_at FROM campaigns WHERE account_id=? AND id=?').bind(uid,id).first();}
async function campaignList(db,uid){const rows=await db.prepare('SELECT id,revision,updated_at FROM campaigns WHERE account_id=? ORDER BY updated_at DESC').bind(uid).all();return json({campaigns:(rows.results||[]).map(r=>({id:r.id,revision:r.revision,updatedAt:r.updated_at}))});}
async function snapshot(db,uid,id){
 // A single query captures both the current pointer and all its chunks.
 const rows=(await db.prepare('SELECT c.revision,c.updated_at,p.part,p.payload FROM campaigns c LEFT JOIN campaign_chunks p ON p.account_id=c.account_id AND p.id=c.id AND p.revision=c.revision WHERE c.account_id=? AND c.id=? ORDER BY p.part').bind(uid,id).all()).results||[];
 if(!rows.length)return null;
 if(rows.some((r,i)=>r.part!==i||typeof r.payload!=='string'))throw Error('cloud-snapshot-incomplete');
 const payload=rows.map(r=>r.payload).join('');
 let campaign;try{campaign=JSON.parse(payload)}catch{throw Error('invalid-cloud-snapshot')}
 if(!directorValidNewCampaign(campaign,id))throw Error('invalid-cloud-snapshot');
 return {id,revision:rows[0].revision,updatedAt:rows[0].updated_at,campaign,payload};
}
async function getCampaign(env,uid,id){
 try{const saved=await snapshot(env.CAMPAIGN_DB,uid,id);if(!saved)return error('campaign-not-found',404);const {payload,...result}=saved;return json(result);}
 catch(e){if(['cloud-snapshot-incomplete','invalid-cloud-snapshot'].includes(e.message))return error(e.message,503);throw e;}
}
function splitPayload(payload){
 const parts=[];for(let i=0;i<payload.length;){let end=Math.min(payload.length,i+CHUNK_CHARS);
  // Never split a UTF-16 surrogate pair: D1 serializes each string independently.
  if(end<payload.length&&payload.charCodeAt(end-1)>=0xD800&&payload.charCodeAt(end-1)<=0xDBFF&&payload.charCodeAt(end)>=0xDC00&&payload.charCodeAt(end)<=0xDFFF)end--;
  parts.push(payload.slice(i,end));i=end;
 }return parts;
}
async function removeUnpublished(db,uid,id,revision){
 // The NOT EXISTS guard also handles uncertain network acknowledgements safely.
 await db.prepare('DELETE FROM campaign_chunks WHERE account_id=? AND id=? AND revision=? AND NOT EXISTS (SELECT 1 FROM campaigns WHERE account_id=? AND id=? AND revision=?)').bind(uid,id,revision,uid,id,revision).run();
}
// Only record revisions that were observed as current and successfully superseded.
// Never guess whether an unclassified historical chunk belongs to an in-flight upload.
// Keep current + two tracked predecessors; cleanup failure must never fail an acknowledged save.
async function maintainPublishedHistory(db,uid,id,old){
 if(!old)return;
 try{
  await db.prepare('CREATE TABLE IF NOT EXISTS director_superseded_revisions (account_id TEXT NOT NULL,id TEXT NOT NULL,revision TEXT NOT NULL,replaced_at INTEGER NOT NULL,PRIMARY KEY(account_id,id,revision))').run();
  await db.batch([
   db.prepare('INSERT OR IGNORE INTO director_superseded_revisions(account_id,id,revision,replaced_at) VALUES(?,?,?,?)').bind(uid,id,old.revision,Date.now()),
   db.prepare('DELETE FROM campaign_chunks WHERE account_id=? AND id=? AND revision IN (SELECT revision FROM director_superseded_revisions WHERE account_id=? AND id=? ORDER BY replaced_at DESC,revision DESC LIMIT 8 OFFSET 2) AND NOT EXISTS (SELECT 1 FROM campaigns c WHERE c.account_id=campaign_chunks.account_id AND c.id=campaign_chunks.id AND c.revision=campaign_chunks.revision)').bind(uid,id,uid,id),
   db.prepare('DELETE FROM director_superseded_revisions WHERE account_id=? AND id=? AND NOT EXISTS (SELECT 1 FROM campaign_chunks p WHERE p.account_id=director_superseded_revisions.account_id AND p.id=director_superseded_revisions.id AND p.revision=director_superseded_revisions.revision) AND NOT EXISTS (SELECT 1 FROM campaigns c WHERE c.account_id=director_superseded_revisions.account_id AND c.id=director_superseded_revisions.id AND c.revision=director_superseded_revisions.revision)').bind(uid,id)
  ]);
 }catch{console.warn('Director history maintenance deferred');}
}
async function putCampaign(req,env,uid,id){
 const incoming=await boundedJSON(req);if(incoming.error)return error(incoming.error,incoming.status);
 const c=incoming.data?.campaign,base=incoming.data?.baseRevision;
 if(!validCampaign(c,id)||!(base===null||(typeof base==='string'&&ID_RE.test(base))))return error('invalid-campaign-or-revision');
 if(!directorValidNewCampaign(c,id))return error('invalid-campaign-data');
 const db=env.CAMPAIGN_DB,old=await lookup(db,uid,id),payload=JSON.stringify(c);
 if((old?.revision??null)!==base){
  // If the previous response was lost but the identical snapshot was committed,
  // acknowledge that existing revision rather than presenting a false conflict.
  if(old){try{const prior=await snapshot(db,uid,id);if(prior?.payload===payload)return json({revision:prior.revision,updatedAt:prior.updatedAt});}catch(e){if(!['cloud-snapshot-incomplete','invalid-cloud-snapshot'].includes(e.message))throw e;}}
  return error('cloud-revision-conflict',409);
 }
 if(!old){const n=await db.prepare('SELECT COUNT(*) AS count FROM campaigns WHERE account_id=?').bind(uid).first();if(Number(n?.count||0)>=100)return error('campaign-limit-reached',413);}
 const revision=crypto.randomUUID(),now=Date.now(),parts=splitPayload(payload);
 try{
  // Bounded batches avoid giant D1 request envelopes while keeping chunk rows
  // well under D1's 2MB row limit, even with multi-byte text.
  let batch=[],bytes=0;
  for(let i=0;i<parts.length;i++){
   const part=parts[i],size=TE.encode(JSON.stringify(part)).byteLength;
   if(batch.length&&bytes+size>BATCH_BYTES){await db.batch(batch);batch=[];bytes=0;}
   batch.push(db.prepare('INSERT INTO campaign_chunks(account_id,id,revision,part,payload) VALUES(?,?,?,?,?)').bind(uid,id,revision,i,part));bytes+=size;
  }
  if(batch.length)await db.batch(batch);
  // A single conditional statement publishes the immutable snapshot. The old
  // revision is retained until a later successful publication makes it eligible for maintenance.
  let result;
  if(base===null)result=await db.prepare('INSERT OR IGNORE INTO campaigns(account_id,id,revision,updated_at) SELECT ?,?,?,? WHERE (SELECT COUNT(*) FROM campaigns WHERE account_id=?)<100').bind(uid,id,revision,now,uid).run();
  else result=await db.prepare('UPDATE campaigns SET revision=?,updated_at=? WHERE account_id=? AND id=? AND revision=?').bind(revision,now,uid,id,base).run();
  if(!(result.meta?.changes>0)){try{await removeUnpublished(db,uid,id,revision)}catch{}return error('cloud-revision-conflict',409);}
  await maintainPublishedHistory(db,uid,id,old);
  return json({revision,updatedAt:now},base===null?201:200);
 }catch(e){try{await removeUnpublished(db,uid,id,revision)}catch{}throw e;}
}
async function health(env){
 const missing=[];if(!env.CAMPAIGN_DB)missing.push('CAMPAIGN_DB');if(!env.SSO_DB)missing.push('SSO_DB');if(env.FIREBASE_PROJECT_ID!=='dnd-destiny')missing.push('FIREBASE_PROJECT_ID');if(env.CLOUD_SYNC_ENABLED!=='true')missing.push('CLOUD_SYNC_ENABLED');
 if(missing.length)return json({ready:false,version:'9.3.1',storage:'D1',missing});
 try{await env.CAMPAIGN_DB.batch([env.CAMPAIGN_DB.prepare('SELECT account_id,id,revision,updated_at FROM campaigns LIMIT 0'),env.CAMPAIGN_DB.prepare('SELECT account_id,id,revision,part,payload FROM campaign_chunks LIMIT 0')]);await env.SSO_DB.prepare('SELECT sid,uid,revoked,expires_at FROM sso_sessions LIMIT 0').all();return json({ready:true,version:'9.3.1',storage:'D1'});}
 catch{return json({ready:false,version:'9.3.1',storage:'D1',error:'database-schema-unavailable'});}
}
async function handleDirector(req,env){
 const path=new URL(req.url).pathname;
 if(req.method==='GET'&&path==='/api/health')return health(env);
 if(!ready(env))return error('cloud-sync-not-configured',503);
 if(!['GET','PUT'].includes(req.method))return error('method-not-allowed',405);
 if(req.method==='PUT'&&!strictOrigin(req))return error('cross-origin-request-denied',403);
 const a=await currentAccount(req,env);if(!a)return error('sign-in-required',401);
 if(path==='/api/me'&&req.method==='GET')return json({signedIn:true,uid:a.uid,email:a.email});
 if(path==='/api/campaigns'&&req.method==='GET')return campaignList(env.CAMPAIGN_DB,a.id);
 const match=/^\/api\/campaigns\/([a-zA-Z0-9-]{8,100})$/.exec(path);if(!match)return error('not-found',404);
 if(req.method==='GET')return getCampaign(env,a.id,match[1]);
 // This additive table is initialized on the first authorized upload. Existing
 // campaigns/chunks and the separate SSO database are never migrated or reset.
 await env.CAMPAIGN_DB.prepare('CREATE TABLE IF NOT EXISTS rate_limits (key TEXT PRIMARY KEY, counter INTEGER NOT NULL, reset_at INTEGER NOT NULL)').run();
 if(!await limiter(env.CAMPAIGN_DB,'director-writes:'+a.id,300,3600000))return error('too-many-requests',429);
 return putCampaign(req,env,a.id,match[1]);
}
export default {async fetch(req,env){try{if(new URL(req.url).pathname.startsWith('/api/'))return await handleDirector(req,env);return env.ASSETS.fetch(req);}catch(e){console.error('Director API failure',e?.name||'Error');return error('cloud-service-error',500);}}};
