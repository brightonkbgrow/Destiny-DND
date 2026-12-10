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


// Vanguard SSO broker; all secrets are server-side Pages bindings.
const SSO_PROJECT = 'dnd-destiny';
const SSO_HUB = 'https://destiny-dnd.pages.dev';
const SSO_ORIGINS = [SSO_HUB,'https://destiny-dnd-guardian.pages.dev','https://destiny-dnd-guardian-staging.pages.dev','https://destiny-dnd-interactive-map.pages.dev'];
const ssoKeys = createRemoteJWKSet(new URL('https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com'));
const ssoEncoder = new TextEncoder();
const ssoB64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const ssoRandom = () => ssoB64(crypto.getRandomValues(new Uint8Array(32)));
const ssoHash = async v => ssoB64(await crypto.subtle.digest('SHA-256',ssoEncoder.encode(v)));
const ssoOpaque = v => typeof v==='string' && /^[A-Za-z0-9_-]{43}$/.test(v);
function ssoSettings(env) {
  const hub = env.SSO_HUB_ORIGIN || SSO_HUB;
  const origins = env.SSO_ALLOWED_ORIGINS ? env.SSO_ALLOWED_ORIGINS.split(',').map(x=>x.trim()) : SSO_ORIGINS;
  if (!origins.includes(hub) || origins.some(x=>{try{return new URL(x).origin!==x || !x.startsWith('https://');}catch{return true;}})) throw Error('bad-sso-origins');
  return {hub,origins};
}
async function ssoIdentity(req) {
  const token=req.headers.get('Authorization')||'';
  if (!token.startsWith('Bearer ') || token.length>16384) return null;
  try {
    const {payload:p}=await jwtVerify(token.slice(7),ssoKeys,{algorithms:['RS256'],issuer:'https://securetoken.google.com/'+SSO_PROJECT,audience:SSO_PROJECT,requiredClaims:['exp','iat','sub','auth_time']});
    const now=Math.floor(Date.now()/1000);
    if(typeof p.sub!=='string'||!p.sub.length||p.sub.length>128||!Number.isFinite(p.iat)||p.iat>now||!Number.isFinite(p.auth_time)||p.auth_time>now||p.auth_time<0)return null;
    return {uid:p.sub,sid:p.vanguard_sid,provider:p.firebase?.sign_in_provider,authTime:p.auth_time};
  } catch(e) {if(['ERR_JWT_EXPIRED','ERR_JWT_CLAIM_VALIDATION_FAILED','ERR_JWS_INVALID','ERR_JWT_INVALID','ERR_JWS_SIGNATURE_VERIFICATION_FAILED','ERR_JOSE_ALG_NOT_ALLOWED'].includes(e?.code))return null;throw e;}
}
async function ssoActive(db,sid,uid){
  if(!ssoOpaque(sid))return false;
  return !!(await db.prepare('SELECT sid FROM sso_sessions WHERE sid=? AND uid=? AND revoked=0 AND expires_at>?').bind(sid,uid,Date.now()).first());
}
async function ssoSigner(env){
  const sa=JSON.parse(env.SSO_FIREBASE_SERVICE_ACCOUNT);
  if(sa.project_id!==SSO_PROJECT||typeof sa.client_email!=='string'||typeof sa.private_key!=='string')throw Error('invalid-signer');
  const raw=Uint8Array.from(atob(sa.private_key.replace(/-----BEGIN PRIVATE KEY-----|-----END PRIVATE KEY-----|\s/g,'')),c=>c.charCodeAt(0));
  const key=await crypto.subtle.importKey('pkcs8',raw,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  return {sa,key};
}
async function ssoCustomToken(signer,uid,sid){
  const {sa,key}=signer;
  const now=Math.floor(Date.now()/1000);
  const encodeObj=obj=>ssoB64(ssoEncoder.encode(JSON.stringify(obj)));
  const body=encodeObj({alg:'RS256',typ:'JWT',...(sa.private_key_id?{kid:sa.private_key_id}:{})})+'.'+encodeObj({iss:sa.client_email,sub:sa.client_email,aud:'https://identitytoolkit.googleapis.com/google.identity.identitytoolkit.v1.IdentityToolkit',iat:now,exp:now+300,uid,claims:{vanguard_sid:sid}});
  return body+'.'+ssoB64(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,ssoEncoder.encode(body)));
}
async function ssoAPI(req,env){
  const url=new URL(req.url), action=url.pathname.slice('/api/sso/'.length), origin=req.headers.get('Origin');
  let settings;
  try{settings=ssoSettings(env);}catch{return new Response('SSO configuration invalid',{status:503});}
  const headers={'Cache-Control':'no-store','Content-Type':'application/json; charset=utf-8','Referrer-Policy':'no-referrer','X-Content-Type-Options':'nosniff','Vary':'Origin'};
  if(origin&&settings.origins.includes(origin))headers['Access-Control-Allow-Origin']=origin;
  const out=(value,status=200)=>new Response(JSON.stringify(value),{status,headers});
  const allowed=!!origin&&settings.origins.includes(origin)&&url.origin===settings.hub;
  if(req.method==='OPTIONS')return allowed?new Response(null,{status:204,headers:{...headers,'Access-Control-Allow-Methods':'POST, OPTIONS','Access-Control-Allow-Headers':'Content-Type, Authorization','Access-Control-Max-Age':'300'}}):out({error:'origin-denied'},403);
  if(req.method==='GET'&&action==='health'&&url.origin===settings.hub){
    if(origin&&!allowed)return out({error:'origin-denied'},403);
    if(!env.SSO_DB||!env.SSO_FIREBASE_SERVICE_ACCOUNT)return out({ready:false,error:'sso-not-configured'},503);
    try{await env.SSO_DB.prepare('SELECT sid,uid,expires_at,revoked FROM sso_sessions LIMIT 0').all();await env.SSO_DB.prepare('SELECT code_hash,sid,uid,challenge,target_origin,expires_at FROM sso_codes LIMIT 0').all();}catch(e){console.error('Vanguard SSO health: storage');return out({ready:false,error:'sso-storage-unavailable'},503);}
    try{await ssoSigner(env);}catch(e){console.error('Vanguard SSO health: signer');return out({ready:false,error:'sso-signer-unavailable'},503);}
    return out({ready:true});
  }
  if(req.method!=='POST')return out({error:'method-not-allowed'},405);
  if(!allowed)return out({error:'origin-denied'},403);
  if(!env.SSO_DB||!env.SSO_FIREBASE_SERVICE_ACCOUNT)return out({error:'sso-not-configured'},503);
  let stage='request';
  try{
    if(!req.headers.get('Content-Type')?.startsWith('application/json'))return out({error:'invalid-content-type'},415);
    if(Number(req.headers.get('Content-Length')||0)>4096)return out({error:'body-too-large'},413);
    const text=await req.text();if(text.length>4096)return out({error:'body-too-large'},413);
    let b;try{b=JSON.parse(text);}catch{return out({error:'invalid-json'},400);}
    if(!b||typeof b!=='object'||Array.isArray(b))return out({error:'invalid-body'},400);
    const db=env.SSO_DB, now=Date.now();
    if(action==='exchange'){
      if(origin===settings.hub||!ssoOpaque(b.code)||!ssoOpaque(b.verifier))return out({error:'invalid-exchange'},400);
      stage='signer';const signer=await ssoSigner(env);
      stage='storage';const codeHash=await ssoHash(b.code), challenge=await ssoHash(b.verifier);
      // Atomic one-use redemption, bound to the requesting origin and PKCE challenge.
      const row=await db.prepare('DELETE FROM sso_codes WHERE code_hash=? AND challenge=? AND target_origin=? AND expires_at>? RETURNING sid,uid').bind(codeHash,challenge,origin,now).first();
      if(!row||!(await ssoActive(db,row.sid,row.uid)))return out({error:'expired-or-invalid-code'},401);
      stage='signer';return out({token:await ssoCustomToken(signer,row.uid,row.sid),sid:row.sid});
    }
    stage='identity';const identity=await ssoIdentity(req);stage='storage';
    if(!identity)return out({error:'invalid-identity'},401);
    if(action==='start'){
      // Only freshly authenticated, first-party Google/password identities may create sessions.
      if(origin!==settings.hub||!['google.com','password'].includes(identity.provider)||now/1000-identity.authTime>600)return out({error:'fresh-central-login-required'},403);
      stage='signer';await ssoSigner(env);stage='storage';
      const sid=ssoRandom();
      await db.batch([db.prepare('DELETE FROM sso_codes WHERE expires_at<=?').bind(now),db.prepare('DELETE FROM sso_sessions WHERE expires_at<=?').bind(now),db.prepare('INSERT INTO sso_sessions(sid,uid,expires_at,revoked) VALUES(?,?,?,0)').bind(sid,identity.uid,now+30*86400000)]);
      return out({sid});
    }
    if(!ssoOpaque(b.sid)||(origin!==settings.hub&&identity.sid!==b.sid))return out({error:'invalid-session'},401);
    if(action==='status')return out({active:await ssoActive(db,b.sid,identity.uid)});
    if(action==='logout'){
      await db.prepare('UPDATE sso_sessions SET revoked=1 WHERE sid=? AND uid=?').bind(b.sid,identity.uid).run();
      return out({ok:true});
    }
    if(action==='authorize'){
      if(origin!==settings.hub||!ssoOpaque(b.challenge)||!settings.origins.includes(b.target)||b.target===settings.hub)return out({error:'invalid-target'},400);
      if(!(await ssoActive(db,b.sid,identity.uid)))return out({error:'session-inactive'},401);
      stage='signer';await ssoSigner(env);stage='storage';
      const code=ssoRandom();
      await db.prepare('INSERT INTO sso_codes(code_hash,sid,uid,challenge,target_origin,expires_at) VALUES(?,?,?,?,?,?)').bind(await ssoHash(code),b.sid,identity.uid,b.challenge,b.target,now+120000).run();
      return out({code});
    }
    return out({error:'not-found'},404);
  }catch(e){console.error('Vanguard SSO:',stage,e?.name||'error');const errors={storage:'sso-storage-unavailable',signer:'sso-signer-unavailable',identity:'sso-identity-unavailable'};return out({error:errors[stage]||'sso-unavailable'},503);}
}

// outputs/Vanguard_Main_Website_v1.0.0/source/routes.json
var routes_default = {
  files: {
    "/brand-r2/logo.png": {asset:"/brand-r2/logo.png",type:"image/png",bytes:40631,cache:"public, max-age=86400"},
    "/brand-r2/favicon-16.png": {asset:"/brand-r2/favicon-16.png",type:"image/png",bytes:549,cache:"public, max-age=86400"},
    "/brand-r2/favicon-32.png": {asset:"/brand-r2/favicon-32.png",type:"image/png",bytes:1443,cache:"public, max-age=86400"},
    "/brand-r2/favicon-48.png": {asset:"/brand-r2/favicon-48.png",type:"image/png",bytes:2495,cache:"public, max-age=86400"},
    "/brand-r2/favicon-180.png": {asset:"/brand-r2/favicon-180.png",type:"image/png",bytes:12119,cache:"public, max-age=86400"},
    "/brand-r2/favicon-192.png": {asset:"/brand-r2/favicon-192.png",type:"image/png",bytes:13202,cache:"public, max-age=86400"},
    "/brand-r2/favicon-512.png": {asset:"/brand-r2/favicon-512.png",type:"image/png",bytes:43525,cache:"public, max-age=86400"},
    "/brand-r2/icon-maskable.png": {asset:"/brand-r2/icon-maskable.png",type:"image/png",bytes:33759,cache:"public, max-age=86400"},
    "/favicon.ico": {asset:"/favicon.ico",type:"image/x-icon",bytes:9754,cache:"public, max-age=86400"},

    "/auth": {asset:"/_payload/7bff3fe45ff446f8443ecbbaa21997dc94635cfcea07d72ffdc91eca018efdb8.bin",type:"text/html; charset=utf-8",bytes:5064,cache:"no-store"},
    "/sso-client.js": {asset:"/sso-client.js",type:"application/javascript; charset=utf-8",bytes:9821,cache:"no-cache"},
    "/sso-config.js": {asset:"/sso-config.js",type:"application/javascript; charset=utf-8",bytes:300,cache:"no-cache"},
    "/sso-nav.js": {asset:"/sso-nav.js",type:"application/javascript; charset=utf-8",bytes:1185,cache:"no-cache"},
    "/sso-auth-page.js": {asset:"/sso-auth-page.js",type:"application/javascript; charset=utf-8",bytes:3509,cache:"no-cache"},
    "/": {
      asset: "/_payload/d5e86266cad666bed0f859b7a9725a5a43cb13e59e4a024c88c215a00c19e156.bin",
      type: "text/html; charset=utf-8",
      bytes: 101867,
      cache: "public, max-age=60"
    },
    "/loot": {
      asset: "/_payload/7e83852f8d31091522bc12e7878ace077519c68c5eefdaec240541836ee97c3a.bin",
      type: "text/html; charset=utf-8",
      bytes: 10858,
      cache: "public, max-age=60"
    },
    "/resources": {
      asset: "/_payload/ec4406a42a0aafaf2094e4a407df804c236f015c2ca62c135f503214291f8774.bin",
      type: "text/html; charset=utf-8",
      bytes: 74305,
      cache: "public, max-age=60"
    },
    "/robots.txt": {
      asset: "/robots.txt",
      type: "text/plain; charset=utf-8",
      bytes: 1248,
      cache: "public, max-age=60"
    },
    "/dm-helper": {
      asset: "/_payload/75f9c6ae7b6955a519ee4f3a79d1f179e1ec3dc6dbb46d381a90379aca87b9dd.bin",
      type: "text/html; charset=utf-8",
      bytes: 687412,
      cache: "public, max-age=60"
    },
    "/downloads/destiny-dnd-bestiary-first-edition.pdf": {
      asset: "/downloads/destiny-dnd-bestiary-first-edition.pdf",
      type: "application/pdf",
      bytes: 10239095,
      cache: "public, max-age=60"
    },
    "/downloads/destiny-dnd-game-masters-guide-v1-1.pdf": {
      asset: "/downloads/destiny-dnd-game-masters-guide-v1-1.pdf",
      type: "application/pdf",
      bytes: 627221,
      cache: "public, max-age=60"
    },
    "/downloads/destiny-dnd-paper-guardian-sheet-rev2.pdf": {
      asset: "/downloads/destiny-dnd-paper-guardian-sheet-rev2.pdf",
      type: "application/pdf",
      bytes: 70969,
      cache: "public, max-age=60"
    },
    "/downloads/destiny-dnd-player-handbook-v1-1.pdf": {
      asset: "/downloads/destiny-dnd-player-handbook-v1-1.pdf",
      type: "application/pdf",
      bytes: 1692877,
      cache: "public, max-age=60"
    },
    "/downloads/destiny-dnd-session-zero-a-guardian-rises-v1-1.pdf": {
      asset: "/downloads/destiny-dnd-session-zero-a-guardian-rises-v1-1.pdf",
      type: "application/pdf",
      bytes: 178573,
      cache: "public, max-age=60"
    },
    "/downloads/loot/dungeons.xlsx": {
      asset: "/downloads/loot/dungeons.xlsx",
      type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      bytes: 24417,
      cache: "public, max-age=60"
    },
    "/downloads/loot/exotic-missions.xlsx": {
      asset: "/downloads/loot/exotic-missions.xlsx",
      type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      bytes: 6065,
      cache: "public, max-age=60"
    },
    "/downloads/loot/pvp.xlsx": {
      asset: "/downloads/loot/pvp.xlsx",
      type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      bytes: 61913,
      cache: "public, max-age=60"
    },
    "/downloads/loot/raids.xlsx": {
      asset: "/downloads/loot/raids.xlsx",
      type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      bytes: 42363,
      cache: "public, max-age=60"
    },
    "/downloads/loot/story-campaign.xlsx": {
      asset: "/downloads/loot/story-campaign.xlsx",
      type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      bytes: 57375,
      cache: "public, max-age=60"
    },
    "/downloads/loot/strike-vanguard.xlsx": {
      asset: "/downloads/loot/strike-vanguard.xlsx",
      type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      bytes: 53288,
      cache: "public, max-age=60"
    },
    "/downloads/loot/world-drops.xlsx": {
      asset: "/downloads/loot/world-drops.xlsx",
      type: "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
      bytes: 93671,
      cache: "public, max-age=60"
    },
    "/downloads/the-guardian-armory-first-edition-v2.pdf": {
      asset: "/downloads/the-guardian-armory-first-edition-v2.pdf",
      type: "application/pdf",
      bytes: 6477042,
      cache: "public, max-age=60"
    },
    "/loot/dungeons": {
      asset: "/_payload/481ff9e8dde404b1c57993fd590f6f86c51734a58918b3a47a3b8ea0a70249d2.bin",
      type: "text/html; charset=utf-8",
      bytes: 34737,
      cache: "public, max-age=60"
    },
    "/loot/exotic-missions": {
      asset: "/_payload/1b7121380002e1e77f7764b3a7dfc48498acee7206f31e9d49bae81a720f256b.bin",
      type: "text/html; charset=utf-8",
      bytes: 15279,
      cache: "public, max-age=60"
    },
    "/loot/pvp": {
      asset: "/_payload/f8aec4c13fbe9c9b51ea77e8ea3f4d2a2925cb90add1e18ed12c968cc25ad710.bin",
      type: "text/html; charset=utf-8",
      bytes: 119171,
      cache: "public, max-age=60"
    },
    "/loot/raids": {
      asset: "/_payload/db94a0dbf7db5c540abb47ed3c90a0cdebb981f72dedb6a77823127cdd214189.bin",
      type: "text/html; charset=utf-8",
      bytes: 61894,
      cache: "public, max-age=60"
    },
    "/loot/story-campaign": {
      asset: "/_payload/bb9a0e763d0e5cabd7778911d8b1031b0ac6810c9c225eac62362378bd5fa0e6.bin",
      type: "text/html; charset=utf-8",
      bytes: 115254,
      cache: "public, max-age=60"
    },
    "/loot/strike-vanguard": {
      asset: "/_payload/b1f6bb7ea3cadcbde4ffddf0f860a04f89bd89684121d3e27efe0cba1176c7d8.bin",
      type: "text/html; charset=utf-8",
      bytes: 101253,
      cache: "public, max-age=60"
    },
    "/loot/world-drops": {
      asset: "/_payload/177f439917135c3c1a15a86397287873dfec2292ec6db425b4172980074bc152.bin",
      type: "text/html; charset=utf-8",
      bytes: 186366,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-00.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-00.mp4",
      type: "video/mp4",
      bytes: 7388252,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-01.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-01.mp4",
      type: "video/mp4",
      bytes: 7516613,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-02.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-02.mp4",
      type: "video/mp4",
      bytes: 8044830,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-03.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-03.mp4",
      type: "video/mp4",
      bytes: 7705261,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-04.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-04.mp4",
      type: "video/mp4",
      bytes: 9504420,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-05.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-05.mp4",
      type: "video/mp4",
      bytes: 6624493,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-06.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-06.mp4",
      type: "video/mp4",
      bytes: 8853219,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-07.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-07.mp4",
      type: "video/mp4",
      bytes: 10775905,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-08.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-08.mp4",
      type: "video/mp4",
      bytes: 7750127,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-09.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-09.mp4",
      type: "video/mp4",
      bytes: 10367619,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-10.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-10.mp4",
      type: "video/mp4",
      bytes: 8219186,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-11.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-11.mp4",
      type: "video/mp4",
      bytes: 7814347,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-12.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-12.mp4",
      type: "video/mp4",
      bytes: 8755015,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-13.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-13.mp4",
      type: "video/mp4",
      bytes: 9489023,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-14.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-14.mp4",
      type: "video/mp4",
      bytes: 7186279,
      cache: "public, max-age=60"
    },
    "/media/destiny-hero-1080-v2-part-15.mp4": {
      asset: "/media/destiny-hero-1080-v2-part-15.mp4",
      type: "video/mp4",
      bytes: 296042,
      cache: "public, max-age=60"
    },
    "/tower-vendors.webp": {
      asset: "/tower-vendors.webp",
      type: "image/webp",
      bytes: 180212,
      cache: "public, max-age=60"
    },
    "/dm-helper/": {
      asset: "/_payload/d0e3a7eb220b96783fa082c23f05b4a5ef02ab754caab1cb9e26dcbad11e96a9.bin",
      type: "text/html; charset=utf-8",
      bytes: 684861,
      cache: "public, max-age=60"
    },
    "/dm-helper/tower-vendors.webp": {
      asset: "/dm-helper/tower-vendors.webp",
      type: "image/webp",
      bytes: 180212,
      cache: "public, max-age=60"
    },
    "/downloads/destiny-dnd-dungeon-masters-guide-draft.pdf": {
      asset: "/downloads/destiny-dnd-dungeon-masters-guide-draft.pdf",
      type: "application/pdf",
      bytes: 627221,
      cache: "public, max-age=60"
    },
    "/downloads/destiny-dnd-player-handbook-trading-v2.pdf": {
      asset: "/downloads/destiny-dnd-player-handbook-trading-v2.pdf",
      type: "application/pdf",
      bytes: 1692877,
      cache: "public, max-age=60"
    },
    "/loot/": {
      asset: "/_payload/63fe5545dc8721dd8eb16f32cb4ffc613cdb2c26fb855c999bfbafe7ef8849f0.bin",
      type: "text/html; charset=utf-8",
      bytes: 8354,
      cache: "public, max-age=60"
    },
    "/loot/exotic-missions.html": {
      asset: "/_payload/c85ec7fb809434bfc3517e1fa70b3af53d1aa8db8141cee1a3cd5123bc032328.bin",
      type: "text/html; charset=utf-8",
      bytes: 12775,
      cache: "public, max-age=60"
    },
    "/loot/exotic-missions/": {
      asset: "/_payload/c85ec7fb809434bfc3517e1fa70b3af53d1aa8db8141cee1a3cd5123bc032328.bin",
      type: "text/html; charset=utf-8",
      bytes: 12775,
      cache: "public, max-age=60"
    }
  },
  redirects: {
    "/start": "/#start",
    "/start-here": "/#start",
    "/rules": "/#start",
    "/library": "/resources",
    "/resources/": "/resources",
    "/resources.html": "/resources",
    "/index.html": "/",
    "/downloads/the-guardian-armory-v1.pdf": "/downloads/the-guardian-armory-first-edition-v2.pdf"
  },
  retired: [
    "/downloads/destiny-dnd-combat-turn-quick-guide.pdf",
    "/downloads/destiny-dnd-session-zero-player-handouts-v1-1.pdf"
  ]
};

// outputs/Vanguard_Main_Website_v1.0.0/source/ranges.mjs
function parseRange(value, total) {
  const match = /^bytes=(\d*)-(\d*)$/.exec(value);
  if (!match || !match[1] && !match[2]) return null;
  const first = match[1] ? Number(match[1]) : Math.max(0, total - Number(match[2]));
  const last = match[1] && match[2] ? Math.min(Number(match[2]), total - 1) : total - 1;
  if (!Number.isSafeInteger(first) || !Number.isSafeInteger(last) || first < 0 || first >= total || last < first) return null;
  return [first, last];
}
function sliceStream(body, first, last) {
  const reader = body.getReader();
  let offset = 0, finished = false;
  return new ReadableStream({
    async pull(controller) {
      try {
        while (!finished) {
          const { done, value } = await reader.read();
          if (done) {
            finished = true;
            controller.close();
            return;
          }
          const start = Math.max(0, first - offset), end = Math.min(value.byteLength, last - offset + 1);
          offset += value.byteLength;
          if (end > start) controller.enqueue(value.subarray(start, end));
          if (offset > last) {
            finished = true;
            controller.close();
            await reader.cancel();
            return;
          }
          if (end > start) return;
        }
      } catch (error) {
        finished = true;
        controller.error(error);
        await reader.cancel().catch(() => {
        });
      }
    },
    async cancel(reason) {
      finished = true;
      await reader.cancel(reason);
    }
  });
}

// outputs/Vanguard_Main_Website_v1.0.0/source/worker.mjs
var security = { "X-Content-Type-Options": "nosniff", "Referrer-Policy": "strict-origin-when-cross-origin", "X-Frame-Options": "SAMEORIGIN", "Permissions-Policy": "camera=(), microphone=(), geolocation=()" };
function response(body, status = 200, headers = {}) {
  return new Response(body, { status, headers: { ...security, ...headers } });
}
var worker_default = {
  async fetch(request, env) {
    const url = new URL(request.url), path = url.pathname;
    if(path.startsWith("/api/sso/")) return ssoAPI(request,env);
    if (!["GET", "HEAD"].includes(request.method)) return response("Method not allowed", 405, { Allow: "GET, HEAD" });
    const redirect = routes_default.redirects[path];
    if (redirect) {
      const destination = new URL(redirect, url);
      destination.search = url.search;
      return response(null, 308, { Location: destination.pathname + destination.search + destination.hash });
    }
    if (routes_default.retired.includes(path)) return response(request.method === "HEAD" ? null : "Resource retired", 410, { "Content-Type": "text/plain; charset=utf-8" });
    let record = routes_default.files[path];
    let target = record?.asset;
    if (!target) return response(request.method === "HEAD" ? null : "Not found", 404, { "Content-Type": "text/plain; charset=utf-8" });
    const assetURL = new URL(target, url.origin);
    const assetRequest = new Request(assetURL, request);
    if (request.headers.has("Range")) assetRequest.headers.set("Accept-Encoding", "identity");
    const result = await env.ASSETS.fetch(assetRequest);
    if (!result.ok && result.status !== 304) return response(request.method === "HEAD" ? null : "Not found", 404, { "Content-Type": "text/plain; charset=utf-8" });
    const headers = new Headers(result.headers);
    for (const [k, v] of Object.entries(security)) headers.set(k, v);
    if (record?.type) headers.set("Content-Type", record.type);
    if (record?.cache) headers.set("Cache-Control", record.cache);
    const name = path.split("/").at(-1);
    if (path.endsWith(".pdf")) headers.set("Content-Disposition", (url.searchParams.has("download") || path.includes("the-guardian-armory") ? "attachment" : "inline") + '; filename="' + name + '"');
    if (path.endsWith(".xlsx")) headers.set("Content-Disposition", 'attachment; filename="' + name + '"');
    if (record?.bytes && (path.endsWith(".mp4") || path.endsWith(".pdf"))) {
      headers.set("Accept-Ranges", "bytes");
      const range = request.headers.get("Range"), ifRange = request.headers.get("If-Range");
      const canRange = !ifRange || ifRange === headers.get("ETag") || headers.has("Last-Modified") && Number.isFinite(Date.parse(ifRange)) && Date.parse(ifRange) >= Date.parse(headers.get("Last-Modified"));
      if (request.method === "GET" && range && canRange && result.status === 200) {
        const parsed = parseRange(range, record.bytes);
        if (!parsed) {
          await result.body?.cancel();
          return response(null, 416, { "Content-Range": "bytes */" + record.bytes, "Accept-Ranges": "bytes" });
        }
        const [first, last] = parsed;
        headers.set("Content-Range", `bytes ${first}-${last}/${record.bytes}`);
        headers.set("Content-Length", String(last - first + 1));
        return new Response(sliceStream(result.body, first, last), { status: 206, headers });
      }
    }
    return new Response(request.method === "HEAD" ? null : result.body, { status: result.status, headers });
  }
};
export {
  worker_default as default
};
