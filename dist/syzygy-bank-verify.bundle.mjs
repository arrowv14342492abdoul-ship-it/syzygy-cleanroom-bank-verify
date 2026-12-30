#!/usr/bin/env node

// packages/syzygy-cleanroom-bank-verify/bin/_syzygyLicenseClient.mjs
import crypto from "node:crypto";
import fs from "node:fs";
var CANON_ORIGIN = "https://syzygy-pqc.eu";
var LICENSE_ARTIFACT_CLASS = "SYZYGY-CUSTOMER-LICENSE-V1";
var CRL_ARTIFACT_CLASS = "SYZYGY-LICENSE-CRL-V1";
var ML_DSA_87_PUBLIC_KEY_BYTES = 2592;
var ML_DSA_87_SIGNATURE_BYTES = 4627;
var ML_DSA_87_SPKI_DER_PREFIX_HEX = "30820a32300b060960864801650304031303820a2100";
var DEFAULT_SYZYGY_PINNED_SPKI_PEM = [
  "-----BEGIN PUBLIC KEY-----",
  "MIIKMjALBglghkgBZQMEAxMDggohAEpJNujVwZ4zNQb37FiAZNPbV/80JXqxEIxU",
  "vQJ8Hfbbcbuh2TocUiMvSWjnG57rXdVl1PHa0BsshoYkoszx24ee7Zg6ozpV1EWu",
  "MGSBzcEArCHCqIb6Ja1JXHpwArighHv4TS3JK6VNcnWHS1qCeKjzQi/eAY0DbXZB",
  "qwVwetMULN9o4s88Jb3biHh6AUzVihCkg3q/DiHvWqIPlaVKMfEpr+4KqeCeq5n/",
  "9t+Rky7mzVL7diiystHXrxkwQLRuxnButLBVUcKBGzo6msU0Kl/RughelFjfHS7F",
  "fOa8DTM6BArzopkO6IWc4he8ntIUELFuFLT0L4k/GwPw9K/mp9e1hlBUD4Me2QLy",
  "4izSvcXd58ippihyADmVML2kpAKhZ5n0BbH2YD1qh2fQgUgNcWQlxjPZTIZulmAQ",
  "4WaC9pLamUFHXNA9dRzo7wiQSliDHygfTOAHf0GyUB7rAWlNEz4O3bk/KdGByRed",
  "PLIqlT8pmGJEQeDGxUY156qpvePlRJxfA8xNJm+dswSwnfJB/ZdGc2nSan86srek",
  "zegjnwfXpYnYO+pexNo358Mgoeqjx12G6Qt1jyyAaTxBY5E3Ds4w4Bc573S3JTk8",
  "837F1EQ+auy2gBj4ltg40d9BvNklBbD5GHkscr4x985wI8pRkRi+tIdidrt8d/ZI",
  "hcka1vkwfDmLYhcQ0IsrgCz4G/VWCPlKzk2nmzRE7AkbVMczsAp3EmP6LZTYuOv2",
  "HFKqbKCVK9Jcl8AHROa52OVxmFz4MzKn9ZaGHPDUYYDd22jX7KsLHf4mZfcApm4a",
  "h2TR2q+CdwozCLFIjZ2dL9xnpG692SSjasavWStc355PR0rffFz0j7pMDyvFdA2S",
  "HfM+D/UNddYEdAldSFR08BaA9dT4AHe9/96TM0pmyyZLr4+divin/s+eMazVHQAg",
  "VuJt2FZV8lVoymTTBTglZEBGp0M5Ox8+n6nq4tUMvZZL78za90XK4Xwbd22q/A6Q",
  "TjvXh6qWkUMhIZVogNbx6tEEB9Yg/XQHKFYsN0XFA4jNUFsANWUrdeaIKP43OUtC",
  "5pXXwBn8jf0HH9oC81baIXmyDA8ozWTWFGRuou/bqxzRALGwIaex1Eo8yy6NQgqG",
  "7CU52rPBjoMb3A1NrLpFuMONn1Fn8BegoqXq37KgXLfw+7E5i9GCcyl+lDm46Osj",
  "jBePL1NnQSNEftac/IFafzcBHW5nkrF7WZwcLXA9h2XWfrZ35Q556WRoqFkolpv2",
  "4MxobGFgjpL33ZcRIYNexKMIep4q6py+wpnU9WEmJISyVIKnkrVN7aqsTo/XSWWC",
  "o9ZmzO6uqAtpKQt/Ez5Pp5VC4Oe2tu15xP2bUAIw5yLaPY3HKAG08bDLe+I50tE+",
  "ADiyTyFlhdEPpN4T3QF58RZ9LwsncxfG7BLoY9qW29em6Kfu9/ZuFeINmKwz03dq",
  "MNwQS9PxQlm5xFS1tKhUGYiI+bA5XAI2UyKlc5Vwm1UyfwDveBo1LgZtfFCmEB9f",
  "jKOaXt7TcPAmmHZkgnSSMEzme+yGBUgdkyhfWQoJs8eQQWFDXpSUKKVZOWBoK2kc",
  "rohqTIyRwzNQGhncwtxF1JcWifQOzo8tCmMXxOyC0RQIWATCvP1hX1oTmzeP+YJv",
  "RhY2NHnt96It7Ld/066O4DDO/a+i68uOUVTEzZXh+XtZNSu7L5wEPgJdk+Fj+o6G",
  "NHtJewsmVT5xB6u4d5SWsKga1B3vYmlfDnSmUWvgjB7AGuJ4IljCi/ZslB6No6Xk",
  "BHUVDM1nTRwk4qUlDH6DiQ/Fofl+G9E0jHLFgrCHFrS3guegPQdqzSPHutEX5+Q/",
  "nHnEgZJy7LgLz2CLcXMDajmVUGgW0czYAEnYxS5oP7e7OMO9BLv9pE8lQ9n1w3Iu",
  "jZw48hERIoRjlgxRWrR5yZOgAKFe4hnZbecaiJZomFNyrgpd6FimHmlc5TGalukL",
  "ltD+3bsFMDEXHjEntEE1M0esibvoieN5mGSJJSuPofqaUeJdr/EYj2jwBGOt11Wl",
  "u0Y9dSj4+ykQWlas3B72YVVzT9iIL38EjCDmCUyz6INgPylUhk/eaS5AM2flj/+w",
  "MM/WuP9aBZTkcOyS4ODNSDt9rxN6PUv3hOTs+DZEukgFiDeva00yHQh/SgvvLQkn",
  "8gHgNZZtBwas8pwRqdpraUEENniYRuFUUbi0ojeSqcLTKWX5WeMeo2wW/cZTYsLe",
  "hJqwMtgqu+zAaQL9rNNWmuwWbP2lAdxHF8iEYWd6fI4UkdJCWZE3hqc8hELxN6pe",
  "WNrofqP1QCa64Sxh8xFLagLzl5GizqMGsOd7iHXPeIfZ59+CiSjrD2g353RtHwa3",
  "wvTQwBDpBXImBcZAR/E26RtPjUOVLX0fLVkR5L/nKQbFzOK/3xE6gm20+hnFMeyn",
  "0w2lk+Veu4bVvYvDLZ0tx8HrHFi5cDC5X59qYJJ9uw5eHbaEnQuBHW2WFEyQUzMW",
  "eYBlrXw4Ak4owdCDj8xb5gljYsztmqjfdXoC3h4cDcz/+yYC1mRiHB/QQtFWVbHp",
  "SWydy1SzF4yDmrvMYUPgVhsOd49rcsS8sdebaSXgQb1HxHIRBGBJf5HS8dp/Gz4M",
  "gnSWCjglSUwchvwWWkkiT6VB7pFc7Qf8jhBNuPhcIETu8qp/Hb+5Fuvuj2gPgADe",
  "LSRyeL6i7YpQR5zR7FxsHtgOJnehIvUYkjbEpQ4L5M8/voAP3UO95CVhTcSgu02E",
  "ELEEyrQLjV8t0VzZW8BnxZQMah7yYurqXIxaUlezejEEIA6JBK3BH2AuVYa+7gKi",
  "ncEKy9MtwbevGBFEeuYlBL2llms15xwN9z7Nv7XU4zRSQ59SHZwTrDOVfcnJb4kE",
  "CoMQzQ0ELes6dS+cSkkM3ZbWWeht3xl+BMxzBTA+EFKgy1tOs01TvobjNqoUkKEl",
  "4YPASJcSEssU67fjROmZkXhf2tXSzVBjnxNiEQmM2JwtHJByvfF32zp+8BbVj88s",
  "aE3RwCj/IJQnG//x8QfiSlauamc3v944ttTPYFV/UEl2WT+25SQh28taXyDPWtU8",
  "9lBaYqjFA1OsRcNiLrXf5t5coZWwOtFUigSe6eu07TZF1vqLMG2R8s0iTDrIUUp5",
  "bq8cIRW6Ocyl9JaKuqYP8OBpWLqN+G39UtZs79IvZOqFDz6ncsOJM43SP6OKaAxW",
  "MqElplQaqxwS5PzWZRbvgpgF8/EiSUe5YN+NrvzhCKUUwXkaSHD/Y9wSNBHLgE53",
  "7gRnTqcqfHKYCtSo2Acom5pBb4zLI9rGkFDWsx5jXvPDEO4m+DKfAK6XbasYWFug",
  "D+DLyqDRNWfYfrb+H2erJzOdjRFdrqYsl6rKdlYlPZw7o+P5Y7eedY10BJT2fFcZ",
  "TfhvjrCwCIrIeZUIGrn+kAHaF5nrBFIaUmwH5OZ9OGeDbnIKXMsrXyCmPpysUQc0",
  "krEvs0pTS/AAbrZsXlPsyQvMgD9tiQ==",
  "-----END PUBLIC KEY-----",
  ""
].join("\n");
function pemToDerBuffer(spkiPem) {
  const clean2 = String(spkiPem || "").replace(/-----BEGIN PUBLIC KEY-----/g, "").replace(/-----END PUBLIC KEY-----/g, "").replace(/\s+/g, "");
  if (!clean2 || !/^[A-Za-z0-9+/=]+$/.test(clean2)) return null;
  const der = Buffer.from(clean2, "base64");
  return der.length > 0 ? der : null;
}
function spkiPemToRawMlDsa87Bytes(spkiPem) {
  const der = pemToDerBuffer(spkiPem);
  if (!der || der.length !== 22 + ML_DSA_87_PUBLIC_KEY_BYTES) return null;
  const prefixHex = der.subarray(0, 22).toString("hex");
  if (prefixHex !== ML_DSA_87_SPKI_DER_PREFIX_HEX) return null;
  return new Uint8Array(der.subarray(22));
}
function spkiPemToRawMlDsa87Hex(spkiPem) {
  const raw = spkiPemToRawMlDsa87Bytes(spkiPem);
  return raw ? Buffer.from(raw).toString("hex") : null;
}
var DEFAULT_SYZYGY_PINNED_RAW_HEX = spkiPemToRawMlDsa87Hex(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
function canonicalizeValue(v) {
  if (Array.isArray(v)) return v.map(canonicalizeValue);
  if (v && typeof v === "object") {
    const out = {};
    for (const k of Object.keys(v).sort()) {
      if (v[k] !== void 0) out[k] = canonicalizeValue(v[k]);
    }
    return out;
  }
  return v;
}
function stableCanonicalize(v) {
  return JSON.stringify(canonicalizeValue(v));
}
function timingSafeBufferEqual(a, b) {
  if (!Buffer.isBuffer(a) || !Buffer.isBuffer(b) || a.length !== b.length || a.length === 0) return false;
  return crypto.timingSafeEqual(a, b);
}
function timingSafeStringEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const ba = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ba.length !== bb.length) return false;
  return ba.length === 0 ? true : crypto.timingSafeEqual(ba, bb);
}
function timingSafeHexEqual(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const na = a.trim().toLowerCase();
  const nb = b.trim().toLowerCase();
  if (!/^[0-9a-f]+$/.test(na) || na.length !== nb.length || na.length % 2 !== 0) return false;
  return crypto.timingSafeEqual(Buffer.from(na, "hex"), Buffer.from(nb, "hex"));
}
function buildDualSigV2Transcript(payloadStr, { kid, artifactClass, tier = "LATTICE-ONLY" }) {
  const payloadBuf = Buffer.isBuffer(payloadStr) ? payloadStr : Buffer.from(String(payloadStr), "utf8");
  const domain = `DUAL-SIG-V2:${artifactClass}`;
  const sha512Hex = crypto.createHash("sha512").update(`SYZYGY-V2-SHA2:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const sha3_512Hex2 = crypto.createHash("sha3-512").update(`SYZYGY-V2-SHA3:${domain}:`, "utf8").update(payloadBuf).digest("hex");
  const combinedHex = `${sha512Hex}${sha3_512Hex2}`;
  const transcript = Buffer.concat([
    Buffer.from(`SYZYGY-DUAL-PQC-V2|${tier}|${kid}|${artifactClass}|${combinedHex}|`, "utf8"),
    payloadBuf
  ]);
  return { domain, sha512Hex, sha3_512Hex: sha3_512Hex2, combinedHex, transcript };
}
function resolveEffectivePin(opts = {}) {
  const defaultDer = pemToDerBuffer(DEFAULT_SYZYGY_PINNED_SPKI_PEM);
  if (!opts.pinnedSpkiPem) {
    return { ok: true, pem: DEFAULT_SYZYGY_PINNED_SPKI_PEM, der: defaultDer, raw: spkiPemToRawMlDsa87Bytes(DEFAULT_SYZYGY_PINNED_SPKI_PEM) };
  }
  const customDer = pemToDerBuffer(opts.pinnedSpkiPem);
  if (!customDer) return { ok: false, reason: "INVALID_PINNED_SPKI_PEM" };
  const matchesDefault = timingSafeBufferEqual(customDer, defaultDer);
  if (!matchesDefault && opts.allowCustomPin !== true) {
    return { ok: false, reason: "CUSTOM_PIN_REQUIRES_ALLOW_CUSTOM_PIN" };
  }
  const raw = spkiPemToRawMlDsa87Bytes(opts.pinnedSpkiPem);
  if (!raw) return { ok: false, reason: "INVALID_ML_DSA_87_SPKI_HEADER" };
  return { ok: true, pem: opts.pinnedSpkiPem, der: customDer, raw };
}
function verifyMlDsa87Signature(transcriptBuf, sigBytes, pin, opts = {}) {
  if (!Buffer.isBuffer(sigBytes) || sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES) {
    return { verified: false, mode: "REJECTED", reason: "INVALID_ML_DSA_87_SIGNATURE_LENGTH" };
  }
  if (typeof opts.verifyMlDsa87 === "function") {
    try {
      const ok = Boolean(opts.verifyMlDsa87(new Uint8Array(transcriptBuf), new Uint8Array(sigBytes), new Uint8Array(pin.raw)));
      return ok ? { verified: true, mode: "CALLBACK_ML_DSA_87", reason: null } : { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
    } catch {
      return { verified: false, mode: "CALLBACK_ML_DSA_87", reason: "ML_DSA_87_CALLBACK_ERROR" };
    }
  }
  try {
    const keyObj = crypto.createPublicKey(pin.pem);
    const ok = crypto.verify(null, transcriptBuf, keyObj, sigBytes);
    return ok ? { verified: true, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: null } : { verified: false, mode: "NATIVE_OPENSSL_ML_DSA_87", reason: "ML_DSA_87_SIGNATURE_INVALID" };
  } catch (err) {
    const code = err && typeof err === "object" ? String(err.code || "") : "";
    const msg = err instanceof Error ? err.message : String(err);
    if (code === "ERR_INVALID_ARG_VALUE" || /unsupported|unknown|unrecognized|not supported|error:0308010c/i.test(msg)) {
      return { verified: false, mode: "FAIL_CLOSED_UNSUPPORTED_RUNTIME", reason: "ML_DSA_87_NATIVE_UNSUPPORTED_PROVIDE_VERIFY_CALLBACK" };
    }
    return { verified: false, mode: "FAIL_CLOSED_RUNTIME_ERROR", reason: "ML_DSA_87_VERIFY_RUNTIME_ERROR" };
  }
}
function matchesAllowedOrgBoundary(ciOrgRaw, allowedOrgDomains) {
  const ciOrg = String(ciOrgRaw || "").trim().toLowerCase();
  if (!ciOrg || !Array.isArray(allowedOrgDomains) || allowedOrgDomains.length === 0) return true;
  for (const rawEntry of allowedOrgDomains) {
    const entry = String(rawEntry || "").trim().toLowerCase().replace(/^@/, "");
    if (!entry) continue;
    const label = entry.includes(".") ? entry.split(".")[0] : entry;
    if (ciOrg === entry || ciOrg === label || ciOrg.endsWith(`.${entry}`)) {
      return true;
    }
  }
  return false;
}
function parseJsonOrBase64(raw) {
  const s = String(raw || "").trim();
  if (!s) return null;
  if (s.startsWith("{")) return JSON.parse(s);
  if (fs.existsSync(s)) return JSON.parse(fs.readFileSync(s, "utf8"));
  const decoded = Buffer.from(s, "base64").toString("utf8").trim();
  return decoded.startsWith("{") ? JSON.parse(decoded) : null;
}
function resolveSyzygyLicense(argv = process.argv.slice(2), env = process.env) {
  const readFlag = (name) => {
    const idx = argv.indexOf(name);
    if (idx !== -1 && argv[idx + 1]) return argv[idx + 1];
    const eq = argv.find((a) => a.startsWith(`${name}=`));
    return eq ? eq.slice(name.length + 1) : null;
  };
  const licSource = readFlag("--license") || env.SYZYGY_LICENSE || null;
  const crlSource = readFlag("--crl") || env.SYZYGY_CRL || null;
  try {
    const certificate = licSource ? parseJsonOrBase64(licSource) : null;
    if (licSource && !certificate) {
      return { present: true, certificate: null, crl: null, parseError: "UNREADABLE_OR_INVALID_LICENSE_SOURCE" };
    }
    const crl = crlSource ? parseJsonOrBase64(crlSource) : null;
    if (crlSource && !crl) {
      return { present: Boolean(licSource), certificate, crl: null, parseError: "UNREADABLE_OR_INVALID_CRL_SOURCE" };
    }
    return {
      present: Boolean(licSource),
      certificate,
      crl,
      parseError: null
    };
  } catch (err) {
    return { present: Boolean(licSource), certificate: null, crl: null, parseError: err instanceof Error ? err.message : String(err) };
  }
}
function verifySyzygyCrlOffline(crlObj, opts = {}) {
  const reasons = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!crlObj || typeof crlObj !== "object") {
    return { valid: false, reasons: ["MISSING_CRL"], revokedIds: /* @__PURE__ */ new Set() };
  }
  if (crlObj.format !== "syzygy-crl-v1") reasons.push(`UNSUPPORTED_CRL_FORMAT:${String(crlObj.format || "")}`);
  const nextUpdateMs = Date.parse(crlObj.nextUpdateIso);
  if (!Number.isFinite(nextUpdateMs) || nextUpdateMs <= nowMs) reasons.push(`CRL_EXPIRED:${String(crlObj.nextUpdateIso || "")}`);
  if (!Array.isArray(crlObj.revoked)) reasons.push("MALFORMED_CRL_REVOKED_LIST");
  if (typeof crlObj.kid !== "string" || !crlObj.kid.trim()) reasons.push("MISSING_CRL_KID");
  if (typeof crlObj.sigB64 !== "string" || !crlObj.sigB64.trim()) reasons.push("MISSING_CRL_SIGNATURE");
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  let cryptoMode = "REJECTED";
  if (reasons.length === 0) {
    const canonicalCrlBody = JSON.stringify({
      format: crlObj.format,
      issuedAtIso: crlObj.issuedAtIso,
      nextUpdateIso: crlObj.nextUpdateIso,
      count: crlObj.count,
      revoked: crlObj.revoked
    });
    const { transcript } = buildDualSigV2Transcript(canonicalCrlBody, {
      kid: crlObj.kid,
      artifactClass: CRL_ARTIFACT_CLASS,
      tier: "LATTICE-ONLY"
    });
    const sigBytes = Buffer.from(crlObj.sigB64, "base64");
    const sigRes = verifyMlDsa87Signature(transcript, sigBytes, pin, opts);
    cryptoMode = sigRes.mode;
    if (!sigRes.verified) reasons.push(`CRL_${sigRes.reason || "SIGNATURE_INVALID"}`);
  }
  const revokedIds = new Set(
    reasons.length === 0 && Array.isArray(crlObj.revoked) ? crlObj.revoked.filter((r) => r && typeof r.id === "string").map((r) => r.id) : []
  );
  return { valid: reasons.length === 0, cryptoMode, reasons, revokedIds };
}
function verifySyzygyLicenseOffline(certObj, opts = {}) {
  const reasons = [];
  const warnings = [];
  const nowMs = opts.nowMs ?? Date.now();
  if (!certObj || typeof certObj !== "object") {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: ["MISSING_LICENSE"], warnings };
  }
  const fmt = certObj.format;
  if (fmt !== "syzygy-lic-v1" && fmt !== "syzygy-lic-v2") {
    reasons.push(`UNSUPPORTED_FORMAT:${String(fmt || "")}`);
  }
  const claims = certObj.claims;
  if (!claims || typeof claims !== "object" || !claims.licenseId || !claims.expiresAtIso) {
    return { valid: false, tier: "FREE", cryptoMode: "REJECTED", reasons: [...reasons, "MISSING_CLAIMS"], warnings };
  }
  const expMs = Date.parse(claims.expiresAtIso);
  if (!Number.isFinite(expMs) || expMs <= nowMs) {
    reasons.push(`LICENSE_EXPIRED:${String(claims.expiresAtIso)}`);
  }
  const expectedCanonical = stableCanonicalize(claims);
  if (typeof certObj.canonicalPayload === "string" && !timingSafeStringEqual(certObj.canonicalPayload, expectedCanonical)) {
    reasons.push("CANONICAL_PAYLOAD_CLAIMS_MISMATCH");
  }
  const pin = resolveEffectivePin(opts);
  if (!pin.ok) reasons.push(pin.reason);
  const sigObj = certObj.signature;
  const sigHex = typeof sigObj?.mlDsa87?.signatureHex === "string" ? sigObj.mlDsa87.signatureHex.trim() : "";
  if (!sigObj || typeof sigObj !== "object" || !sigHex) {
    reasons.push("MISSING_ML_DSA_87_SIGNATURE");
  }
  if (pin.ok) {
    for (const embeddedPem of [certObj.verification?.publicKeyPem, sigObj?.mlDsa87?.publicKeyPem]) {
      if (typeof embeddedPem === "string" && embeddedPem.trim()) {
        const embDer = pemToDerBuffer(embeddedPem);
        if (!embDer || !timingSafeBufferEqual(embDer, pin.der)) {
          reasons.push("EMBEDDED_PUBKEY_PIN_MISMATCH");
        }
      }
    }
  }
  const kid = String(sigObj?.kid || certObj.verification?.kid || "").trim();
  const artifactClass = String(sigObj?.artifactClass || LICENSE_ARTIFACT_CLASS);
  const sigTier = String(sigObj?.tier || "LATTICE-ONLY");
  if (!kid) reasons.push("MISSING_SIGNATURE_KID");
  const { sha512Hex, sha3_512Hex: sha3_512Hex2, combinedHex, transcript } = buildDualSigV2Transcript(expectedCanonical, {
    kid,
    artifactClass,
    tier: sigTier
  });
  const dualDigest = sigObj?.dualDigest;
  if (!dualDigest || typeof dualDigest !== "object" || !dualDigest.sha512Hex || !dualDigest.sha3_512Hex) {
    reasons.push("MISSING_DUAL_DIGEST");
  } else {
    if (!timingSafeHexEqual(dualDigest.sha512Hex, sha512Hex)) reasons.push("SHA512_PAYLOAD_DIGEST_MISMATCH");
    if (!timingSafeHexEqual(dualDigest.sha3_512Hex, sha3_512Hex2)) reasons.push("SHA3_512_PAYLOAD_DIGEST_MISMATCH");
    if (dualDigest.combinedHex && !timingSafeHexEqual(dualDigest.combinedHex, combinedHex)) {
      reasons.push("COMBINED_DIGEST_MISMATCH");
    }
  }
  let cryptoMode = "REJECTED";
  if (pin.ok && sigHex && kid) {
    if (!/^[0-9a-f]+$/i.test(sigHex) || sigHex.length !== ML_DSA_87_SIGNATURE_BYTES * 2) {
      reasons.push("INVALID_ML_DSA_87_SIGNATURE_HEX");
    } else {
      const sigRes = verifyMlDsa87Signature(transcript, Buffer.from(sigHex, "hex"), pin, opts);
      cryptoMode = sigRes.mode;
      if (!sigRes.verified) reasons.push(sigRes.reason || "ML_DSA_87_SIGNATURE_INVALID");
    }
  }
  if (opts.crlObj !== void 0 && opts.crlObj !== null) {
    const crlVerdict = verifySyzygyCrlOffline(opts.crlObj, opts);
    if (!crlVerdict.valid) {
      reasons.push(...crlVerdict.reasons);
    } else if (crlVerdict.revokedIds.has(claims.licenseId)) {
      const entry = opts.crlObj.revoked.find((r) => r && r.id === claims.licenseId);
      reasons.push(`LICENSE_REVOKED:${entry?.code || "REVOKED"}`);
    }
  }
  const ciOrg = String(opts.env?.GITHUB_REPOSITORY_OWNER || opts.env?.CI_PROJECT_NAMESPACE || "").trim().toLowerCase();
  let orgMatched = true;
  if (ciOrg && Array.isArray(claims.allowedOrgDomains) && claims.allowedOrgDomains.length > 0) {
    orgMatched = matchesAllowedOrgBoundary(ciOrg, claims.allowedOrgDomains);
    if (!orgMatched) {
      const strictOrg = opts.enforceOrgMatch === true || claims.seatPolicy?.mode === "STRICT_CI_ENV";
      if (strictOrg) {
        reasons.push(`CI_ORG_DOMAIN_MISMATCH:${ciOrg}`);
      } else {
        warnings.push(`SOFT_SEAT_ORG_NOTICE:CI org '${ciOrg}' outside licensed org boundary`);
      }
    }
  }
  const valid = reasons.length === 0;
  const tier = valid ? claims.tier || "PRO" : "FREE";
  return {
    valid,
    format: fmt,
    cryptoMode,
    tier,
    licenseId: claims.licenseId,
    orgName: claims.customerName || claims.customerEmail || "Licensed Organization",
    expiresAtIso: claims.expiresAtIso,
    features: valid && Array.isArray(claims.features) ? claims.features : [],
    divisionScope: claims.divisionScope || null,
    orgMatched,
    reasons,
    warnings
  };
}
function formatCiAttestationBadge(verdict) {
  if (!verdict || !verdict.valid) return null;
  const until = String(verdict.expiresAtIso || "").slice(0, 10);
  return `SYZYGY ML-DSA-87 Attested [${verdict.tier}] for ${verdict.orgName} \xB7 Valid thru ${until} \xB7 Verify: ${CANON_ORIGIN}/api/pay/verify-license`;
}
function emitProUpgradeCta({
  pkgSlug,
  starterSkuId,
  cliffSlug,
  quiet = false,
  jsonMode = false,
  suppressUpsell = false,
  isUsageError = false,
  findingsDetected = true,
  exitCode = 0,
  env = process.env,
  stream = process.stderr
} = {}) {
  const isSilent = suppressUpsell || isUsageError || quiet || jsonMode || env.SYZYGY_NO_CTA === "1" || env.SYZYGY_QUIET === "1";
  if (isSilent) return false;
  if (exitCode === 1 || exitCode === 64 || exitCode === 2 && !findingsDetected) return false;
  if (exitCode === 0 && (env.CI === "true" || !stream?.isTTY)) return false;
  const params = new URLSearchParams({ dealroom: "commercial" });
  if (cliffSlug) params.set("cliff", cliffSlug);
  if (pkgSlug) params.set("pkg", pkgSlug);
  if (starterSkuId) params.set("sku", starterSkuId);
  const url = `${CANON_ORIGIN}/?${params.toString()}`;
  const msg = exitCode === 2 ? `[SYZYGY] Non-compliant findings detected. Automate remediation & 14d Pro trial: ${url}
` : `[SYZYGY] Apache-2.0 Core \xB7 14d ML-DSA-87 Pro Trial or \u20AC249/mo Starter: ${url}
`;
  stream.write(msg);
  return true;
}

// packages/syzygy-cleanroom-bank-verify/bin/syzygy-bank-verify.mjs
import fs2 from "node:fs";

// packages/syzygy-cleanroom-bank-verify/src/rules/catalog.mjs
var PILLAR_IDS = Object.freeze(["core", "cutover", "rails", "custody", "crisis"]);
var RULES_CATALOG = Object.freeze([
  // ── Pillar 1: Clean-Room Core & Solvency (#209 CLEAN-CORE-128) ──
  { id: "BNK-001", pillar: "core", studio: "#209", severity: "CRITICAL", title: "Exact int128 Double-Entry Balance Conservation", citation: "SYZYGY Core Ledger Invariant (K1)" },
  { id: "BNK-002", pillar: "core", studio: "#209", severity: "CRITICAL", title: "SHA-3-512 Merkle Sum Tree Solvency Proof", citation: "SHA-3-512 MST Conservation (K1 / TV1)" },
  { id: "BNK-003", pillar: "core", studio: "#209", severity: "CRITICAL", title: "HotStuff-2 BFT-in-TEE Quorum (CFT Raft Rejected)", citation: "Assume-Breach BFT Veto V1 / C1" },
  { id: "BNK-004", pillar: "core", studio: "#209", severity: "HIGH", title: "Goldilocks 64-Query FRI ZK-STARK Solvency Watermark", citation: "Zero-PII Proof-of-Solvency (<4.7 ms)" },
  { id: "BNK-005", pillar: "core", studio: "#209", severity: "HIGH", title: "Storage OOB Checksum & RPO=0 WAL Integrity", citation: "Deterministic Storage Fault Tolerance" },
  { id: "BNK-006", pillar: "core", studio: "#209", severity: "CRITICAL", title: "Zero Unlicensed Reserve Minting / Charter Lock", citation: "Central Bank Charter Veto BV1" },
  // ── Pillar 2: Assume-Breach Cutover & Statutory Air-Gaps (#210 ASSUME-BREACH-CUTOVER) ──
  { id: "BNK-007", pillar: "cutover", studio: "#210", severity: "CRITICAL", title: "Hardware EAL7+ One-Way Optical Data Diode Enforcement", citation: "Zero Bidirectional Bridge Veto TV2 / B2" },
  { id: "BNK-008", pillar: "cutover", studio: "#210", severity: "CRITICAL", title: "3-Way External Truth Reconciliation (0-Cent Residual)", citation: "FS-ISAC Resilience Congress + CB camt.053 + CSD/MoMo (K2)" },
  { id: "BNK-009", pillar: "cutover", studio: "#210", severity: "CRITICAL", title: "GREEN/AMBER/RED Triage & Insured Deposit Protection", citation: "EU DGSD / US FDIC Veto BV2 / TV4" },
  { id: "BNK-010", pillar: "cutover", studio: "#210", severity: "HIGH", title: "UETR-Keyed Progressive Cohort Cutover & <=30s Rollback", citation: "Zero Unrehearsed Big-Bang Veto TV6" },
  { id: "BNK-011", pillar: "cutover", studio: "#210", severity: "HIGH", title: "Adversarial Shadow-Run Divergence Trap Gate", citation: "SHADOW-TRAP Pre-Cutover Parity" },
  { id: "BNK-012", pillar: "cutover", studio: "#210", severity: "CRITICAL", title: "Hard 3-Way Statutory Air-Gap (Div #21 <-> #19 <-> #20)", citation: "31 U.S.C. \xA75318(g)(2) / 26 U.S.C. \xA76103 / MAAC Art. 22 / DAC Art. 16 (BV5)" },
  // ── Pillar 3: Global Multi-Rail LSM, PvP/DvP & Sanctions (#211 GLOBAL-MULTI-RAIL-LSM) ──
  { id: "BNK-013", pillar: "rails", studio: "#211", severity: "CRITICAL", title: "12-Corridor Exact Cycle+LP RTGS LSM & BIS WP 1318 Guard", citation: "BIS WP 1318 (16 Dec 2025) / K4 / C2 / EV4" },
  { id: "BNK-014", pillar: "rails", studio: "#211", severity: "CRITICAL", title: "Atomic FX PvP Zero Herstatt Loss & RED Quarantine Fence", citation: "CLS / TIPS Cross Currency / Buna / PAPSS / HTLC-PQC (B4 / B6)" },
  { id: "BNK-015", pillar: "rails", studio: "#211", severity: "HIGH", title: "11 Oct 2027 EU/UK/CH T+1 DvP & Zero CSD Rehypothecation", citation: "EU Reg 2025/2075 / UK CREST / SIX SIS T+1" },
  { id: "BNK-016", pillar: "rails", studio: "#211", severity: "HIGH", title: "Global ISO 20022 pacs.008, LEI Mod-97 & SR2027 Alignment", citation: "SWIFT CBPR+ Aug 2026 SR2027 Deferral / Reg 2024/886 VoP (GV2)" },
  { id: "BNK-017", pillar: "rails", studio: "#211", severity: "CRITICAL", title: "MoMo_TRUST_ESCROW 0-Cent Mobile-Money Reconciliation", citation: "Kenya M-Pesa / Africa PAPSS / NIBSS NIP Escrow Invariant (GV5)" },
  { id: "BNK-018", pillar: "rails", studio: "#211", severity: "CRITICAL", title: "HTTP 451 Sanctions Rail Hard-Block & SYZ-POLICY-CN CIPS Gate", citation: "EU Reg 833/2014 Art. 5ac / OFAC SDN / ITSR / UNSC (GV6 / GV7)" },
  // ── Pillar 4: Proactive PQC Custody & PKI (#212 AEGIS-PROACTIVE-CUSTODY) ──
  { id: "BNK-019", pillar: "custody", studio: "#212", severity: "CRITICAL", title: "Out-of-Band Attested Signing Intent Proof (OSIP)", citation: "PLUMP SPIDER / Pix Gateway HSM Hijack Defense (TV3 / C3)" },
  { id: "BNK-020", pillar: "custody", studio: "#212", severity: "CRITICAL", title: "Two-Tier PQC Compliance (Rejects Per-Tx SLH-DSA & Pure-FHE)", citation: "ML-DSA-87 Inline + 10s Merkle SLH-DSA-256s (V4 / B8 / K3)" },
  { id: "BNK-021", pillar: "custody", studio: "#212", severity: "HIGH", title: "NSA CNSA 2.0 FAQ v2.2 vs. Orthogonal FIPS 205 SLH-DSA Split", citation: "NSA CNSA 2.0 FAQ v2.2 (Oct 2026) Honesty Veto BV10" },
  { id: "BNK-022", pillar: "custody", studio: "#212", severity: "CRITICAL", title: "Aegis t-of-n 60s Proactive Refresh & <18.4 us Cryo-Crowbar", citation: "FIPS 140-3 L4 Volatile PUF / BCH(511,139,55) >=256 bits (B5)" },
  { id: "BNK-023", pillar: "custody", studio: "#212", severity: "HIGH", title: "MTC-CA Independent Merkle Trust Root (Zero Legacy CA Dependency)", citation: "IETF draft-ietf-plants-merkle-tree-certs-09 (B2)" },
  { id: "BNK-024", pillar: "custody", studio: "#212", severity: "HIGH", title: "OASIS PKCS #11 v3.2 Non-Extractable Hardware Key Lock", citation: "OASIS PKCS #11 v3.2 (Jun 2026) / Volatile Root Only" },
  // ── Pillar 5: Crisis Continuity, Resilience & Governance (#213 CRISIS-CONTINUITY-OFFLINE) ──
  { id: "BNK-025", pillar: "crisis", studio: "#213", severity: "CRITICAL", title: "FS-ISAC Resilience Congress (Sheltered Harbor) <24h WORM Recovery", citation: "FS-ISAC Resilience Congress (Sheltered Harbor specification) / B7" },
  { id: "BNK-026", pillar: "crisis", studio: "#213", severity: "CRITICAL", title: "Basel III LCR >=100% & NSFR >=100% (No DLT Exemption)", citation: "BCBS Basel III / EU CRR III Reg 2024/1623 (BV3 / B3)" },
  { id: "BNK-027", pillar: "crisis", studio: "#213", severity: "HIGH", title: "Hardware-Bounded Offline Caps & Enacted-vs-Proposed Law Guard", citation: "COM(2023) 369 / 91 FR 30627 / 89 FR 80135 / Pending OJ L PSD3-PSR" },
  { id: "BNK-028", pillar: "crisis", studio: "#213", severity: "HIGH", title: "7-Jurisdiction Operational Resilience & Stressed CTPP Exit", citation: "EU DORA / UK PS21-3 & CTP / FINMA / APRA CPS 230 / MAS / HKMA / OSFI (GV8)" },
  { id: "BNK-029", pillar: "crisis", studio: "#213", severity: "HIGH", title: "GDPR Art. 22 & EU AI Act Human-in-the-Loop Hold Gate", citation: "GDPR Art. 22 / EU AI Act Annex III (BV11)" },
  { id: "BNK-030", pillar: "crisis", studio: "#213", severity: "CRITICAL", title: "Standalone Dual-Entity Zero-FOCI & Zero-Contamination Lock", citation: "Syzygy Holdings B.V. vs. Independent Syzygy Defense, Inc. (BV12)" }
]);
var RULES_BY_ID = Object.freeze(
  Object.fromEntries(RULES_CATALOG.map((rule) => [rule.id, rule]))
);

// packages/syzygy-cleanroom-bank-verify/src/math/int128Ledger.mjs
import crypto2 from "node:crypto";
var INT128_MIN = -(1n << 127n);
var INT128_MAX = (1n << 127n) - 1n;
var INTEGER_STR_RE = /^-?\d+$/;
function parseExactInt128(value, label = "amount") {
  if (typeof value === "bigint") {
    if (value < INT128_MIN || value > INT128_MAX) {
      throw new RangeError(`${label} exceeds signed int128 bounds`);
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value)) {
      throw new TypeError(`${label} must be an exact integer string or BigInt (unsafe number rejected)`);
    }
    return BigInt(value);
  }
  if (typeof value === "string" && INTEGER_STR_RE.test(value.trim())) {
    const parsed = BigInt(value.trim());
    if (parsed < INT128_MIN || parsed > INT128_MAX) {
      throw new RangeError(`${label} exceeds signed int128 bounds`);
    }
    return parsed;
  }
  throw new TypeError(`${label} must be a canonical integer string or BigInt`);
}
function sha3_512Hex(data) {
  return crypto2.createHash("sha3-512").update(data).digest("hex");
}
function hashMerkleSumLeaf(accountId, balanceMinor) {
  const bal = parseExactInt128(balanceMinor, "leaf.balanceMinor");
  return {
    hashHex: sha3_512Hex(`SYZ_MST_LEAF|${String(accountId)}|${bal.toString()}`),
    sumMinor: bal
  };
}
function hashMerkleSumNode(leftHashHex, leftSumMinor, rightHashHex, rightSumMinor) {
  const lSum = parseExactInt128(leftSumMinor, "leftSumMinor");
  const rSum = parseExactInt128(rightSumMinor, "rightSumMinor");
  const total = lSum + rSum;
  if (total < INT128_MIN || total > INT128_MAX) {
    throw new RangeError("Merkle Sum Tree node sum exceeds signed int128 bounds");
  }
  return {
    hashHex: sha3_512Hex(
      `SYZ_MST_NODE|${leftHashHex}|${lSum.toString()}|${rightHashHex}|${rSum.toString()}|${total.toString()}`
    ),
    sumMinor: total
  };
}
function buildMerkleSumTree(leaves) {
  if (!Array.isArray(leaves) || leaves.length === 0) {
    throw new Error("Merkle Sum Tree requires at least 1 leaf");
  }
  const levels = [];
  let current = leaves.map((leaf) => hashMerkleSumLeaf(leaf.accountId, leaf.balanceMinor));
  levels.push(current);
  while (current.length > 1) {
    const next = [];
    for (let i = 0; i < current.length; i += 2) {
      const left = current[i];
      const right = current[i + 1] ?? { hashHex: sha3_512Hex("SYZ_MST_PAD|0"), sumMinor: 0n };
      next.push(hashMerkleSumNode(left.hashHex, left.sumMinor, right.hashHex, right.sumMinor));
    }
    levels.push(next);
    current = next;
  }
  return {
    rootHashHex: current[0].hashHex,
    rootSumMinor: current[0].sumMinor.toString(),
    depth: levels.length - 1,
    levels
  };
}
function createMerkleSumProof(tree, leafIndex) {
  const path = [];
  let idx = leafIndex;
  for (let lvl = 0; lvl < tree.levels.length - 1; lvl += 1) {
    const nodes = tree.levels[lvl];
    const isRight = idx % 2 === 1;
    const siblingIdx = isRight ? idx - 1 : idx + 1;
    const sibling = nodes[siblingIdx] ?? { hashHex: sha3_512Hex("SYZ_MST_PAD|0"), sumMinor: 0n };
    path.push({
      side: isRight ? "left" : "right",
      hashHex: sibling.hashHex,
      sumMinor: sibling.sumMinor.toString()
    });
    idx = Math.floor(idx / 2);
  }
  return path;
}
function verifyDoubleEntryInt128(coreLedger) {
  try {
    const debits = parseExactInt128(coreLedger?.totalDebitsMinor, "totalDebitsMinor");
    const credits = parseExactInt128(coreLedger?.totalCreditsMinor, "totalCreditsMinor");
    const residual = debits - credits;
    let postingsValid = true;
    let postingDebitSum = 0n;
    let postingCreditSum = 0n;
    if (Array.isArray(coreLedger?.samplePostings)) {
      for (const p of coreLedger.samplePostings) {
        const d = parseExactInt128(p?.debitMinor, "posting.debitMinor");
        const c = parseExactInt128(p?.creditMinor, "posting.creditMinor");
        if (d < 0n || c < 0n || d !== c) {
          postingsValid = false;
          break;
        }
        postingDebitSum += d;
        postingCreditSum += c;
        if (postingDebitSum > INT128_MAX || postingCreditSum > INT128_MAX) {
          throw new RangeError("samplePostings aggregate exceeds signed int128 bounds");
        }
      }
      if (postingDebitSum > debits || postingCreditSum > credits) {
        postingsValid = false;
      }
    }
    return {
      valid: residual === 0n && debits >= 0n && postingsValid,
      debitsMinor: debits.toString(),
      creditsMinor: credits.toString(),
      residualMinor: residual.toString(),
      samplePostingSumMinor: postingDebitSum.toString(),
      postingsValid
    };
  } catch (err) {
    return {
      valid: false,
      debitsMinor: "NaN",
      creditsMinor: "NaN",
      residualMinor: "INVALID",
      error: err instanceof Error ? err.message : String(err)
    };
  }
}
function verifyMerkleSumProof(mstSpec) {
  try {
    if (!mstSpec || !mstSpec.leaf || !Array.isArray(mstSpec.proofPath)) {
      return { valid: false, reason: "Missing Merkle Sum Tree leaf or proofPath" };
    }
    let current = hashMerkleSumLeaf(mstSpec.leaf.accountId, mstSpec.leaf.balanceMinor);
    if (current.sumMinor < 0n) {
      return { valid: false, reason: "Negative leaf balance rejected in solvency tree" };
    }
    for (const step of mstSpec.proofPath) {
      const sibSum = parseExactInt128(step.sumMinor, "proofStep.sumMinor");
      if (sibSum < 0n) {
        return { valid: false, reason: "Negative sibling sum rejected in solvency tree" };
      }
      if (step.side === "left") {
        current = hashMerkleSumNode(step.hashHex, sibSum, current.hashHex, current.sumMinor);
      } else if (step.side === "right") {
        current = hashMerkleSumNode(current.hashHex, current.sumMinor, step.hashHex, sibSum);
      } else {
        return { valid: false, reason: `Invalid proof step side: ${String(step.side)}` };
      }
    }
    const declaredLiab = parseExactInt128(
      mstSpec.declaredTotalLiabilitiesMinor,
      "declaredTotalLiabilitiesMinor"
    );
    const rootMatches = current.hashHex === String(mstSpec.rootHashHex || "").toLowerCase();
    const sumDrift = current.sumMinor - declaredLiab;
    return {
      valid: rootMatches && sumDrift === 0n,
      computedRootHashHex: current.hashHex,
      computedRootSumMinor: current.sumMinor.toString(),
      sumDriftMinor: sumDrift.toString(),
      rootMatches
    };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : String(err)
    };
  }
}

// packages/syzygy-cleanroom-bank-verify/src/rules/pillar1_cleanCore.mjs
var GOLDILOCKS_PRIME = "18446744069414584321";
function finding(ruleId, pass, message, evidence) {
  const meta = RULES_BY_ID[ruleId];
  return {
    ruleId,
    pillar: meta.pillar,
    studio: meta.studio,
    severity: meta.severity,
    status: pass ? "PASS" : "FAIL",
    message,
    citation: meta.citation,
    evidence
  };
}
function evaluatePillar1CleanCore(bundle) {
  const core = bundle?.core ?? {};
  const results = [];
  const de = verifyDoubleEntryInt128(core);
  results.push(
    finding(
      "BNK-001",
      de.valid,
      de.valid ? `Exact int128 double-entry balance conserved (residual=${de.residualMinor} minor units).` : `Double-entry conservation failed (residual=${de.residualMinor}${de.error ? `; ${de.error}` : ""}).`,
      de
    )
  );
  const mst = verifyMerkleSumProof(core.merkleSumTree);
  results.push(
    finding(
      "BNK-002",
      mst.valid,
      mst.valid ? `SHA-3-512 Merkle Sum Tree inclusion & 0-cent sum conservation verified (${mst.computedRootSumMinor} minor units).` : `Merkle Sum Tree verification failed (${mst.reason ?? `rootMatches=${mst.rootMatches}, drift=${mst.sumDriftMinor}`}).`,
      mst
    )
  );
  const cons = core.consensus ?? {};
  const f = Number(cons.byzantineFaultsTolerated);
  const n = Number(cons.totalValidators);
  const q = Number(cons.quorumAttestedSigs);
  const bftPass = cons.protocol === "HOTSTUFF2_BFT_TEE" && Number.isInteger(f) && f >= 1 && Number.isInteger(n) && n >= 3 * f + 1 && Number.isInteger(q) && q >= 2 * f + 1 && cons.teeAttested === true;
  results.push(
    finding(
      "BNK-003",
      bftPass,
      bftPass ? `HotStuff-2 BFT-in-TEE quorum verified (${q}/${n} attested enclave commit certs, f=${f}).` : `BFT-in-TEE requirement violated (protocol=${String(cons.protocol)}, q=${q}, n=${n}, f=${f}, teeAttested=${Boolean(cons.teeAttested)}).`,
      { protocol: cons.protocol, f, n, quorumAttestedSigs: q, teeAttested: Boolean(cons.teeAttested) }
    )
  );
  const zk = core.zkSolvency ?? {};
  const zkPass = String(zk.fieldPrime) === GOLDILOCKS_PRIME && Number(zk.friQueries) >= 64 && Number(zk.verifyMs) > 0 && Number(zk.verifyMs) < 4.7 && Number(zk.rawDepositorPiiBytes) === 0;
  results.push(
    finding(
      "BNK-004",
      zkPass,
      zkPass ? `Goldilocks 64q FRI ZK-STARK solvency watermark verified (${zk.verifyMs} ms < 4.7 ms, 0 B depositor PII).` : `ZK-STARK solvency watermark failed (prime=${String(zk.fieldPrime)}, friQueries=${zk.friQueries}, verifyMs=${zk.verifyMs}, piiBytes=${zk.rawDepositorPiiBytes}).`,
      zk
    )
  );
  const wal = core.wal ?? {};
  const walPass = Number(wal.oobChecksumBits) >= 128 && Number(wal.corruptedFrames) === 0 && Number(wal.rpoSeconds) === 0;
  results.push(
    finding(
      "BNK-005",
      walPass,
      walPass ? `Storage ${wal.oobChecksumBits}-bit OOB checksums & RPO=0 deterministic WAL verified (0 corrupted frames).` : `WAL storage integrity failed (oobBits=${wal.oobChecksumBits}, corruptedFrames=${wal.corruptedFrames}, rpoSeconds=${wal.rpoSeconds}).`,
      wal
    )
  );
  let mintZero = false;
  let mintVal = "INVALID";
  try {
    const minted = parseExactInt128(core.unlicensedReserveMintMinor ?? "0", "unlicensedReserveMintMinor");
    mintVal = minted.toString();
    mintZero = minted === 0n && core.charterBypassAttempted === false;
  } catch {
    mintZero = false;
  }
  results.push(
    finding(
      "BNK-006",
      mintZero,
      mintZero ? "Central-bank charter & monetary reserve conservation lock verified (0 unlicensed reserve minting)." : `Veto BV1 triggered: unlicensedReserveMintMinor=${mintVal}, charterBypassAttempted=${Boolean(core.charterBypassAttempted)}.`,
      { unlicensedReserveMintMinor: mintVal, charterBypassAttempted: Boolean(core.charterBypassAttempted) }
    )
  );
  return { findings: results, doubleEntryResidualMinor: de.residualMinor };
}

// packages/syzygy-cleanroom-bank-verify/src/crypto/intentAndFirewall.mjs
import crypto4 from "node:crypto";

// packages/syzygy-cleanroom-bank-verify/src/crypto/twoTierPqcVerify.mjs
import crypto3 from "node:crypto";

// node_modules/@noble/hashes/utils.js
function isBytes(a) {
  return a instanceof Uint8Array || ArrayBuffer.isView(a) && a.constructor.name === "Uint8Array" && "BYTES_PER_ELEMENT" in a && a.BYTES_PER_ELEMENT === 1;
}
var atitle = (title) => title ? `"${title}" ` : "";
var hasOwn = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function anumber(n, title = "") {
  if (typeof n !== "number")
    throw new TypeError(atitle(title) + "expected number, got " + typeof n);
  if (!Number.isSafeInteger(n) || n < 0)
    throw new RangeError(atitle(title) + "expected integer >= 0, got " + n);
  return n;
}
function _checkOutputLength(length, title = "outputLen") {
  anumber(length, title);
  if (length >= 2 ** 29)
    throw new RangeError(atitle(title) + "expected fewer than 2^29 bytes");
  return length;
}
function abool(value, title = "") {
  if (typeof value !== "boolean")
    throw new TypeError(atitle(title) + "expected boolean, got type=" + typeof value);
  return value;
}
function abytes(value, length, title = "") {
  if (isBytes(value) && (length === void 0 || value.length === length))
    return value;
  if (length !== void 0)
    anumber(length, "length");
  const bytes = isBytes(value);
  const ofLen = length !== void 0 ? ` of length ${length}` : "";
  const got = bytes ? `length=${value.length}` : `type=${typeof value}`;
  const message = atitle(title) + "expected Uint8Array" + ofLen + ", got " + got;
  if (!bytes)
    throw new TypeError(message);
  throw new RangeError(message);
}
function ahash(h) {
  if (typeof h !== "function" || typeof h.create !== "function")
    throw new TypeError("expected hash wrapped by utils.createHasher");
  if (Object.prototype.hasOwnProperty.call(h, "tupleMode") && h.tupleMode)
    throw new TypeError("expected a byte-stream hash");
  anumber(h.outputLen);
  anumber(h.blockLen);
  if (h.outputLen < 1 || h.blockLen < 1)
    throw new Error("hash blockLen / outputLen must be >= 1");
}
var aobject = (value, label) => {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(atitle(label === "object" ? "" : label) + "expected object, got type=" + typeof value);
};
var aopts = (value, label) => {
  aobject(value, label);
  if (ArrayBuffer.isView(value))
    throw new TypeError(`"${label}" expected object, got ArrayBuffer view`);
  if (hasOwn(value, "__proto__"))
    throw new TypeError(`"${label}.__proto__" is not allowed`);
};
function aexists(instance, checkFinished = true) {
  if (checkFinished !== true && checkFinished !== false)
    throw new TypeError('"checkFinished" expected boolean, got type=' + typeof checkFinished);
  if (instance.destroyed)
    throw new Error("hash was destroyed");
  if (checkFinished && instance.finished)
    throw new Error("digest() was already called");
}
function aoutput(out, instance) {
  abytes(out, void 0, "output");
  const min = instance.outputLen;
  if (!(out.length >= min)) {
    throw new RangeError('"output" expected length >= ' + min);
  }
}
function _i32(arr) {
  return new Int32Array(arr.buffer, arr.byteOffset, Math.floor(arr.byteLength / 4));
}
function clean(...arrays) {
  for (let i = 0; i < arrays.length; i++) {
    arrays[i].fill(0);
  }
}
function createView(arr) {
  return new DataView(arr.buffer, arr.byteOffset, arr.byteLength);
}
var isLE = /* @__PURE__ */ (() => new Uint8Array(new Uint32Array([287454020]).buffer)[0] === 68)();
function byteSwap(word) {
  return word << 24 & 4278190080 | word << 8 & 16711680 | word >>> 8 & 65280 | word >>> 24 & 255;
}
function byteSwap32(arr) {
  for (let i = 0; i < arr.length; i++) {
    arr[i] = byteSwap(arr[i]);
  }
  return arr;
}
var swap32IfBE = isLE ? (u) => u : byteSwap32;
var hasHexBuiltin = /* @__PURE__ */ (() => (
  // @ts-ignore
  typeof Uint8Array.from([]).toHex === "function" && typeof Uint8Array.fromHex === "function"
))();
var hexes = /* @__PURE__ */ Array.from({ length: 256 }, (_, i) => i.toString(16).padStart(2, "0"));
function bytesToHex(bytes) {
  abytes(bytes);
  if (hasHexBuiltin)
    return bytes.toHex();
  const batch = [];
  let hex = "";
  for (const byte of bytes) {
    batch.push(hexes[byte]);
    if (batch.length === 4096) {
      hex += batch.join("");
      batch.length = 0;
    }
  }
  return hex + batch.join("");
}
function concatBytes(...arrays) {
  let sum = 0;
  for (let i = 0; i < arrays.length; i++) {
    const a = arrays[i];
    abytes(a);
    sum += a.length;
  }
  const res = new Uint8Array(sum);
  for (let i = 0, pad = 0; i < arrays.length; i++) {
    const a = arrays[i];
    res.set(a, pad);
    pad += a.length;
  }
  return res;
}
function checkOpts(defaults, opts, title = "opts", keys = []) {
  aopts(defaults, "defaults");
  if (opts !== void 0)
    aopts(opts, title);
  const merged = Object.assign(/* @__PURE__ */ Object.create(null), defaults, opts);
  if (opts === void 0)
    return merged;
  const proto = Object.getPrototypeOf(opts);
  if ((proto === Object.prototype || proto === null) && Object.getOwnPropertyNames(opts).length === Object.keys(opts).length)
    return merged;
  for (const k of keys.concat(Object.keys(defaults))) {
    if (hasOwn(opts, k)) {
      if (!Object.prototype.propertyIsEnumerable.call(opts, k))
        merged[k] = opts[k];
    } else if (k in opts) {
      for (let p = proto; p !== null; p = Object.getPrototypeOf(p)) {
        if (!hasOwn(p, k))
          continue;
        if (p === Object.prototype)
          break;
        throw new TypeError(`"${k}" option must be an own property`);
      }
    }
  }
  return merged;
}
function _hashOnce(hash, message) {
  try {
    _checkOutputLength(hash.outputLen);
    return hash.update(message).digest();
  } catch (error) {
    hash.destroy();
    throw error;
  }
}
function _digestOutput(hash) {
  let out;
  try {
    out = new Uint8Array(_checkOutputLength(hash.outputLen));
    hash.digestInto(out);
    return out;
  } catch (error) {
    if (out)
      clean(out);
    hash.destroy();
    throw error;
  }
}
function _wrapShortHash(stateful, maxLen, direct, onlyDefaultOpts = false) {
  const U8_PROTOTYPE = Uint8Array.prototype;
  const GET_PROTOTYPE = Object.getPrototypeOf;
  const IS_VIEW = ArrayBuffer.isView;
  const HAS_OWN = Object.prototype.hasOwnProperty;
  const GET_TAG = Object.getOwnPropertyDescriptor(GET_PROTOTYPE(U8_PROTOTYPE), Symbol.toStringTag).get;
  const oneShot = (msg, opts) => (
    // These intrinsic checks cannot invoke input-controlled code: Proxies fail isView before
    // getPrototypeOf, while subclasses, Buffer, cross-realm views, and forged metadata stay on the
    // stateful path. Passing all checks guarantees a plain Uint8Array, so abytes(msg) is skipped.
    onlyDefaultOpts && opts !== void 0 || !IS_VIEW(msg) || GET_PROTOTYPE(msg) !== U8_PROTOTYPE || GET_TAG.call(msg) !== "Uint8Array" || HAS_OWN.call(msg, "length") || HAS_OWN.call(msg, "buffer") || HAS_OWN.call(msg, "byteOffset") || HAS_OWN.call(msg, "byteLength") || msg.length > maxLen ? stateful(msg, opts) : direct(msg, msg.length)
  );
  return Object.freeze(Object.assign(oneShot, stateful));
}
function _initHasher(hashC, hashCons, info) {
  const tmp = hashCons(void 0);
  hashC.outputLen = tmp.outputLen;
  hashC.blockLen = tmp.blockLen;
  hashC.canXOF = tmp.canXOF;
  hashC.create = (opts) => hashCons(opts);
  if (info)
    Object.assign(hashC, info);
  return Object.freeze(hashC);
}
function _createHasher(hashCons, info) {
  const hashC = (msg, opts) => {
    const h = hashCons(opts);
    try {
      return h.update(msg).digest();
    } catch (error) {
      h.destroy();
      throw error;
    }
  };
  return _initHasher(hashC, hashCons, info);
}
function _createXOFHasher(hashCons, info) {
  const hashC = (msg, opts) => _hashOnce(hashCons(opts), msg);
  return _initHasher(hashC, hashCons, info);
}
function randomBytes(bytesLength = 32) {
  anumber(bytesLength, "bytesLength");
  const cr = typeof globalThis === "object" ? globalThis.crypto : null;
  if (typeof cr?.getRandomValues !== "function")
    throw new Error("crypto.getRandomValues must be defined");
  if (bytesLength > 65536)
    throw new RangeError(`"bytesLength" expected <= 65536, got ${bytesLength}`);
  return cr.getRandomValues(new Uint8Array(bytesLength));
}
var oidNist = (suffix) => ({
  // Current NIST hashAlgs suffixes used here fit in one DER subidentifier octet.
  // Larger suffix values would need base-128 OID encoding and a different length byte.
  oid: Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2, suffix])
});

// node_modules/@noble/hashes/sha3.js
var SHA3_IOTA = /* @__PURE__ */ (() => {
  const t = new Int32Array(48);
  for (let round = 0, R = 1; round < 24; round++) {
    for (let j = 0; j < 7; j++) {
      R = (R << 1 ^ (R >> 7) * 113) & 255;
      if (R & 2) {
        if (j === 0)
          t[round] ^= 1;
        else
          t[round + 24] ^= 1 << (1 << j - 1) - 1;
      }
    }
  }
  return t;
})();
var SHA3_SCRATCH = /* @__PURE__ */ new Int32Array(50);
var rotl = (x, s) => x << s | x >>> 32 - s;
function keccakP1600BI(s, rounds) {
  const t = SHA3_SCRATCH;
  let v;
  let c0, c1, c2, c3, c4;
  let c5, c6, c7, c8, c9;
  let d0, d1, d2, d3, d4;
  let d5, d6, d7, d8, d9;
  let e0, e1, e2, e3, e4;
  c0 = s[0] ^ s[10] ^ s[20] ^ s[30] ^ s[40];
  c1 = s[1] ^ s[11] ^ s[21] ^ s[31] ^ s[41];
  c2 = s[2] ^ s[12] ^ s[22] ^ s[32] ^ s[42];
  c3 = s[3] ^ s[13] ^ s[23] ^ s[33] ^ s[43];
  c4 = s[4] ^ s[14] ^ s[24] ^ s[34] ^ s[44];
  c5 = s[5] ^ s[15] ^ s[25] ^ s[35] ^ s[45];
  c6 = s[6] ^ s[16] ^ s[26] ^ s[36] ^ s[46];
  c7 = s[7] ^ s[17] ^ s[27] ^ s[37] ^ s[47];
  c8 = s[8] ^ s[18] ^ s[28] ^ s[38] ^ s[48];
  c9 = s[9] ^ s[19] ^ s[29] ^ s[39] ^ s[49];
  const start = 24 - rounds;
  for (let round = start & ~1; round < 24; round++) {
    if (round < start)
      t.set(s);
    else {
      const a = s, b = t;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
    round++;
    {
      const a = t, b = s;
      d0 = rotl(c3, 1) ^ c8;
      d1 = c2 ^ c9;
      d2 = rotl(c5, 1) ^ c0;
      d3 = c4 ^ c1;
      d4 = rotl(c7, 1) ^ c2;
      d5 = c6 ^ c3;
      d6 = rotl(c9, 1) ^ c4;
      d7 = c8 ^ c5;
      d8 = rotl(c1, 1) ^ c6;
      d9 = c0 ^ c7;
      e0 = a[0] ^ d0;
      e1 = rotl(a[12] ^ d2, 22);
      e2 = rotl(a[25] ^ d5, 22);
      e3 = rotl(a[37] ^ d7, 11);
      e4 = rotl(a[48] ^ d8, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round];
      b[0] = v;
      c0 = v;
      v = e1 ^ ~e2 & e3;
      b[2] = v;
      c2 = v;
      v = ~e2 ^ (e3 | e4);
      b[4] = v;
      c4 = v;
      v = e3 ^ e4 & e0;
      b[6] = v;
      c6 = v;
      v = e4 ^ (e0 | e1);
      b[8] = v;
      c8 = v;
      e0 = rotl(a[6] ^ d6, 14);
      e1 = rotl(a[18] ^ d8, 10);
      e2 = rotl(a[21] ^ d1, 2);
      e3 = rotl(a[33] ^ d3, 23);
      e4 = rotl(a[45] ^ d5, 31);
      v = e0 ^ e1 & e2;
      b[10] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[12] = v;
      c2 ^= v;
      v = e2 ^ (~e3 | e4);
      b[14] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[16] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[18] = v;
      c8 ^= v;
      e0 = rotl(a[3] ^ d3, 1);
      e1 = rotl(a[14] ^ d4, 3);
      e2 = rotl(a[27] ^ d7, 13);
      e3 = rotl(a[38] ^ d8, 4);
      e4 = rotl(a[40] ^ d0, 9);
      v = e0 ^ e1 & e2;
      b[20] = v;
      c0 ^= v;
      v = e1 ^ (e2 | e3);
      b[22] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[24] = v;
      c4 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[26] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[28] = v;
      c8 ^= v;
      e0 = rotl(a[9] ^ d9, 14);
      e1 = rotl(a[10] ^ d0, 18);
      e2 = rotl(a[22] ^ d2, 5);
      e3 = rotl(a[35] ^ d5, 8);
      e4 = rotl(a[46] ^ d6, 28);
      v = e0 ^ (e1 | e2);
      b[30] = v;
      c0 ^= v;
      v = e1 ^ e2 & ~e3;
      b[32] = v;
      c2 ^= v;
      v = e2 ^ e3 & e4;
      b[34] = v;
      c4 ^= v;
      v = e3 ^ (e4 | e0);
      b[36] = v;
      c6 ^= v;
      v = e4 ^ e0 & e1;
      b[38] = v;
      c8 ^= v;
      e0 = rotl(a[4] ^ d4, 31);
      e1 = rotl(a[17] ^ d7, 28);
      e2 = rotl(a[29] ^ d9, 20);
      e3 = rotl(a[31] ^ d1, 21);
      e4 = rotl(a[42] ^ d2, 1);
      v = e0 ^ e1 & e2;
      b[40] = v;
      c0 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[42] = v;
      c2 ^= v;
      v = e2 ^ (e3 | e4);
      b[44] = v;
      c4 ^= v;
      v = e3 ^ e4 & e0;
      b[46] = v;
      c6 ^= v;
      v = e4 ^ (e0 | e1);
      b[48] = v;
      c8 ^= v;
      e0 = a[1] ^ d1;
      e1 = rotl(a[13] ^ d3, 22);
      e2 = rotl(a[24] ^ d4, 21);
      e3 = rotl(a[36] ^ d6, 10);
      e4 = rotl(a[49] ^ d9, 7);
      v = e0 ^ e1 & e2 ^ SHA3_IOTA[round + 24];
      b[1] = v;
      c1 = v;
      v = e1 ^ ~e2 & e3;
      b[3] = v;
      c3 = v;
      v = ~e2 ^ (e3 | e4);
      b[5] = v;
      c5 = v;
      v = e3 ^ e4 & e0;
      b[7] = v;
      c7 = v;
      v = e4 ^ (e0 | e1);
      b[9] = v;
      c9 = v;
      e0 = rotl(a[7] ^ d7, 14);
      e1 = rotl(a[19] ^ d9, 10);
      e2 = rotl(a[20] ^ d0, 1);
      e3 = rotl(a[32] ^ d2, 22);
      e4 = rotl(a[44] ^ d4, 30);
      v = e0 ^ e1 & e2;
      b[11] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[13] = v;
      c3 ^= v;
      v = e2 ^ (~e3 | e4);
      b[15] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[17] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[19] = v;
      c9 ^= v;
      e0 = a[2] ^ d2;
      e1 = rotl(a[15] ^ d5, 3);
      e2 = rotl(a[26] ^ d6, 12);
      e3 = rotl(a[39] ^ d9, 4);
      e4 = rotl(a[41] ^ d1, 9);
      v = e0 ^ e1 & e2;
      b[21] = v;
      c1 ^= v;
      v = e1 ^ (e2 | e3);
      b[23] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[25] = v;
      c5 ^= v;
      v = e3 ^ (e4 | ~e0);
      b[27] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[29] = v;
      c9 ^= v;
      e0 = rotl(a[8] ^ d8, 13);
      e1 = rotl(a[11] ^ d1, 18);
      e2 = rotl(a[23] ^ d3, 5);
      e3 = rotl(a[34] ^ d4, 7);
      e4 = rotl(a[47] ^ d7, 28);
      v = e0 ^ (e1 | e2);
      b[31] = v;
      c1 ^= v;
      v = e1 ^ e2 & ~e3;
      b[33] = v;
      c3 ^= v;
      v = e2 ^ e3 & e4;
      b[35] = v;
      c5 ^= v;
      v = e3 ^ (e4 | e0);
      b[37] = v;
      c7 ^= v;
      v = e4 ^ e0 & e1;
      b[39] = v;
      c9 ^= v;
      e0 = rotl(a[5] ^ d5, 31);
      e1 = rotl(a[16] ^ d6, 27);
      e2 = rotl(a[28] ^ d8, 19);
      e3 = rotl(a[30] ^ d0, 20);
      e4 = rotl(a[43] ^ d3, 1);
      v = e0 ^ e1 & e2;
      b[41] = v;
      c1 ^= v;
      v = e1 ^ (e2 | ~e3);
      b[43] = v;
      c3 ^= v;
      v = e2 ^ (e3 | e4);
      b[45] = v;
      c5 ^= v;
      v = e3 ^ e4 & e0;
      b[47] = v;
      c7 ^= v;
      v = e4 ^ (e0 | e1);
      b[49] = v;
      c9 ^= v;
    }
  }
}
function unshuffle32(x) {
  let t = (x ^ x >>> 1) & 572662306;
  x ^= t ^ t << 1;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 8) & 65280;
  return x ^ t ^ t << 8;
}
function shuffle32(x) {
  let t = (x ^ x >>> 8) & 65280;
  x ^= t ^ t << 8;
  t = (x ^ x >>> 4) & 15728880;
  x ^= t ^ t << 4;
  t = (x ^ x >>> 2) & 202116108;
  x ^= t ^ t << 2;
  t = (x ^ x >>> 1) & 572662306;
  return x ^ t ^ t << 1;
}
function toBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const lo = unshuffle32(s[i]);
    const hi = unshuffle32(s[i + 1]);
    s[i] = lo & 65535 | hi << 16;
    s[i + 1] = lo >>> 16 | hi & 4294901760;
  }
}
function fromBI(s, words) {
  for (let i = 0; i < words; i += 2) {
    const ev = s[i];
    const od = s[i + 1];
    s[i] = shuffle32(ev & 65535 | od << 16);
    s[i + 1] = shuffle32(ev >>> 16 | od & 4294901760);
  }
}
function flipLC(s) {
  s[2] = ~s[2];
  s[3] = ~s[3];
  s[14] = ~s[14];
  s[15] = ~s[15];
  s[16] = ~s[16];
  s[17] = ~s[17];
  s[28] = ~s[28];
  s[29] = ~s[29];
  s[34] = ~s[34];
  s[35] = ~s[35];
  s[44] = ~s[44];
  s[45] = ~s[45];
}
function wipeScratch() {
  for (let i = 0; i < 50; i++)
    SHA3_SCRATCH[i] = 0;
}
function keccakP1600(s, rounds) {
  toBI(s, 50);
  flipLC(s);
  keccakP1600BI(s, rounds);
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
function absorbBlocksBI(s, data, offset, blocks, rateWords, rounds) {
  toBI(s, 50);
  flipLC(s);
  for (let b = 0; b < blocks; b++, offset += rateWords) {
    for (let i = 0; i < rateWords; i += 2) {
      const lo = unshuffle32(data[offset + i]);
      const hi = unshuffle32(data[offset + i + 1]);
      s[i] ^= lo & 65535 | hi << 16;
      s[i + 1] ^= lo >>> 16 | hi & 4294901760;
    }
    keccakP1600BI(s, rounds);
  }
  flipLC(s);
  fromBI(s, 50);
  wipeScratch();
}
var setBytes = Uint8Array.prototype.set;
var checkRounds = (rounds) => {
  anumber(rounds, "rounds");
  if (rounds < 1 || rounds > 24)
    throw new Error('"rounds" expected integer 1..24');
};
function keccakP(s, rounds = 24) {
  if (!(s instanceof Uint32Array))
    throw new TypeError('"s" expected Uint32Array(50), got type=' + typeof s);
  if (s.length !== 50)
    throw new RangeError('"s" expected Uint32Array(50), got length=' + s.length);
  checkRounds(rounds);
  keccakP1600(_i32(s), rounds);
}
var Keccak = class _Keccak {
  state;
  pos = 0;
  posOut = 0;
  finished = false;
  state32;
  // Int32Array view of `stateI32Src` (normally `state32`) that the permutation runs on.
  stateI32;
  stateI32Src;
  destroyed = false;
  blockLen;
  suffix;
  outputLen;
  canXOF;
  enableXOF = false;
  rounds;
  // NOTE: we accept arguments in bytes instead of bits here.
  constructor(blockLen, suffix, outputLen, enableXOF = false, rounds = 24) {
    anumber(blockLen, "blockLen");
    anumber(suffix, "suffix");
    anumber(rounds, "rounds");
    abool(enableXOF, "enableXOF");
    this.blockLen = blockLen;
    this.suffix = suffix;
    this.outputLen = outputLen;
    this.enableXOF = enableXOF;
    this.canXOF = enableXOF;
    this.rounds = rounds;
    anumber(outputLen, "outputLen");
    if (!(0 < blockLen && blockLen < 200))
      throw new Error('"blockLen" must be 1..199');
    const buffer = new ArrayBuffer(200);
    this.state = new Uint8Array(buffer);
    this.state32 = this.stateI32Src = new Uint32Array(buffer);
    this.stateI32 = new Int32Array(buffer);
  }
  clone() {
    return this._cloneInto();
  }
  keccak() {
    const { state32, rounds } = this;
    if (this.stateI32Src !== state32) {
      this.stateI32 = _i32(state32);
      this.stateI32Src = state32;
    }
    checkRounds(rounds);
    swap32IfBE(state32);
    keccakP1600(this.stateI32, rounds);
    swap32IfBE(state32);
    this.posOut = 0;
    this.pos = 0;
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { blockLen, state, state32 } = this;
    const len = data.length;
    const canUseI32 = blockLen % 4 === 0 && data.byteOffset % 4 === 0;
    const blockLen32 = blockLen >>> 2;
    const dataI32 = canUseI32 && len >= blockLen ? _i32(data) : void 0;
    const canBatchBI = isLE && blockLen % 8 === 0 && this.keccak === _Keccak.prototype.keccak;
    for (let pos = 0; pos < len; ) {
      if (dataI32 !== void 0 && this.pos === 0 && pos % 4 === 0 && len - pos >= blockLen) {
        if (this.stateI32Src !== state32) {
          this.stateI32 = _i32(state32);
          this.stateI32Src = state32;
        }
        const stateI32 = this.stateI32;
        const blocks = Math.floor((len - pos) / blockLen);
        if (canBatchBI && blocks >= 2) {
          checkRounds(this.rounds);
          absorbBlocksBI(stateI32, dataI32, pos / 4, blocks, blockLen32, this.rounds);
          pos += blocks * blockLen;
          this.posOut = 0;
          continue;
        }
        for (let i = 0, o = pos / 4; i < blockLen32; i++)
          stateI32[i] ^= dataI32[o + i];
        pos += blockLen;
        this.pos = blockLen;
        this.keccak();
        continue;
      }
      const take = Math.min(blockLen - this.pos, len - pos);
      for (let i = 0; i < take; i++)
        state[this.pos++] ^= data[pos++];
      if (this.pos === blockLen)
        this.keccak();
    }
    return this;
  }
  finish() {
    if (this.finished)
      return;
    this.finished = true;
    const { state, suffix, pos, blockLen } = this;
    state[pos] ^= suffix;
    if ((suffix & 128) !== 0 && pos === blockLen - 1)
      this.keccak();
    state[blockLen - 1] ^= 128;
    this.keccak();
  }
  writeInto(out, length) {
    aexists(this, false);
    abytes(out);
    this.finish();
    const bufferOut = this.state;
    const { blockLen } = this;
    for (let pos = 0, len = length ?? out.length; pos < len; ) {
      if (this.posOut >= blockLen)
        this.keccak();
      const take = Math.min(blockLen - this.posOut, len - pos);
      setBytes.call(out, bufferOut.subarray(this.posOut, this.posOut + take), pos);
      this.posOut += take;
      pos += take;
    }
    return out;
  }
  xofInto(out) {
    if (!this.enableXOF)
      throw new Error("XOF is not enabled");
    return this.writeInto(out);
  }
  xof(bytes) {
    return this.xofInto(new Uint8Array(_checkOutputLength(bytes, "bytes")));
  }
  digestInto(out) {
    aoutput(out, this);
    if (this.finished)
      throw new Error("digest() was already called");
    this.writeInto(out, this.outputLen);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  destroy() {
    this.destroyed = true;
    this.state.fill(0);
  }
  _cloneInto(to) {
    const { blockLen, suffix, outputLen, rounds, enableXOF } = this;
    to ||= new _Keccak(blockLen, suffix, outputLen, enableXOF, rounds);
    to.blockLen = blockLen;
    to.state32.set(this.state32);
    to.pos = this.pos;
    to.posOut = this.posOut;
    to.finished = this.finished;
    to.rounds = rounds;
    to.suffix = suffix;
    to.outputLen = outputLen;
    to.enableXOF = enableXOF;
    to.canXOF = this.canXOF;
    to.destroyed = this.destroyed;
    return to;
  }
};
var genShake = (suffix, blockLen, outputLen, info = {}) => _createXOFHasher((opts = {}) => {
  opts = checkOpts({}, opts, "opts", ["dkLen"]);
  return new Keccak(blockLen, suffix, opts.dkLen === void 0 ? outputLen : opts.dkLen, true);
}, info);
var shake256 = /* @__PURE__ */ genShake(31, 136, 32, /* @__PURE__ */ oidNist(12));

// node_modules/@noble/post-quantum/utils.js
var abytesDoc = abytes;
var randomBytes2 = randomBytes;
function aobject2(value, title = "object") {
  if (value === null || typeof value !== "object" || Array.isArray(value) || Object.prototype.toString.call(value) !== "[object Object]")
    throw new TypeError(title === "object" ? "expected valid options object" : `"${title}" expected object, got type=${typeof value}`);
  return value;
}
function equalBytes(a, b) {
  a = abytes(a);
  b = abytes(b);
  if (a.length !== b.length)
    return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++)
    diff |= a[i] ^ b[i];
  return diff === 0;
}
function copyBytes(bytes) {
  return new Uint8Array(abytes(bytes));
}
function validateOpts(opts) {
  if (isBytes(opts))
    throw new TypeError('"opts" expected object, got Uint8Array');
  if (ArrayBuffer.isView(opts))
    throw new TypeError('"opts" expected object, got ArrayBuffer view');
  aobject2(opts, "opts");
}
var hasOwn2 = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
function getOwnOption(opts, key) {
  if (hasOwn2(opts, key))
    return opts[key];
  if (!(key in opts))
    return void 0;
  for (let p = Object.getPrototypeOf(opts); p !== null; p = Object.getPrototypeOf(p)) {
    if (!hasOwn2(p, key))
      continue;
    if (p === Object.prototype)
      return void 0;
    throw new TypeError(`"${key}" option must be an own property`);
  }
  return void 0;
}
var VER_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context"
]);
var SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "context",
  "extraEntropy"
]);
function checkOptKeys(opts, allowed) {
  validateOpts(opts);
  for (const k of Object.keys(opts)) {
    if (allowed.includes(k))
      continue;
    if (opts[k] === void 0)
      continue;
    throw new TypeError('unexpected option "' + String(k) + '"; expected one of: ' + allowed.join(", "));
  }
  const normalized = /* @__PURE__ */ Object.create(null);
  for (const k of allowed) {
    const v = getOwnOption(opts, k);
    if (v !== void 0)
      normalized[k] = v;
  }
  return Object.freeze(normalized);
}
function validateVerOpts(opts, allowed = VER_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  return normalized;
}
function validateSigOpts(opts, allowed = SIG_OPT_KEYS) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.context !== void 0)
    abytes(normalized.context, void 0, "opts.context");
  if (normalized.extraEntropy !== false && normalized.extraEntropy !== void 0)
    abytes(normalized.extraEntropy, void 0, "opts.extraEntropy");
  return normalized;
}
function cleanBytes(...list) {
  for (const t of list) {
    if (Array.isArray(t))
      for (const b of t)
        b.fill(0);
    else
      t.fill(0);
  }
}
function getMask(bits) {
  anumber(bits, "bits");
  if (bits > 32)
    throw new RangeError('"bits" expected <= 32, got ' + bits);
  return bits === 32 ? 4294967295 : ~(-1 << bits) >>> 0;
}
var EMPTY = /* @__PURE__ */ Uint8Array.of();
function getMessage(msg, ctx = EMPTY) {
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  return concatBytes(new Uint8Array([0, ctx.length]), ctx, msg);
}
var oidNistP = /* @__PURE__ */ Uint8Array.from([6, 9, 96, 134, 72, 1, 101, 3, 4, 2]);
var XOF_OID_OUTPUT_LEN = /* @__PURE__ */ (() => ({
  "060960864801650304020b": 32,
  // id-shake128, SHAKE128(M, 256)
  "060960864801650304020c": 64
  // id-shake256, SHAKE256(M, 512)
}))();
function checkHash(hash, requiredStrength = 0) {
  if (typeof hash !== "function" || typeof hash.create !== "function")
    throw new TypeError('"hash" expected hash function, got type=' + typeof hash);
  ahash(hash);
  anumber(requiredStrength, "requiredStrength");
  const oid = hash.oid;
  abytes(oid, void 0, "hash.oid");
  if (!equalBytes(oid.subarray(0, 10), oidNistP))
    throw new Error('"hash.oid" is invalid: expected NIST hash');
  const xofLen = XOF_OID_OUTPUT_LEN[bytesToHex(oid)];
  if (xofLen !== void 0 && hash.outputLen !== xofLen) {
    throw new Error("Pre-hash XOF output length must be " + xofLen + " bytes for this OID, got: " + hash.outputLen);
  }
  const collisionResistance = hash.outputLen * 8 / 2;
  if (requiredStrength > collisionResistance) {
    throw new Error("Pre-hash security strength too low: " + collisionResistance + ", required: " + requiredStrength);
  }
}
function getMessagePrehash(hash, msg, ctx = EMPTY) {
  checkHash(hash);
  abytes(msg, void 0, "msg");
  abytes(ctx, void 0, "ctx");
  if (ctx.length > 255)
    throw new RangeError("context should be 255 bytes or less");
  const { outputLen, oid } = hash;
  const hashed = abytes(hash(msg), outputLen, "hash(msg)");
  return concatBytes(new Uint8Array([1, ctx.length]), ctx, oid, hashed);
}

// node_modules/@noble/post-quantum/ml-dsa.js
var INTERNAL_SIG_OPT_KEYS = /* @__PURE__ */ Object.freeze([
  "extraEntropy",
  "externalMu"
]);
var INTERNAL_VER_OPT_KEYS = /* @__PURE__ */ Object.freeze(["externalMu"]);
function validateInternalOpts(opts, allowed) {
  const normalized = checkOptKeys(opts, allowed);
  if (normalized.externalMu !== void 0)
    abool(normalized.externalMu, "opts.externalMu");
  return normalized;
}
var N = 256;
var Q = 8380417;
var Q_HALF = 4190208;
var ROOT_OF_UNITY = 1753;
var F = 8347681;
var F_S = -32736;
var D = 13;
var T0_BIAS = 4096;
var GAMMA1_17 = 131072;
var GAMMA1_19 = 524288;
var GAMMA2_1 = Math.floor((Q - 1) / 88) | 0;
var GAMMA2_2 = Math.floor((Q - 1) / 32) | 0;
var PARAMS = /* @__PURE__ */ (() => Object.freeze({
  2: Object.freeze({
    K: 4,
    L: 4,
    D,
    GAMMA1: 2 ** 17,
    GAMMA2: GAMMA2_1,
    TAU: 39,
    ETA: 2,
    OMEGA: 80
  }),
  3: Object.freeze({
    K: 6,
    L: 5,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 49,
    ETA: 4,
    OMEGA: 55
  }),
  5: Object.freeze({
    K: 8,
    L: 7,
    D,
    GAMMA1: 2 ** 19,
    GAMMA2: GAMMA2_2,
    TAU: 60,
    ETA: 2,
    OMEGA: 75
  })
}))();
var NTT_TABLES = /* @__PURE__ */ (() => {
  const pows = new Int32Array(N);
  pows[0] = 1;
  for (let i = 1; i < N; i++)
    pows[i] = pows[i - 1] * ROOT_OF_UNITY % Q;
  const zetasS = new Int32Array(N);
  const zetasF = new Float64Array(N);
  for (let i = 0; i < N; i++) {
    let brv = 0;
    for (let b = 0, x = i; b < 8; b++, x >>= 1)
      brv = brv << 1 | x & 1;
    const z = pows[brv];
    const zs = z > Q_HALF ? z - Q : z;
    zetasS[i] = zs;
    zetasF[i] = zs / Q;
  }
  const z1Raw = pows[128];
  const z1fRaw = z1Raw * F % Q;
  const z1fS = z1fRaw > Q_HALF ? z1fRaw - Q : z1fRaw;
  return { zetasS, zetasF, z1fS, z1fF: z1fS / Q, invQ: 1 / Q, fF: F_S / Q };
})();
function nttForward(a, off) {
  const { zetasS, zetasF } = NTT_TABLES;
  let k = 0;
  for (let len = 128; len >= 2; len >>= 2) {
    const half = len >> 1, step = len << 1;
    for (let start = 0; start < N; start += step) {
      const z0 = zetasS[++k], z0F = zetasF[k], k1 = k << 1;
      const z1 = zetasS[k1], z1F = zetasF[k1], z2 = zetasS[k1 + 1], z2F = zetasF[k1 + 1];
      for (let j = off + start, end = off + start + half; j < end; j++) {
        const j1 = j + half, j2 = j + len, j3 = j2 + half;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const t2 = Math.imul(x2, z0) - Math.imul(x2 * z0F | 0, Q) | 0;
        const t3 = Math.imul(x3, z0) - Math.imul(x3 * z0F | 0, Q) | 0;
        const y0 = x0 + t2 | 0, y2 = x0 - t2 | 0, y1 = x1 + t3 | 0, y3 = x1 - t3 | 0;
        const u1 = Math.imul(y1, z1) - Math.imul(y1 * z1F | 0, Q) | 0;
        const u3 = Math.imul(y3, z2) - Math.imul(y3 * z2F | 0, Q) | 0;
        a[j] = y0 + u1 | 0;
        a[j1] = y0 - u1 | 0;
        a[j2] = y2 + u3 | 0;
        a[j3] = y2 - u3 | 0;
      }
    }
    k += N / len;
  }
}
function nttInverse(a, off) {
  const { zetasS, zetasF, z1fS, z1fF, fF } = NTT_TABLES;
  for (let len = 1; len < 64; len <<= 2) {
    const dbl = len << 1, step = len << 2;
    for (let start = 0, kp = 128 / len - 1; start < N; start += step, kp--) {
      const kR = kp << 1, kL = kR + 1;
      const zL2 = zetasS[kL], zLF2 = zetasF[kL], zR2 = zetasS[kR], zRF2 = zetasF[kR];
      const zP = zetasS[kp], zPF = zetasF[kp];
      for (let j = off + start, end = off + start + len; j < end; j++) {
        const j1 = j + len, j2 = j + dbl, j3 = j2 + len;
        const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
        const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
        const y1 = Math.imul(d0, zL2) - Math.imul(d0 * zLF2 | 0, Q) | 0;
        const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
        const y3 = Math.imul(d1, zR2) - Math.imul(d1 * zRF2 | 0, Q) | 0;
        a[j] = y0 + y2 | 0;
        const d2 = y2 - y0 | 0;
        a[j2] = Math.imul(d2, zP) - Math.imul(d2 * zPF | 0, Q) | 0;
        a[j1] = y1 + y3 | 0;
        const d3 = y3 - y1 | 0;
        a[j3] = Math.imul(d3, zP) - Math.imul(d3 * zPF | 0, Q) | 0;
      }
    }
  }
  const zL = zetasS[3], zLF = zetasF[3], zR = zetasS[2], zRF = zetasF[2];
  for (let j = off, end = off + 64; j < end; j++) {
    const j1 = j + 64, j2 = j + 128, j3 = j + 192;
    const x0 = a[j], x1 = a[j1], x2 = a[j2], x3 = a[j3];
    const y0 = x0 + x1 | 0, d0 = x1 - x0 | 0;
    const y1 = Math.imul(d0, zL) - Math.imul(d0 * zLF | 0, Q) | 0;
    const y2 = x2 + x3 | 0, d1 = x3 - x2 | 0;
    const y3 = Math.imul(d1, zR) - Math.imul(d1 * zRF | 0, Q) | 0;
    const s0 = y0 + y2 | 0, d2 = y2 - y0 | 0;
    a[j] = Math.imul(s0, F_S) - Math.imul(s0 * fF | 0, Q) | 0;
    a[j2] = Math.imul(d2, z1fS) - Math.imul(d2 * z1fF | 0, Q) | 0;
    const s1 = y1 + y3 | 0, d3 = y3 - y1 | 0;
    a[j1] = Math.imul(s1, F_S) - Math.imul(s1 * fF | 0, Q) | 0;
    a[j3] = Math.imul(d3, z1fS) - Math.imul(d3 * z1fF | 0, Q) | 0;
  }
}
function mulNTTInto(dst, a, aOff, b) {
  const { invQ } = NTT_TABLES;
  for (let i = 0; i < N; i++) {
    const ai = a[aOff + i];
    const bi = b[i];
    const q = ai * bi * invQ | 0;
    dst[i] = Math.imul(ai, bi) - Math.imul(q, Q) | 0;
  }
}
function polyChknormCentered(p, off, B) {
  let bad = 0;
  for (let i = off; i < off + N; i++) {
    const v = p[i];
    const m = v >> 31;
    const abs = (v ^ m) - m;
    bad |= B - 1 - abs >> 31;
  }
  return bad !== 0;
}
function polyCenter(p) {
  for (let c = 0; c < N; c++) {
    let t = p[c];
    t = t + (t >> 31 & Q) | 0;
    p[c] = t - (Q_HALF - t >> 31 & Q) | 0;
  }
}
function power2RoundInto(t1, t0, t, s2, s2Off) {
  for (let c = 0; c < N; c++) {
    let v = t[c] + s2[s2Off + c] | 0;
    v = v + (v >> 31 & Q) | 0;
    v = v + (v >> 31 & Q) | 0;
    v = v - (Q - 1 - v >> 31 & Q) | 0;
    const r1 = v + 4095 >> D;
    t1[c] = r1;
    t0[c] = v - (r1 << D);
  }
}
function packT1(out, outOff, p) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = outOff + i * 5;
    const t0 = p[j], t1 = p[j + 1], t2 = p[j + 2], t3 = p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 2;
    out[o + 2] = t1 >> 6 | t2 << 4;
    out[o + 3] = t2 >> 4 | t3 << 6;
    out[o + 4] = t3 >> 2;
  }
}
function unpackT1(out, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = i << 2, o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = b0 | (b1 & 3) << 8;
    out[j + 1] = b1 >> 2 | (b2 & 15) << 6;
    out[j + 2] = b2 >> 4 | (b3 & 63) << 4;
    out[j + 3] = b3 >> 6 | b4 << 2;
  }
}
function packT0(out, outOff, p) {
  for (let i = 0; i < 32; i++) {
    const j = i << 3, o = outOff + i * 13;
    const t0 = T0_BIAS - p[j], t1 = T0_BIAS - p[j + 1], t2 = T0_BIAS - p[j + 2], t3 = T0_BIAS - p[j + 3], t4 = T0_BIAS - p[j + 4], t5 = T0_BIAS - p[j + 5], t6 = T0_BIAS - p[j + 6], t7 = T0_BIAS - p[j + 7];
    out[o] = t0;
    out[o + 1] = t0 >> 8 | t1 << 5;
    out[o + 2] = t1 >> 3;
    out[o + 3] = t1 >> 11 | t2 << 2;
    out[o + 4] = t2 >> 6 | t3 << 7;
    out[o + 5] = t3 >> 1;
    out[o + 6] = t3 >> 9 | t4 << 4;
    out[o + 7] = t4 >> 4;
    out[o + 8] = t4 >> 12 | t5 << 1;
    out[o + 9] = t5 >> 7 | t6 << 6;
    out[o + 10] = t6 >> 2;
    out[o + 11] = t6 >> 10 | t7 << 3;
    out[o + 12] = t7 >> 5;
  }
}
function unpackT0(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 13;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8], b9 = src[o + 9], b10 = src[o + 10], b11 = src[o + 11], b12 = src[o + 12];
    out[j] = T0_BIAS - (b0 | (b1 & 31) << 8);
    out[j + 1] = T0_BIAS - (b1 >> 5 | b2 << 3 | (b3 & 3) << 11);
    out[j + 2] = T0_BIAS - (b3 >> 2 | (b4 & 127) << 6);
    out[j + 3] = T0_BIAS - (b4 >> 7 | b5 << 1 | (b6 & 15) << 9);
    out[j + 4] = T0_BIAS - (b6 >> 4 | b7 << 4 | (b8 & 1) << 12);
    out[j + 5] = T0_BIAS - (b8 >> 1 | (b9 & 63) << 7);
    out[j + 6] = T0_BIAS - (b9 >> 6 | b10 << 2 | (b11 & 7) << 10);
    out[j + 7] = T0_BIAS - (b11 >> 3 | b12 << 5);
  }
}
function packEta2(out, outOff, p, pOff) {
  for (let i = 0; i < 32; i++) {
    const j = pOff + (i << 3), o = outOff + i * 3;
    const t0 = 2 - p[j], t1 = 2 - p[j + 1], t2 = 2 - p[j + 2], t3 = 2 - p[j + 3], t4 = 2 - p[j + 4], t5 = 2 - p[j + 5], t6 = 2 - p[j + 6], t7 = 2 - p[j + 7];
    out[o] = t0 | t1 << 3 | t2 << 6;
    out[o + 1] = t2 >> 2 | t3 << 1 | t4 << 4 | t5 << 7;
    out[o + 2] = t5 >> 1 | t6 << 2 | t7 << 5;
  }
}
function unpackEta2(out, outOff, src, srcOff) {
  for (let i = 0; i < 32; i++) {
    const j = outOff + (i << 3), o = srcOff + i * 3;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2];
    const t0 = b0 & 7, t1 = b0 >> 3 & 7, t2 = b0 >> 6 | (b1 & 1) << 2, t3 = b1 >> 1 & 7, t4 = b1 >> 4 & 7, t5 = b1 >> 7 | (b2 & 3) << 1, t6 = b2 >> 2 & 7, t7 = b2 >> 5;
    if ((t0 | t1 | t2 | t3 | t4 | t5 | t6 | t7) > 4 && (t0 > 4 || t1 > 4 || t2 > 4 || t3 > 4 || t4 > 4 || t5 > 4 || t6 > 4 || t7 > 4))
      throw new Error("malformed key s1/s2 outside of ETA range [-2, 2]");
    out[j] = 2 - t0;
    out[j + 1] = 2 - t1;
    out[j + 2] = 2 - t2;
    out[j + 3] = 2 - t3;
    out[j + 4] = 2 - t4;
    out[j + 5] = 2 - t5;
    out[j + 6] = 2 - t6;
    out[j + 7] = 2 - t7;
  }
}
function packEta4(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i;
    const t0 = 4 - p[j], t1 = 4 - p[j + 1];
    out[o] = t0 | t1 << 4;
  }
}
function unpackEta4(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i;
    const b0 = src[o];
    const t0 = b0 & 15, t1 = b0 >> 4;
    if (t0 > 8 || t1 > 8)
      throw new Error("malformed key s1/s2 outside of ETA range [-4, 4]");
    out[j] = 4 - t0;
    out[j + 1] = 4 - t1;
  }
}
function packZ18(out, outOff, p, pOff) {
  for (let i = 0; i < 64; i++) {
    const j = pOff + (i << 2), o = outOff + i * 9;
    const t0 = GAMMA1_17 - p[j], t1 = GAMMA1_17 - p[j + 1], t2 = GAMMA1_17 - p[j + 2], t3 = GAMMA1_17 - p[j + 3];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 2;
    out[o + 3] = t1 >> 6;
    out[o + 4] = t1 >> 14 | t2 << 4;
    out[o + 5] = t2 >> 4;
    out[o + 6] = t2 >> 12 | t3 << 6;
    out[o + 7] = t3 >> 2;
    out[o + 8] = t3 >> 10;
  }
}
function unpackZ18(out, outOff, src, srcOff) {
  for (let i = 0; i < 64; i++) {
    const j = outOff + (i << 2), o = srcOff + i * 9;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4], b5 = src[o + 5], b6 = src[o + 6], b7 = src[o + 7], b8 = src[o + 8];
    out[j] = GAMMA1_17 - (b0 | b1 << 8 | (b2 & 3) << 16);
    out[j + 1] = GAMMA1_17 - (b2 >> 2 | b3 << 6 | (b4 & 15) << 14);
    out[j + 2] = GAMMA1_17 - (b4 >> 4 | b5 << 4 | (b6 & 63) << 12);
    out[j + 3] = GAMMA1_17 - (b6 >> 6 | b7 << 2 | b8 << 10);
  }
}
function packZ20(out, outOff, p, pOff) {
  for (let i = 0; i < 128; i++) {
    const j = pOff + (i << 1), o = outOff + i * 5;
    const t0 = GAMMA1_19 - p[j], t1 = GAMMA1_19 - p[j + 1];
    out[o] = t0;
    out[o + 1] = t0 >> 8;
    out[o + 2] = t0 >> 16 | t1 << 4;
    out[o + 3] = t1 >> 4;
    out[o + 4] = t1 >> 12;
  }
}
function unpackZ20(out, outOff, src, srcOff) {
  for (let i = 0; i < 128; i++) {
    const j = outOff + (i << 1), o = srcOff + i * 5;
    const b0 = src[o], b1 = src[o + 1], b2 = src[o + 2], b3 = src[o + 3], b4 = src[o + 4];
    out[j] = GAMMA1_19 - (b0 | b1 << 8 | (b2 & 15) << 16);
    out[j + 1] = GAMMA1_19 - (b2 >> 4 | b3 << 4 | b4 << 12);
  }
}
function newSponge() {
  const buf = new ArrayBuffer(200);
  return { st: new Uint8Array(buf), st32: new Uint32Array(buf) };
}
function permute(st32) {
  swap32IfBE(st32);
  keccakP(st32);
  swap32IfBE(st32);
}
function shake256Absorb(sp, in1, in2, in3) {
  const { st, st32 } = sp;
  st32.fill(0);
  let pos = 0;
  const absorb = (buf) => {
    const len = buf.length;
    let i = 0;
    if (pos === 0 && (buf.byteOffset & 3) === 0 && len >= 136) {
      const b32 = new Uint32Array(buf.buffer, buf.byteOffset, len >> 2);
      let w = 0;
      while (len - i >= 136) {
        for (let k = 0; k < 34; k++)
          st32[k] ^= b32[w + k];
        permute(st32);
        w += 34;
        i += 136;
      }
    }
    while (i < len) {
      st[pos++] ^= buf[i++];
      if (pos === 136) {
        permute(st32);
        pos = 0;
      }
    }
  };
  absorb(in1);
  if (in2)
    absorb(in2);
  if (in3)
    absorb(in3);
  st[pos] ^= 31;
  st[135] ^= 128;
  permute(st32);
}
function shake256Fixed(sp, in1, in2, in3, out) {
  shake256Absorb(sp, in1, in2, in3);
  const { st, st32 } = sp;
  let pos = 0;
  const len = out.length;
  while (pos < len) {
    if (pos > 0)
      permute(st32);
    const take = Math.min(136, len - pos);
    out.set(st.subarray(0, take), pos);
    pos += take;
  }
}
function expandPolyA(sp, rho, j, i, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N) {
    permute(st32);
    for (let p = 0; p < 168 && cnt < N; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q)
        out[outOff + cnt++] = t;
    }
  }
}
function expandPolyAMAC(sp, rho, j, i, acc, sHat, sOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rho, 0);
  st[32] = j;
  st[33] = i;
  st[34] = 31;
  st[167] = 128;
  let cnt = 0;
  while (cnt < N) {
    permute(st32);
    for (let p = 0; p < 168 && cnt < N; p += 3) {
      const t = (st[p] | st[p + 1] << 8 | st[p + 2] << 16) & 8388607;
      if (t < Q) {
        acc[cnt] += t * sHat[sOff + cnt];
        cnt++;
      }
    }
  }
}
function expandEta(sp, rhoPrime, nonce, eta, out, outOff) {
  const { st, st32 } = sp;
  st32.fill(0);
  st.set(rhoPrime, 0);
  st[64] = nonce & 255;
  st[65] = nonce >> 8 & 255;
  st[66] = 31;
  st[135] = 128;
  let cnt = 0;
  if (eta === 2) {
    while (cnt < N) {
      permute(st32);
      for (let p = 0; p < 136 && cnt < N; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 15)
          out[outOff + cnt++] = 2 - (t0 - (205 * t0 >> 10) * 5);
        if (t1 < 15 && cnt < N)
          out[outOff + cnt++] = 2 - (t1 - (205 * t1 >> 10) * 5);
      }
    }
  } else {
    while (cnt < N) {
      permute(st32);
      for (let p = 0; p < 136 && cnt < N; p++) {
        const b = st[p];
        const t0 = b & 15;
        const t1 = b >> 4;
        if (t0 < 9)
          out[outOff + cnt++] = 4 - t0;
        if (t1 < 9 && cnt < N)
          out[outOff + cnt++] = 4 - t1;
      }
    }
  }
}
function sampleInBall(sp, seed, tau, out) {
  out.fill(0);
  shake256Absorb(sp, seed, null, null);
  const { st, st32 } = sp;
  let signsLo = (st[0] | st[1] << 8 | st[2] << 16 | st[3] << 24) >>> 0;
  let signsHi = (st[4] | st[5] << 8 | st[6] << 16 | st[7] << 24) >>> 0;
  let pos = 8;
  const start = N - tau;
  for (let i = start; i < N; i++) {
    let b;
    do {
      if (pos >= 136) {
        permute(st32);
        pos = 0;
      }
      b = st[pos++];
    } while (b > i);
    out[i] = out[b];
    const bit = i - start < 32 ? signsLo & 1 : signsHi & 1;
    if (i - start < 32)
      signsLo >>>= 1;
    else
      signsHi >>>= 1;
    out[b] = 1 - (bit << 1);
  }
}
function getRounding(GAMMA2) {
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const ALPHA = 2 * GAMMA2;
  const highBitsAndPackW1 = (w, wOff, w1, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c += 2) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q) | 0;
        v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
        w[wOff + c] = v0;
        const h0 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q) | 0;
        v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
        w[wOff + c + 1] = v1;
        const h1 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        w1[wOff + c + 1] = h1;
        w1Out[w1PackOff++] = h0 | h1 << 4;
      }
    } else {
      for (let c = 0; c < N; c += 4) {
        let v0 = w[wOff + c];
        v0 = v0 + (v0 >> 31 & Q) | 0;
        v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
        w[wOff + c] = v0;
        let h0 = Math.imul(v0 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h0 ^= 43 - h0 >> 31 & h0;
        w1[wOff + c] = h0;
        let v1 = w[wOff + c + 1];
        v1 = v1 + (v1 >> 31 & Q) | 0;
        v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
        w[wOff + c + 1] = v1;
        let h1 = Math.imul(v1 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h1 ^= 43 - h1 >> 31 & h1;
        w1[wOff + c + 1] = h1;
        let v2 = w[wOff + c + 2];
        v2 = v2 + (v2 >> 31 & Q) | 0;
        v2 = v2 - (Q - 1 - v2 >> 31 & Q) | 0;
        w[wOff + c + 2] = v2;
        let h2 = Math.imul(v2 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h2 ^= 43 - h2 >> 31 & h2;
        w1[wOff + c + 2] = h2;
        let v3 = w[wOff + c + 3];
        v3 = v3 + (v3 >> 31 & Q) | 0;
        v3 = v3 - (Q - 1 - v3 >> 31 & Q) | 0;
        w[wOff + c + 3] = v3;
        let h3 = Math.imul(v3 + 127 >> 7, 11275) + (1 << 23) >> 24;
        h3 ^= 43 - h3 >> 31 & h3;
        w1[wOff + c + 3] = h3;
        w1Out[w1PackOff++] = h0 | h1 << 6;
        w1Out[w1PackOff++] = h1 >> 2 | h2 << 4;
        w1Out[w1PackOff++] = h2 >> 4 | h3 << 2;
      }
    }
  };
  const lowBitsSub = (r0All, rOff, w, cs2) => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q) | 0;
        t = t - (Q_HALF - t >> 31 & Q) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q) | 0;
        v = v - (Q - 1 - v >> 31 & Q) | 0;
        const a1 = Math.imul(v + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
        r0All[rOff + c] = a0;
      }
    } else {
      for (let c = 0; c < N; c++) {
        let t = cs2[c];
        t = t + (t >> 31 & Q) | 0;
        t = t - (Q_HALF - t >> 31 & Q) | 0;
        let v = w[rOff + c] - t | 0;
        v = v + (v >> 31 & Q) | 0;
        v = v - (Q - 1 - v >> 31 & Q) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        let a0 = v - Math.imul(a1, ALPHA) | 0;
        a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
        r0All[rOff + c] = a0;
      }
    }
  };
  const useHintAndPackW1 = (wApprox, hRow, w1Out, w1PackOff) => {
    if (isGamma2_2) {
      for (let c = 0; c < N; c += 2) {
        let v0 = wApprox[c];
        v0 = v0 + (v0 >> 31 & Q) | 0;
        v0 = v0 - (Q - 1 - v0 >> 31 & Q) | 0;
        let a10 = Math.imul(v0 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c]) {
          let a00 = v0 - Math.imul(a10, ALPHA) | 0;
          a00 = a00 - (Q_HALF - a00 >> 31 & Q) | 0;
          a10 = a00 > 0 ? a10 + 1 & 15 : a10 - 1 & 15;
        }
        let v1 = wApprox[c + 1];
        v1 = v1 + (v1 >> 31 & Q) | 0;
        v1 = v1 - (Q - 1 - v1 >> 31 & Q) | 0;
        let a11 = Math.imul(v1 + 127 >> 7, 1025) + (1 << 21) >> 22 & 15;
        if (hRow[c + 1]) {
          let a01 = v1 - Math.imul(a11, ALPHA) | 0;
          a01 = a01 - (Q_HALF - a01 >> 31 & Q) | 0;
          a11 = a01 > 0 ? a11 + 1 & 15 : a11 - 1 & 15;
        }
        w1Out[w1PackOff++] = a10 | a11 << 4;
      }
    } else {
      const useOne = (idx) => {
        let v = wApprox[idx];
        v = v + (v >> 31 & Q) | 0;
        v = v - (Q - 1 - v >> 31 & Q) | 0;
        let a1 = Math.imul(v + 127 >> 7, 11275) + (1 << 23) >> 24;
        a1 ^= 43 - a1 >> 31 & a1;
        if (hRow[idx]) {
          let a0 = v - Math.imul(a1, ALPHA) | 0;
          a0 = a0 - (Q_HALF - a0 >> 31 & Q) | 0;
          a1 = a0 > 0 ? a1 === 43 ? 0 : a1 + 1 : a1 === 0 ? 43 : a1 - 1;
        }
        return a1;
      };
      for (let c = 0; c < N; c += 4) {
        const a0 = useOne(c);
        const a1 = useOne(c + 1);
        const a2 = useOne(c + 2);
        const a3 = useOne(c + 3);
        w1Out[w1PackOff++] = a0 | a1 << 6;
        w1Out[w1PackOff++] = a1 >> 2 | a2 << 4;
        w1Out[w1PackOff++] = a2 >> 4 | a3 << 2;
      }
    }
  };
  return { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 };
}
function getDilithium(opts_) {
  const opts = opts_;
  const { K, L, GAMMA1, GAMMA2, TAU, ETA, OMEGA } = opts;
  const { CRH_BYTES, TR_BYTES, C_TILDE_BYTES, securityLevel } = opts;
  if (![2, 4].includes(ETA))
    throw new Error("Wrong ETA");
  if (![GAMMA1_17, GAMMA1_19].includes(GAMMA1))
    throw new Error("Wrong GAMMA1");
  if (![GAMMA2_1, GAMMA2_2].includes(GAMMA2))
    throw new Error("Wrong GAMMA2");
  const BETA = TAU * ETA;
  const isGamma2_2 = GAMMA2 === GAMMA2_2;
  const INV_Q = 1 / Q;
  const { highBitsAndPackW1, lowBitsSub, useHintAndPackW1 } = getRounding(GAMMA2);
  const ETA_POLY_BYTES = ETA === 2 ? 96 : 128;
  const Z_POLY_BYTES = GAMMA1 === GAMMA1_17 ? 576 : 640;
  const W1_POLY_BYTES = isGamma2_2 ? 128 : 192;
  const PK_LEN = 32 + K * 320;
  const SK_LEN = 32 + 32 + TR_BYTES + (L + K) * ETA_POLY_BYTES + K * 416;
  const SIG_LEN = C_TILDE_BYTES + L * Z_POLY_BYTES + OMEGA + K;
  const packEta = ETA === 2 ? packEta2 : packEta4;
  const unpackEta = ETA === 2 ? unpackEta2 : unpackEta4;
  const packZ = GAMMA1 === GAMMA1_17 ? packZ18 : packZ20;
  const unpackZ = GAMMA1 === GAMMA1_17 ? unpackZ18 : unpackZ20;
  const matRowMul = (w, wOff, A, aRow, z) => {
    const a0 = aRow;
    const a1 = aRow + 256;
    const a2 = aRow + 512;
    const a3 = aRow + 768;
    if (L === 7) {
      const a4 = aRow + 1024;
      const a5 = aRow + 1280;
      const a6 = aRow + 1536;
      for (let c = 0; c < N; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c] + A[a5 + c] * z[1280 + c] + A[a6 + c] * z[1536 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
      }
    } else if (L === 5) {
      const a4 = aRow + 1024;
      for (let c = 0; c < N; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c] + A[a4 + c] * z[1024 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
      }
    } else {
      for (let c = 0; c < N; c++) {
        const sum = A[a0 + c] * z[c] + A[a1 + c] * z[256 + c] + A[a2 + c] * z[512 + c] + A[a3 + c] * z[768 + c];
        w[wOff + c] = sum - (sum * INV_Q | 0) * Q | 0;
      }
    }
  };
  const expandMask = (sp, rhoPrime, kappa, maskBuf, out, outOff) => {
    const { st, st32 } = sp;
    st32.fill(0);
    st.set(rhoPrime, 0);
    st[64] = kappa & 255;
    st[65] = kappa >> 8 & 255;
    st[66] = 31;
    st[135] = 128;
    let off = 0;
    for (let b = 0; b < 4; b++) {
      permute(st32);
      maskBuf.set(st.subarray(0, 136), off);
      off += 136;
    }
    permute(st32);
    maskBuf.set(st.subarray(0, Z_POLY_BYTES - 544), off);
    unpackZ(out, outOff, maskBuf, 0);
  };
  const signRandBytes = 32;
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-ml-dsa" }),
    lengths: Object.freeze({
      secretKey: SK_LEN,
      publicKey: PK_LEN,
      seed: 32,
      signature: SIG_LEN,
      signRand: signRandBytes
    }),
    keygen: (seed) => {
      const seedDst = new Uint8Array(32 + 2);
      const randSeed = seed === void 0;
      if (randSeed)
        seed = randomBytes2(32);
      abytesDoc(seed, 32, "seed");
      seedDst.set(seed);
      if (randSeed)
        cleanBytes(seed);
      seedDst[32] = K;
      seedDst[33] = L;
      const sp = newSponge();
      const seedExpanded = new Uint8Array(128);
      const s1 = new Int32Array(L * N);
      const s2 = new Int32Array(K * N);
      const s1Hat = new Int32Array(L * N);
      const acc = new Float64Array(N);
      const t = new Int32Array(N);
      const t0 = new Int32Array(N);
      const t1 = new Int32Array(N);
      try {
        shake256Fixed(sp, seedDst, null, null, seedExpanded);
        const rho = seedExpanded.subarray(0, 32);
        const rhoPrime = seedExpanded.subarray(32, 96);
        const K_ = seedExpanded.subarray(96, 128);
        for (let i = 0; i < L; i++)
          expandEta(sp, rhoPrime, i, ETA, s1, i * N);
        for (let i = 0; i < K; i++)
          expandEta(sp, rhoPrime, L + i, ETA, s2, i * N);
        s1Hat.set(s1);
        for (let i = 0; i < L; i++)
          nttForward(s1Hat, i * N);
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(rho, 0);
        secretKey.set(K_, 32);
        let skOff = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s1, i * N);
        for (let i = 0; i < K; i++, skOff += ETA_POLY_BYTES)
          packEta(secretKey, skOff, s2, i * N);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320, skOff += 416) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N);
          for (let c = 0; c < N; c++) {
            const s = acc[c];
            t[c] = s - (s * INV_Q | 0) * Q | 0;
          }
          nttInverse(t, 0);
          power2RoundInto(t1, t0, t, s2, i * N);
          packT1(publicKey, pkOff, t1);
          packT0(secretKey, skOff, t0);
        }
        shake256Fixed(sp, publicKey, null, null, secretKey.subarray(64, 64 + TR_BYTES));
        return { publicKey, secretKey };
      } finally {
        cleanBytes(sp.st, seedDst, seedExpanded, s1, s2, s1Hat, t, t0, t1);
        acc.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      const rho = secretKey.subarray(0, 32);
      const sp = newSponge();
      const s1Hat = new Int32Array(L * N);
      const s2 = new Int32Array(K * N);
      const acc = new Float64Array(N);
      const tmp = new Int32Array(N);
      const t1 = new Int32Array(N);
      try {
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N, secretKey, off);
          nttForward(s1Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2, i * N, secretKey, off);
        }
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(rho, 0);
        for (let i = 0, pkOff = 32; i < K; i++, pkOff += 320) {
          acc.fill(0);
          for (let j = 0; j < L; j++)
            expandPolyAMAC(sp, rho, j, i, acc, s1Hat, j * N);
          for (let c = 0; c < N; c++) {
            const s = acc[c];
            tmp[c] = s - (s * INV_Q | 0) * Q | 0;
          }
          nttInverse(tmp, 0);
          power2RoundInto(t1, tmp, tmp, s2, i * N);
          packT1(publicKey, pkOff, t1);
        }
        return publicKey;
      } finally {
        cleanBytes(sp.st, s1Hat, s2, tmp, t1);
        acc.fill(0);
      }
    },
    // NOTE: random is optional.
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      opts2 = validateInternalOpts(opts2, INTERNAL_SIG_OPT_KEYS);
      const { extraEntropy: random, externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      const ownRnd = random === false || random === void 0;
      const rnd = random === false ? new Uint8Array(32) : random === void 0 ? randomBytes2(signRandBytes) : random;
      abytesDoc(rnd, 32, "extraEntropy");
      const s1Hat = new Int32Array(L * N);
      const s2Hat = new Int32Array(K * N);
      const t0Hat = new Int32Array(K * N);
      try {
        abytesDoc(secretKey, SK_LEN, "secretKey");
        let off = 64 + TR_BYTES;
        for (let i = 0; i < L; i++, off += ETA_POLY_BYTES) {
          unpackEta(s1Hat, i * N, secretKey, off);
          nttForward(s1Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += ETA_POLY_BYTES) {
          unpackEta(s2Hat, i * N, secretKey, off);
          nttForward(s2Hat, i * N);
        }
        for (let i = 0; i < K; i++, off += 416) {
          unpackT0(t0Hat, i * N, secretKey, off);
          nttForward(t0Hat, i * N);
        }
      } catch (error) {
        cleanBytes(s1Hat, s2Hat, t0Hat);
        if (ownRnd)
          cleanBytes(rnd);
        throw error;
      }
      const rho = secretKey.subarray(0, 32);
      const _K = secretKey.subarray(32, 64);
      const tr = secretKey.subarray(64, 64 + TR_BYTES);
      const sp = newSponge();
      const A = new Int32Array(K * L * N);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      const rhoprime = new Uint8Array(CRH_BYTES);
      const maskBuf = new Uint8Array(Z_POLY_BYTES);
      const y = new Int32Array(L * N);
      const zNtt = new Int32Array(L * N);
      const w = new Int32Array(K * N);
      const w1 = new Uint8Array(K * N);
      const cTildeIn = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      const cTilde = new Uint8Array(C_TILDE_BYTES);
      const cHat = new Int32Array(N);
      const zOut = new Int32Array(L * N);
      const tmp = new Int32Array(N);
      const r0All = new Int32Array(K * N);
      const hintBuf = new Uint8Array(OMEGA + K);
      try {
        for (let i = 0; i < K; i++) {
          for (let j = 0; j < L; j++)
            expandPolyA(sp, rho, j, i, A, (i * L + j) * N);
        }
        if (!externalMu)
          shake256Fixed(sp, tr, msg, null, mu);
        shake256Fixed(sp, _K, rnd, mu, rhoprime);
        if (ownRnd)
          cleanBytes(rnd);
        cTildeIn.set(mu, 0);
        main_loop: for (let kappa = 0; ; ) {
          for (let i = 0; i < L; i++, kappa++) {
            expandMask(sp, rhoprime, kappa, maskBuf, y, i * N);
          }
          zNtt.set(y);
          for (let i = 0; i < L; i++)
            nttForward(zNtt, i * N);
          for (let i = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
            const wOff = i * N;
            matRowMul(w, wOff, A, i * L * N, zNtt);
            nttInverse(w, wOff);
            highBitsAndPackW1(w, wOff, w1, cTildeIn, w1PackOff);
          }
          shake256Fixed(sp, cTildeIn, null, null, cTilde);
          sampleInBall(sp, cTilde, TAU, cHat);
          nttForward(cHat, 0);
          for (let i = 0; i < L; i++) {
            const zOff = i * N;
            mulNTTInto(tmp, s1Hat, zOff, cHat);
            nttInverse(tmp, 0);
            polyCenter(tmp);
            for (let c = 0; c < N; c++)
              zOut[zOff + c] = tmp[c] + y[zOff + c] | 0;
            if (polyChknormCentered(zOut, zOff, GAMMA1 - BETA))
              continue main_loop;
          }
          for (let i = 0; i < K; i++) {
            const rOff = i * N;
            mulNTTInto(tmp, s2Hat, rOff, cHat);
            nttInverse(tmp, 0);
            lowBitsSub(r0All, rOff, w, tmp);
            if (polyChknormCentered(r0All, rOff, GAMMA2 - BETA))
              continue main_loop;
          }
          let cnt = 0;
          hintBuf.fill(0);
          for (let i = 0; i < K; i++) {
            const hOff = i * N;
            mulNTTInto(tmp, t0Hat, hOff, cHat);
            nttInverse(tmp, 0);
            polyCenter(tmp);
            if (polyChknormCentered(tmp, 0, GAMMA2))
              continue main_loop;
            for (let c = 0; c < N; c++) {
              const zSigned = r0All[hOff + c] + tmp[c] | 0;
              if (zSigned > GAMMA2 || zSigned < -GAMMA2 || zSigned === -GAMMA2 && w1[hOff + c] !== 0) {
                if (cnt >= OMEGA)
                  continue main_loop;
                hintBuf[cnt++] = c;
              }
            }
            hintBuf[OMEGA + i] = cnt;
          }
          const res = new Uint8Array(SIG_LEN);
          res.set(cTilde, 0);
          let sigOff = C_TILDE_BYTES;
          for (let i = 0; i < L; i++, sigOff += Z_POLY_BYTES)
            packZ(res, sigOff, zOut, i * N);
          res.set(hintBuf, sigOff);
          return res;
        }
      } finally {
        cleanBytes(sp.st, A, s1Hat, s2Hat, t0Hat, rhoprime, maskBuf, y, zNtt, w, w1, cTildeIn, cTilde, cHat, zOut, tmp, r0All, hintBuf);
        if (ownRnd)
          cleanBytes(rnd);
        if (!externalMu)
          cleanBytes(mu);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateInternalOpts(opts2, INTERNAL_VER_OPT_KEYS);
      const { externalMu = false } = opts2;
      if (externalMu)
        abytesDoc(msg, CRH_BYTES, "mu");
      else
        abytesDoc(msg, void 0, "msg");
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const sigCopy = copyBytes(sig);
      const cTilde = sigCopy.subarray(0, C_TILDE_BYTES);
      const hintOff = C_TILDE_BYTES + L * Z_POLY_BYTES;
      let prevK = 0;
      for (let i = 0; i < K; i++) {
        const ki = sigCopy[hintOff + OMEGA + i];
        if (ki < prevK || ki > OMEGA)
          return false;
        for (let j = prevK + 1; j < ki; j++) {
          if (sigCopy[hintOff + j] <= sigCopy[hintOff + j - 1])
            return false;
        }
        prevK = ki;
      }
      for (let j = prevK; j < OMEGA; j++)
        if (sigCopy[hintOff + j] !== 0)
          return false;
      const z = new Int32Array(L * N);
      for (let i = 0; i < L; i++) {
        unpackZ(z, i * N, sigCopy, C_TILDE_BYTES + i * Z_POLY_BYTES);
        if (polyChknormCentered(z, i * N, GAMMA1 - BETA))
          return false;
        nttForward(z, i * N);
      }
      const sp = newSponge();
      const rho = publicKey.subarray(0, 32);
      const tr = new Uint8Array(TR_BYTES);
      shake256Fixed(sp, publicKey, null, null, tr);
      const mu = externalMu ? msg : new Uint8Array(CRH_BYTES);
      if (!externalMu)
        shake256Fixed(sp, tr, msg, null, mu);
      const cHat = new Int32Array(N);
      sampleInBall(sp, cTilde, TAU, cHat);
      nttForward(cHat, 0);
      const c2In = new Uint8Array(CRH_BYTES + K * W1_POLY_BYTES);
      c2In.set(mu, 0);
      const acc = new Float64Array(N);
      const wApprox = new Int32Array(N);
      const t1Poly = new Int32Array(N);
      const hRow = new Uint8Array(N);
      for (let i = 0, hStart = 0, w1PackOff = CRH_BYTES; i < K; i++, w1PackOff += W1_POLY_BYTES) {
        unpackT1(t1Poly, publicKey, 32 + i * 320);
        for (let c = 0; c < N; c++)
          t1Poly[c] <<= D;
        nttForward(t1Poly, 0);
        acc.fill(0);
        for (let j = 0; j < L; j++)
          expandPolyAMAC(sp, rho, j, i, acc, z, j * N);
        for (let c = 0; c < N; c++) {
          const ti = t1Poly[c];
          const ci = cHat[c];
          const ct = Math.imul(ti, ci) - Math.imul(ti * ci * INV_Q | 0, Q) | 0;
          const sum = acc[c] - ct;
          wApprox[c] = sum - (sum * INV_Q | 0) * Q | 0;
        }
        nttInverse(wApprox, 0);
        const hEnd = sigCopy[hintOff + OMEGA + i];
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 1;
        useHintAndPackW1(wApprox, hRow, c2In, w1PackOff);
        for (let j = hStart; j < hEnd; j++)
          hRow[sigCopy[hintOff + j]] = 0;
        hStart = hEnd;
      }
      const c2 = new Uint8Array(C_TILDE_BYTES);
      shake256Fixed(sp, c2In, null, null, c2);
      return equalBytes(cTilde, c2);
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "ml-dsa" }),
    internal,
    securityLevel,
    keygen: internal.keygen,
    lengths: internal.lengths,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, {
        extraEntropy: opts2.extraEntropy,
        externalMu: false
      });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      abytesDoc(sig, void 0, "signature");
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey, { externalMu: false });
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashml-dsa" }),
        securityLevel,
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, {
            extraEntropy: opts2.extraEntropy,
            externalMu: false
          });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          abytesDoc(sig, void 0, "signature");
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey, {
            externalMu: false
          });
        }
      });
    }
  });
}
var ml_dsa87 = /* @__PURE__ */ (() => getDilithium({
  ...PARAMS[5],
  CRH_BYTES: 64,
  TR_BYTES: 64,
  C_TILDE_BYTES: 64,
  securityLevel: 256
}))();

// node_modules/@noble/hashes/hmac.js
var _HMAC = class {
  oHash;
  iHash;
  blockLen;
  outputLen;
  canXOF = false;
  finished = false;
  destroyed = false;
  constructor(hash, key) {
    ahash(hash);
    abytes(key, void 0, "key");
    this.iHash = hash.create();
    if (typeof this.iHash.update !== "function")
      throw new Error("expected Hash instance");
    this.blockLen = this.iHash.blockLen;
    this.outputLen = this.iHash.outputLen;
    const blockLen = this.blockLen;
    const pad = new Uint8Array(blockLen);
    let hashedKey;
    let oHash;
    try {
      if (key.length > blockLen) {
        const keyHash = hash.create();
        try {
          hashedKey = new Uint8Array(_checkOutputLength(keyHash.outputLen));
          keyHash.update(key).digestInto(hashedKey);
        } finally {
          keyHash.destroy();
        }
      }
      pad.set(hashedKey ?? key);
      for (let i = 0; i < pad.length; i++)
        pad[i] ^= 54;
      this.iHash.update(pad);
      this.oHash = oHash = hash.create();
      for (let i = 0; i < pad.length; i++)
        pad[i] ^= 54 ^ 92;
      oHash.update(pad);
    } catch (error) {
      this.iHash.destroy();
      oHash?.destroy();
      throw error;
    } finally {
      clean(pad);
      if (hashedKey)
        clean(hashedKey);
    }
  }
  update(buf) {
    aexists(this);
    this.iHash.update(buf);
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const buf = out.subarray(0, this.outputLen);
    this.iHash.digestInto(buf);
    this.oHash.update(buf);
    this.oHash.digestInto(buf);
    this.destroy();
  }
  digest() {
    aexists(this);
    return _digestOutput(this);
  }
  _cloneInto(to) {
    const existing = to;
    to ||= Object.create(Object.getPrototypeOf(this), {});
    const { oHash, iHash, finished, destroyed, blockLen, outputLen, canXOF } = this;
    to = to;
    to.finished = finished;
    to.destroyed = destroyed;
    to.blockLen = blockLen;
    to.outputLen = outputLen;
    to.canXOF = canXOF;
    to.oHash = oHash._cloneInto(existing?.oHash);
    to.iHash = iHash._cloneInto(existing?.iHash);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
  destroy() {
    this.destroyed = true;
    this.oHash.destroy();
    this.iHash.destroy();
  }
};
var hmac = /* @__PURE__ */ (() => {
  const hmac_ = ((hash, key, message) => _hashOnce(new _HMAC(hash, key), message));
  hmac_.create = (hash, key) => new _HMAC(hash, key);
  return hmac_;
})();

// node_modules/@noble/hashes/_u64.js
var fromNumH = (n) => n / 2 ** 32 | 0;
var fromNumL = (n) => n >>> 0;
function setU64FromNum(view, byteOffset, n, isLE2) {
  const h = fromNumH(n);
  const l = fromNumL(n);
  view.setUint32(byteOffset, isLE2 ? l : h, isLE2);
  view.setUint32(byteOffset + 4, isLE2 ? h : l, isLE2);
}

// node_modules/@noble/hashes/_md.js
var HashMD = class {
  blockLen;
  outputLen;
  canXOF = false;
  padOffset;
  isLE;
  // For partial updates less than block size
  buffer;
  view;
  finished = false;
  length = 0;
  pos = 0;
  destroyed = false;
  constructor(blockLen, outputLen, padOffset, isLE2) {
    anumber(blockLen, "blockLen");
    anumber(outputLen, "outputLen");
    anumber(padOffset, "padOffset");
    abool(isLE2, "isLE");
    this.blockLen = blockLen;
    this.outputLen = outputLen;
    this.padOffset = padOffset;
    this.isLE = isLE2;
    this.buffer = new Uint8Array(blockLen);
    this.view = createView(this.buffer);
  }
  update(data) {
    aexists(this);
    abytes(data);
    const { view, buffer, blockLen } = this;
    const len = data.length;
    let processed = false;
    for (let pos = 0; pos < len; ) {
      const take = Math.min(blockLen - this.pos, len - pos);
      if (take === blockLen) {
        if (len - pos < 2 * blockLen && data.byteLength - pos >= blockLen) {
          buffer.set(len === blockLen ? data : data.subarray(pos, pos + blockLen));
          this.process(view, 0);
          buffer.fill(0);
          pos += blockLen;
          processed = true;
          continue;
        }
        const dataView = createView(data);
        for (; blockLen <= len - pos; pos += blockLen)
          this.process(dataView, pos);
        processed = true;
        continue;
      }
      buffer.set(pos === 0 && take === len ? data : data.subarray(pos, pos + take), this.pos);
      this.pos += take;
      pos += take;
      if (this.pos === blockLen) {
        this.process(view, 0);
        this.pos = 0;
        processed = true;
      }
    }
    this.length += data.length;
    if (processed)
      this.roundClean();
    return this;
  }
  digestInto(out) {
    aexists(this);
    aoutput(out, this);
    this.finished = true;
    const { buffer, view, blockLen, isLE: isLE2 } = this;
    let { pos } = this;
    buffer[pos++] = 128;
    buffer.fill(0, pos);
    if (this.padOffset > blockLen - pos) {
      this.process(view, 0);
      buffer.fill(0);
    }
    setU64FromNum(view, blockLen - 8, this.length * 8, isLE2);
    this.process(view, 0);
    this.roundClean();
    const len = this.outputLen;
    const outLen = len / 4;
    const state = this.get();
    if (len % 4 || outLen > state.length)
      throw new Error("invalid outputLen");
    for (let i = 0, p = 0; i < outLen; i++, p += 4) {
      const w = state[i];
      if (isLE2) {
        out[p] = w;
        out[p + 1] = w >>> 8;
        out[p + 2] = w >>> 16;
        out[p + 3] = w >>> 24;
      } else {
        out[p] = w >>> 24;
        out[p + 1] = w >>> 16;
        out[p + 2] = w >>> 8;
        out[p + 3] = w;
      }
    }
  }
  digest() {
    const { buffer, outputLen } = this;
    this.digestInto(buffer);
    const res = buffer.slice(0, outputLen);
    this.destroy();
    return res;
  }
  _cloneIntoMeta(to) {
    const { buffer, length, finished, destroyed, pos } = this;
    to.destroyed = destroyed;
    to.finished = finished;
    to.length = length;
    to.pos = pos;
    if (pos)
      to.buffer.set(buffer);
    return to;
  }
  clone() {
    return this._cloneInto();
  }
};
function _primeRoots(out, fn, check) {
  let h = 0;
  for (let p = 2, i = 0; i < out.length; p++) {
    let d = 2;
    while (p % d)
      d++;
    if (d === p) {
      const w = fn(p) % 1 * 2 ** 32 | 0;
      out[i++] = w;
      h = (h << 5) - h + w | 0;
    }
  }
  if (h !== check)
    throw new Error("invalid SHA2 constants");
  return out;
}
var SHA256_IV = /* @__PURE__ */ _primeRoots(
  /* @__PURE__ */ new Uint32Array(8),
  Math.sqrt,
  -1516613119
);
var SHA512_IV = /* @__PURE__ */ Uint32Array.from([
  1779033703,
  4089235720,
  3144134277,
  2227873595,
  1013904242,
  4271175723,
  2773480762,
  1595750129,
  1359893119,
  2917565137,
  2600822924,
  725511199,
  528734635,
  4215389547,
  1541459225,
  327033209
]);

// node_modules/@noble/hashes/sha2.js
var SHA256_K = /* @__PURE__ */ _primeRoots(
  /* @__PURE__ */ new Int32Array(64),
  Math.cbrt,
  -366505483
);
var SHA256_W = /* @__PURE__ */ new Int32Array(/* @__PURE__ */ new ArrayBuffer(64));
function setBig32(out, pos, word) {
  out[pos] = word >>> 24;
  out[pos + 1] = word >>> 16;
  out[pos + 2] = word >>> 8;
  out[pos + 3] = word;
}
function sha256Compress(S, W) {
  let A = S[0], B = S[1], C = S[2], D2 = S[3], E = S[4], F2 = S[5], G = S[6], H = S[7];
  let T1 = 0, T2 = 0;
  for (let i = 0; i < 64; i += 2) {
    const j = i & 15;
    let w0 = W[j];
    if (i >= 16) {
      const W15 = W[j + 1 & 15], W2 = W[j + 14 & 15];
      w0 = (w0 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
      W[j] = w0;
    }
    T1 = ((H + SHA256_K[i] | 0) + w0 | 0) + (G ^ E & (F2 ^ G)) | 0;
    T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    H = G;
    G = F2;
    F2 = E;
    E = D2 + T1 | 0;
    D2 = C;
    C = B;
    B = A;
    A = T1 + T2 | 0;
    const j1 = i + 1 & 15;
    let w1 = W[j1];
    if (i >= 16) {
      const W15 = W[j1 + 1 & 15], W2 = W[j1 + 14 & 15];
      w1 = (w1 + ((W15 >>> 7 | W15 << 25) ^ (W15 >>> 18 | W15 << 14) ^ W15 >>> 3) | 0) + (W[j1 + 9 & 15] + ((W2 >>> 17 | W2 << 15) ^ (W2 >>> 19 | W2 << 13) ^ W2 >>> 10) | 0) | 0;
      W[j1] = w1;
    }
    T1 = ((H + SHA256_K[i + 1] | 0) + w1 | 0) + (G ^ E & (F2 ^ G)) | 0;
    T1 = T1 + ((E >>> 6 | E << 26) ^ (E >>> 11 | E << 21) ^ (E >>> 25 | E << 7)) | 0;
    T2 = ((A >>> 2 | A << 30) ^ (A >>> 13 | A << 19) ^ (A >>> 22 | A << 10)) + (A & B ^ C & (A ^ B)) | 0;
    H = G;
    G = F2;
    F2 = E;
    E = D2 + T1 | 0;
    D2 = C;
    C = B;
    B = A;
    A = T1 + T2 | 0;
  }
  S[0] = A + S[0] | 0;
  S[1] = B + S[1] | 0;
  S[2] = C + S[2] | 0;
  S[3] = D2 + S[3] | 0;
  S[4] = E + S[4] | 0;
  S[5] = F2 + S[5] | 0;
  S[6] = G + S[6] | 0;
  S[7] = H + S[7] | 0;
}
var SHA2_32B = class extends HashMD {
  // Chaining value in one Int32Array(8), updated in place by the shared sha256Compress().
  S;
  constructor(outputLen, IV) {
    super(64, outputLen, 8, false);
    const S = new Int32Array(8);
    S.set(IV);
    this.S = S;
  }
  get() {
    return this.S;
  }
  _cloneInto(to) {
    (to ||= new this.constructor()).S.set(this.S);
    return this._cloneIntoMeta(to);
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 4)
      SHA256_W[i] = view.getInt32(offset, false);
    sha256Compress(this.S, SHA256_W);
  }
  roundClean() {
    for (let i = 0; i < 16; i++)
      SHA256_W[i] = 0;
  }
  destroy() {
    this.destroyed = true;
    this.buffer.fill(0);
    for (let i = 0; i < 8; i++)
      this.S[i] = 0;
  }
};
var _SHA256 = class extends SHA2_32B {
  constructor() {
    super(32, SHA256_IV);
  }
};
var SHA512_K = /* @__PURE__ */ (() => {
  const K = new Uint32Array(160);
  const big = BigInt;
  const _2n = big(2);
  const _3n = big(3);
  const _2_32n = big(2 ** 32);
  for (let p = 2, i = 0; i < 160; p++) {
    let d = 2;
    while (p % d)
      d++;
    if (d < p)
      continue;
    const n = big(p) << big(192);
    let y = big(Math.ceil(Math.cbrt(p) * 2 ** 40)) << big(24);
    let x;
    do {
      x = y;
      y = (_2n * x + n / (x * x)) / _3n;
    } while (y < x);
    K[i++] = Number(x / _2_32n);
    K[i++] = Number(x % _2_32n);
  }
  return K;
})();
var SHA512_W_H = /* @__PURE__ */ new Uint32Array(16);
var SHA512_W_L = /* @__PURE__ */ new Uint32Array(16);
var SHA512_S = /* @__PURE__ */ new Int32Array(16);
var sha512OneShotBusy = false;
function sha512Compress(S, Wh, Wl) {
  let Ah = S[0] | 0;
  let Al = S[1] | 0;
  let Bh = S[2] | 0;
  let Bl = S[3] | 0;
  let Ch = S[4] | 0;
  let Cl = S[5] | 0;
  let Dh = S[6] | 0;
  let Dl = S[7] | 0;
  let Eh = S[8] | 0;
  let El = S[9] | 0;
  let Fh = S[10] | 0;
  let Fl = S[11] | 0;
  let Gh = S[12] | 0;
  let Gl = S[13] | 0;
  let Hh = S[14] | 0;
  let Hl = S[15] | 0;
  for (let i = 0; i < 80; i++) {
    const j = i & 15;
    if (i >= 16) {
      const xh = Wh[j + 1 & 15];
      const xl = Wl[j + 1 & 15];
      const yh = Wh[j + 14 & 15];
      const yl = Wl[j + 14 & 15];
      const s0h = xh >>> 1 ^ xl << 31 ^ xh >>> 8 ^ xl << 24 ^ xh >>> 7;
      const s0l = xh << 31 ^ xl >>> 1 ^ xh << 24 ^ xl >>> 8 ^ xh << 25 ^ xl >>> 7;
      const s1h = yh >>> 19 ^ yl << 13 ^ yh << 3 ^ yl >>> 29 ^ yh >>> 6;
      const s1l = yh << 13 ^ yl >>> 19 ^ yh >>> 29 ^ yl << 3 ^ yh << 26 ^ yl >>> 6;
      const lo = Wl[j + 9 & 15] + Wl[j] + (s0l >>> 0) + (s1l >>> 0);
      Wh[j] = Wh[j + 9 & 15] + Wh[j] + s0h + s1h + (lo / 2 ** 32 | 0);
      Wl[j] = lo;
    }
    const S1h = Eh >>> 14 ^ El << 18 ^ Eh >>> 18 ^ El << 14 ^ Eh << 23 ^ El >>> 9;
    const S1l = Eh << 18 ^ El >>> 14 ^ Eh << 14 ^ El >>> 18 ^ Eh >>> 9 ^ El << 23;
    const t1l = (Hl >>> 0) + SHA512_K[2 * i + 1] + Wl[j] + ((Gl ^ El & (Fl ^ Gl)) >>> 0) + (S1l >>> 0);
    const T1h = Hh + SHA512_K[2 * i] + Wh[j] + (Gh ^ Eh & (Fh ^ Gh)) + S1h;
    const S0h = Ah >>> 28 ^ Al << 4 ^ Ah << 30 ^ Al >>> 2 ^ Ah << 25 ^ Al >>> 7;
    const S0l = Ah << 4 ^ Al >>> 28 ^ Ah >>> 2 ^ Al << 30 ^ Ah >>> 7 ^ Al << 25;
    const MAJh = Ah & Bh ^ Ch & (Ah ^ Bh);
    const MAJl = Al & Bl ^ Cl & (Al ^ Bl);
    Hh = Gh;
    Hl = Gl;
    Gh = Fh;
    Gl = Fl;
    Fh = Eh;
    Fl = El;
    const el = (Dl >>> 0) + t1l;
    Eh = Dh + T1h + (el / 2 ** 32 | 0) | 0;
    El = el | 0;
    Dh = Ch;
    Dl = Cl;
    Ch = Bh;
    Cl = Bl;
    Bh = Ah;
    Bl = Al;
    const al = t1l + (S0l >>> 0) + (MAJl >>> 0);
    Ah = T1h + S0h + MAJh + (al / 2 ** 32 | 0) | 0;
    Al = al | 0;
  }
  let l = (S[1] >>> 0) + (Al >>> 0);
  S[0] += Ah + (l / 2 ** 32 | 0);
  S[1] = l;
  l = (S[3] >>> 0) + (Bl >>> 0);
  S[2] += Bh + (l / 2 ** 32 | 0);
  S[3] = l;
  l = (S[5] >>> 0) + (Cl >>> 0);
  S[4] += Ch + (l / 2 ** 32 | 0);
  S[5] = l;
  l = (S[7] >>> 0) + (Dl >>> 0);
  S[6] += Dh + (l / 2 ** 32 | 0);
  S[7] = l;
  l = (S[9] >>> 0) + (El >>> 0);
  S[8] += Eh + (l / 2 ** 32 | 0);
  S[9] = l;
  l = (S[11] >>> 0) + (Fl >>> 0);
  S[10] += Fh + (l / 2 ** 32 | 0);
  S[11] = l;
  l = (S[13] >>> 0) + (Gl >>> 0);
  S[12] += Gh + (l / 2 ** 32 | 0);
  S[13] = l;
  l = (S[15] >>> 0) + (Hl >>> 0);
  S[14] += Hh + (l / 2 ** 32 | 0);
  S[15] = l;
}
function sha512PaddedWord(input, len, pos) {
  if (pos + 4 <= len)
    return input[pos] << 24 | input[pos + 1] << 16 | input[pos + 2] << 8 | input[pos + 3];
  let word = 0;
  for (let k = 0; k < 4 && pos + k <= len; k++)
    word |= (pos + k < len ? input[pos + k] : 128) << 24 - 8 * k;
  return word;
}
function sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl) {
  S.set(IV);
  const end = len < 112 ? 128 : 256;
  for (let block = 0; block < end; block += 128) {
    for (let i = 0; i < 16; i++) {
      Wh[i] = sha512PaddedWord(input, len, block + i * 8);
      Wl[i] = sha512PaddedWord(input, len, block + i * 8 + 4);
    }
    if (block + 128 === end)
      Wl[15] = len * 8;
    sha512Compress(S, Wh, Wl);
  }
  const out = new Uint8Array(outputLen);
  for (let pos = 0; pos < outputLen; pos += 4)
    setBig32(out, pos, S[pos >>> 2]);
  return out;
}
function sha512HashOneShot(input, len, IV, outputLen) {
  const shared = !sha512OneShotBusy;
  const S = shared ? SHA512_S : new Int32Array(16);
  const Wh = shared ? SHA512_W_H : new Uint32Array(16);
  const Wl = shared ? SHA512_W_L : new Uint32Array(16);
  if (shared)
    sha512OneShotBusy = true;
  try {
    return sha512OneShotCore(input, len, IV, outputLen, S, Wh, Wl);
  } finally {
    clean(S, Wh, Wl);
    if (shared)
      sha512OneShotBusy = false;
  }
}
function sha512Wrap(stateful, IV) {
  const outputLen = stateful.outputLen;
  return _wrapShortHash(stateful, 239, (input, len) => sha512HashOneShot(input, len, IV, outputLen));
}
var SHA2_64B = class extends HashMD {
  // Chaining value as sixteen high/low u32 halves: Ah, Al, Bh, Bl, ..., Hh, Hl. The shared
  // compressor updates it in place, so `process()` copies no state in or out. Int32Array matches
  // the compressor's other callers (one element type at every call site).
  S;
  constructor(outputLen, IV) {
    super(128, outputLen, 16, false);
    this.S = new Int32Array(IV);
  }
  get() {
    return this.S;
  }
  _cloneInto(to) {
    (to ||= new this.constructor()).S.set(this.S);
    return this._cloneIntoMeta(to);
  }
  process(view, offset) {
    for (let i = 0; i < 16; i++, offset += 8) {
      SHA512_W_H[i] = view.getUint32(offset);
      SHA512_W_L[i] = view.getUint32(offset + 4);
    }
    sha512Compress(this.S, SHA512_W_H, SHA512_W_L);
  }
  roundClean() {
    clean(SHA512_W_H, SHA512_W_L);
  }
  destroy() {
    this.destroyed = true;
    clean(this.buffer, this.S);
  }
};
var _SHA512 = class extends SHA2_64B {
  constructor() {
    super(64, SHA512_IV);
  }
};
var sha512 = /* @__PURE__ */ sha512Wrap(
  /* @__PURE__ */ _createHasher(() => new _SHA512(), /* @__PURE__ */ oidNist(3)),
  SHA512_IV
);

// node_modules/@noble/post-quantum/slh-dsa.js
var INTERNAL_SIG_OPT_KEYS2 = /* @__PURE__ */ Object.freeze(["extraEntropy"]);
var INTERNAL_VER_OPT_KEYS2 = /* @__PURE__ */ Object.freeze([]);
var PARAMS2 = /* @__PURE__ */ (() => Object.freeze({
  "128f": Object.freeze({ W: 16, N: 16, H: 66, D: 22, K: 33, A: 6, securityLevel: 128 }),
  "128s": Object.freeze({ W: 16, N: 16, H: 63, D: 7, K: 14, A: 12, securityLevel: 128 }),
  "192f": Object.freeze({ W: 16, N: 24, H: 66, D: 22, K: 33, A: 8, securityLevel: 192 }),
  "192s": Object.freeze({ W: 16, N: 24, H: 63, D: 7, K: 17, A: 14, securityLevel: 192 }),
  "256f": Object.freeze({ W: 16, N: 32, H: 68, D: 17, K: 35, A: 9, securityLevel: 256 }),
  "256s": Object.freeze({ W: 16, N: 32, H: 64, D: 8, K: 22, A: 14, securityLevel: 256 })
}))();
var AddressType = {
  WOTS: 0,
  WOTSPK: 1,
  HASHTREE: 2,
  FORSTREE: 3,
  FORSPK: 4,
  WOTSPRF: 5,
  FORSPRF: 6
};
var base2b = (outLen, b) => {
  const mask = getMask(b);
  return (bytes) => {
    const baseB = new Uint32Array(outLen);
    for (let out = 0, pos = 0, bits = 0, total = 0; out < outLen; out++) {
      while (bits < b) {
        total = total << 8 | bytes[pos++];
        bits += 8;
      }
      bits -= b;
      baseB[out] = total >>> bits & mask;
    }
    return baseB;
  };
};
var _1n = /* @__PURE__ */ BigInt(1);
var _8n = /* @__PURE__ */ BigInt(8);
var _0xffn = /* @__PURE__ */ BigInt(255);
function getMaskBig(bits) {
  return (_1n << BigInt(bits)) - _1n;
}
function bytesToBigIntBE(bytes, off, len) {
  let n = BigInt(0);
  for (let i = 0; i < len; i++)
    n = n << _8n | BigInt(bytes[off + i]);
  return n;
}
function copyN(dst, dstOff, src, srcOff, n) {
  for (let i = 0; i < n; i++)
    dst[dstOff + i] = src[srcOff + i];
}
function gen(opts, hashOpts_) {
  const hashOpts = hashOpts_;
  const { N: N2, W, H, D: D2, K, A, securityLevel } = opts;
  const getContext = hashOpts.getContext(opts);
  if (W !== 16)
    throw new Error("Unsupported Winternitz parameter");
  const WOTS_LOGW = 4;
  const WOTS_LEN1 = 8 * N2 / WOTS_LOGW;
  const WOTS_LEN2 = 3;
  const TREE_HEIGHT = Math.floor(H / D2);
  const WOTS_LEN = WOTS_LEN1 + WOTS_LEN2;
  const WOTS_BYTES = WOTS_LEN * N2;
  const AUTH_BYTES = TREE_HEIGHT * N2;
  const FORS_TREE_BYTES = (A + 1) * N2;
  const FORS_BYTES = K * FORS_TREE_BYTES;
  const HT_LAYER_BYTES = WOTS_BYTES + AUTH_BYTES;
  const SIG_LEN = N2 + FORS_BYTES + D2 * HT_LAYER_BYTES;
  const PK_LEN = 2 * N2;
  const SK_LEN = 4 * N2;
  const SEED_LEN = 3 * N2;
  const isComp = hashOpts.isCompressed;
  const ADDR_BYTES = isComp ? 22 : 32;
  const OFFSET_LAYER = isComp ? 0 : 3;
  const OFFSET_TREE = isComp ? 1 : 8;
  const OFFSET_TYPE = isComp ? 9 : 19;
  const OFFSET_KP_ADDR2 = isComp ? 12 : 22;
  const OFFSET_KP_ADDR1 = isComp ? 13 : 23;
  const OFFSET_CHAIN_ADDR = isComp ? 17 : 27;
  const OFFSET_TREE_INDEX = isComp ? 18 : 28;
  const OFFSET_HASH_ADDR = isComp ? 21 : 31;
  const SUBTREE_LEN = OFFSET_TREE + 8;
  const WIDE_KP = TREE_HEIGHT > 8;
  const setTree = (addr, tree) => {
    let t = tree;
    for (let i = 7; i >= 0; i--, t >>= _8n)
      addr[OFFSET_TREE + i] = Number(t & _0xffn);
  };
  const setIndex = (addr, index) => {
    addr[OFFSET_TREE_INDEX] = index >>> 24;
    addr[OFFSET_TREE_INDEX + 1] = index >>> 16;
    addr[OFFSET_TREE_INDEX + 2] = index >>> 8;
    addr[OFFSET_TREE_INDEX + 3] = index;
  };
  const setKeypair = (addr, kp) => {
    addr[OFFSET_KP_ADDR1] = kp;
    if (WIDE_KP)
      addr[OFFSET_KP_ADDR2] = kp >>> 8;
  };
  const copySubtree = (dst, src) => {
    for (let i = 0; i < SUBTREE_LEN; i++)
      dst[i] = src[i];
  };
  const copyKeypairAddr = (dst, src) => {
    copySubtree(dst, src);
    dst[OFFSET_KP_ADDR1] = src[OFFSET_KP_ADDR1];
    if (WIDE_KP)
      dst[OFFSET_KP_ADDR2] = src[OFFSET_KP_ADDR2];
  };
  const chainLengthsInto = (msg, out) => {
    let csum = 0;
    for (let i = 0, p = 0; i < N2; i++) {
      const b = msg[i];
      const hi = b >>> 4;
      const lo = b & 15;
      out[p++] = hi;
      out[p++] = lo;
      csum += 30 - hi - lo;
    }
    out[WOTS_LEN1] = csum >>> 8 & 15;
    out[WOTS_LEN1 + 1] = csum >>> 4 & 15;
    out[WOTS_LEN1 + 2] = csum & 15;
  };
  const messageToIndices = base2b(K, A);
  const TREE_BITS = TREE_HEIGHT * (D2 - 1);
  const LEAF_BITS = TREE_HEIGHT;
  const MD_BYTES = Math.ceil(A * K / 8);
  const TREE_BYTES = Math.ceil(TREE_BITS / 8);
  const LEAF_BYTES = Math.ceil(TREE_HEIGHT / 8);
  const HASH_MSG_LEN = MD_BYTES + TREE_BYTES + LEAF_BYTES;
  const TREE_MASK = getMaskBig(TREE_BITS);
  const LEAF_MASK = getMask(LEAF_BITS);
  const TREE_HEIGHT_BIG = BigInt(TREE_HEIGHT);
  const hashMessage = (R, pk, msg, context) => {
    const digest = context.Hmsg(R, pk, msg, HASH_MSG_LEN);
    const md = digest.subarray(0, MD_BYTES);
    const tree = bytesToBigIntBE(digest, MD_BYTES, TREE_BYTES) & TREE_MASK;
    const leafIdx = Number(bytesToBigIntBE(digest, MD_BYTES + TREE_BYTES, LEAF_BYTES)) & LEAF_MASK;
    return { tree, leafIdx, md };
  };
  const forsTreehash = (context, leafIdx, idxOffset, treeAddr, leafAddr, stack, current, authOut, authOff, rootOut, rootOff) => {
    const maxIdx = (1 << A) - 1;
    const forsLeafInto = context.forsLeafInto;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const addrOffset = idx + idxOffset;
      setIndex(leafAddr, addrOffset);
      if (forsLeafInto) {
        forsLeafInto(current, N2, leafAddr);
      } else {
        leafAddr[OFFSET_TYPE] = AddressType.FORSPRF;
        const prf = context.PRFaddr(leafAddr);
        leafAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        copyN(current, N2, context.thash1(prf, leafAddr), 0, N2);
      }
      let h = 0;
      for (let i = idx, o = idxOffset, l = leafIdx; ; h++, i >>>= 1, l >>>= 1, o >>>= 1) {
        if (h === A) {
          copyN(rootOut, rootOff, current, N2, N2);
          return;
        }
        if ((i ^ l) === 1)
          copyN(authOut, authOff + h * N2, current, N2, N2);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, (i >> 1) + (o >> 1));
        copyN(current, 0, stack, h * N2, N2);
        if (thash2Into)
          thash2Into(current, N2, current, treeAddr);
        else
          copyN(current, N2, context.thashN(2, current, treeAddr), 0, N2);
      }
      copyN(stack, h * N2, current, N2, N2);
    }
  };
  const merkleSign = (context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, stack, current, leafAddr, pkAddr, sigWotsOut, sigWotsOff, authOut, authOff, rootOut, rootOff) => {
    treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
    leafAddr.fill(0);
    copySubtree(leafAddr, wotsAddr);
    pkAddr.fill(0);
    copySubtree(pkAddr, wotsAddr);
    pkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
    const maxIdx = (1 << TREE_HEIGHT) - 1;
    const wotsChainGen = context.wotsChainGen;
    const thash2Into = context.thash2Into;
    for (let idx = 0; ; idx++) {
      const isTarget = idx === leafIdx && sigWotsOut !== null && wotsSteps !== null;
      setKeypair(leafAddr, idx);
      setKeypair(pkAddr, idx);
      if (wotsChainGen) {
        for (let i = 0; i < WOTS_LEN; i++) {
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          wotsChainGen(wotsPk, i * N2, isTarget ? sigWotsOut : null, sigWotsOff + i * N2, leafAddr, isTarget ? wotsSteps[i] : -1);
        }
      } else {
        for (let i = 0; i < WOTS_LEN; i++) {
          const wotsK = isTarget ? wotsSteps[i] : -1;
          const pkOff = i * N2;
          const pk = wotsPk.subarray(pkOff, pkOff + N2);
          leafAddr[OFFSET_CHAIN_ADDR] = i;
          leafAddr[OFFSET_HASH_ADDR] = 0;
          leafAddr[OFFSET_TYPE] = AddressType.WOTSPRF;
          pk.set(context.PRFaddr(leafAddr));
          leafAddr[OFFSET_TYPE] = AddressType.WOTS;
          for (let k = 0; ; k++) {
            if (k === wotsK)
              copyN(sigWotsOut, sigWotsOff + pkOff, pk, 0, N2);
            if (k === W - 1)
              break;
            leafAddr[OFFSET_HASH_ADDR] = k;
            pk.set(context.thash1(pk, leafAddr));
          }
        }
      }
      copyN(current, N2, context.thashN(WOTS_LEN, wotsPk, pkAddr), 0, N2);
      let h = 0;
      for (let i = idx, l = leafIdx; ; h++, i >>>= 1, l >>>= 1) {
        if (h === TREE_HEIGHT) {
          copyN(rootOut, rootOff, current, N2, N2);
          return;
        }
        if (authOut !== null && (i ^ l) === 1)
          copyN(authOut, authOff + h * N2, current, N2, N2);
        if ((i & 1) === 0 && idx < maxIdx)
          break;
        treeAddr[OFFSET_CHAIN_ADDR] = h + 1;
        setIndex(treeAddr, i >> 1);
        copyN(current, 0, stack, h * N2, N2);
        if (thash2Into)
          thash2Into(current, N2, current, treeAddr);
        else
          copyN(current, N2, context.thashN(2, current, treeAddr), 0, N2);
      }
      copyN(stack, h * N2, current, N2, N2);
    }
  };
  const computeRootInto = (leaf, leafOff, leafIdx, idxOffset, authSrc, authOff, treeHeight, context, addr, buffer, out, outOff) => {
    const thash2Into = context.thash2Into;
    if ((leafIdx & 1) !== 0) {
      copyN(buffer, N2, leaf, leafOff, N2);
      copyN(buffer, 0, authSrc, authOff, N2);
    } else {
      copyN(buffer, 0, leaf, leafOff, N2);
      copyN(buffer, N2, authSrc, authOff, N2);
    }
    leafIdx >>>= 1;
    idxOffset >>>= 1;
    for (let i = 0; i < treeHeight - 1; i++, leafIdx >>>= 1, idxOffset >>>= 1) {
      addr[OFFSET_CHAIN_ADDR] = i + 1;
      setIndex(addr, leafIdx + idxOffset);
      const aOff = authOff + (i + 1) * N2;
      if ((leafIdx & 1) !== 0) {
        if (thash2Into)
          thash2Into(buffer, N2, buffer, addr);
        else
          copyN(buffer, N2, context.thashN(2, buffer, addr), 0, N2);
        copyN(buffer, 0, authSrc, aOff, N2);
      } else {
        if (thash2Into)
          thash2Into(buffer, 0, buffer, addr);
        else
          copyN(buffer, 0, context.thashN(2, buffer, addr), 0, N2);
        copyN(buffer, N2, authSrc, aOff, N2);
      }
    }
    addr[OFFSET_CHAIN_ADDR] = treeHeight;
    setIndex(addr, leafIdx + idxOffset);
    if (thash2Into)
      thash2Into(out, outOff, buffer, addr);
    else
      copyN(out, outOff, context.thashN(2, buffer, addr), 0, N2);
  };
  const internal = Object.freeze({
    info: Object.freeze({ type: "internal-slh-dsa" }),
    lengths: Object.freeze({
      publicKey: PK_LEN,
      secretKey: SK_LEN,
      signature: SIG_LEN,
      seed: SEED_LEN,
      signRand: N2
    }),
    keygen(seed) {
      const ownSeed = seed === void 0;
      if (!ownSeed)
        abytesDoc(seed, SEED_LEN, "seed");
      const s = ownSeed ? randomBytes2(SEED_LEN) : seed;
      const secretSeed = s.subarray(0, N2);
      const secretPRF = s.subarray(N2, 2 * N2);
      const publicSeed = s.subarray(2 * N2, SEED_LEN);
      const context = getContext(publicSeed, secretSeed);
      const topTreeAddr = new Uint8Array(ADDR_BYTES);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const stack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N2);
      try {
        topTreeAddr[OFFSET_LAYER] = D2 - 1;
        wotsAddr[OFFSET_LAYER] = D2 - 1;
        const publicKey = new Uint8Array(PK_LEN);
        publicKey.set(publicSeed, 0);
        merkleSign(context, wotsAddr, topTreeAddr, ~0 >>> 0, null, wotsPk, stack, current, leafAddr, pkAddr, null, 0, null, 0, publicKey, N2);
        const secretKey = new Uint8Array(SK_LEN);
        secretKey.set(secretSeed, 0);
        secretKey.set(secretPRF, N2);
        secretKey.set(publicKey, 2 * N2);
        return { publicKey, secretKey };
      } finally {
        context.clean();
        topTreeAddr.fill(0);
        wotsAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        wotsPk.fill(0);
        stack.fill(0);
        current.fill(0);
        if (ownSeed)
          s.fill(0);
      }
    },
    getPublicKey: (secretKey) => {
      abytesDoc(secretKey, SK_LEN, "secretKey");
      return Uint8Array.from(secretKey.subarray(2 * N2, SK_LEN));
    },
    sign: (msg, sk, opts2 = {}) => {
      opts2 = validateSigOpts(opts2, INTERNAL_SIG_OPT_KEYS2);
      abytesDoc(sk, SK_LEN, "secretKey");
      const skSeed = sk.subarray(0, N2);
      const skPRF = sk.subarray(N2, 2 * N2);
      const pk = sk.subarray(2 * N2, SK_LEN);
      const pkSeed = pk.subarray(0, N2);
      const { extraEntropy } = opts2;
      const ownRand = extraEntropy === void 0;
      const random = extraEntropy === false ? pkSeed : ownRand ? randomBytes2(N2) : abytesDoc(extraEntropy, N2);
      const context = getContext(pkSeed, skSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsLeaf = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const leafAddr = new Uint8Array(ADDR_BYTES);
      const pkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N2);
      const forsStack = new Uint8Array(A * N2);
      const htStack = new Uint8Array(AUTH_BYTES);
      const current = new Uint8Array(2 * N2);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const root = new Uint8Array(N2);
      let indices;
      let R;
      try {
        const SIG = new Uint8Array(SIG_LEN);
        R = context.PRFmsg(skPRF, random, msg);
        SIG.set(R, 0);
        let { tree, leafIdx, md } = hashMessage(R, pk, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsLeaf, wotsAddr);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        indices = messageToIndices(md);
        let sigOff = N2;
        const prfInto = context.prfInto;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSPRF;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (prfInto)
            prfInto(SIG, sigOff, forsTreeAddr);
          else
            copyN(SIG, sigOff, context.PRFaddr(forsTreeAddr), 0, N2);
          sigOff += N2;
          forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
          forsTreehash(context, indices[i], idxOffset, forsTreeAddr, forsLeaf, forsStack, current, SIG, sigOff, forsRoots, i * N2);
          sigOff += A * N2;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          chainLengthsInto(root, wotsSteps);
          merkleSign(context, wotsAddr, treeAddr, leafIdx, wotsSteps, wotsPk, htStack, current, leafAddr, pkAddr, SIG, sigOff, SIG, sigOff + WOTS_BYTES, root, 0);
          sigOff += HT_LAYER_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return SIG;
      } finally {
        context.clean();
        if (R !== void 0)
          R.fill(0);
        if (ownRand)
          random.fill(0);
        if (indices !== void 0)
          indices.fill(0);
        wotsAddr.fill(0);
        forsLeaf.fill(0);
        forsTreeAddr.fill(0);
        forsPkAddr.fill(0);
        treeAddr.fill(0);
        leafAddr.fill(0);
        pkAddr.fill(0);
        forsRoots.fill(0);
        forsStack.fill(0);
        htStack.fill(0);
        current.fill(0);
        wotsPk.fill(0);
        wotsSteps.fill(0);
        root.fill(0);
      }
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      validateVerOpts(opts2, INTERNAL_VER_OPT_KEYS2);
      abytesDoc(publicKey, PK_LEN, "publicKey");
      abytesDoc(sig, SIG_LEN, "signature");
      const pkSeed = publicKey.subarray(0, N2);
      const pubRoot = publicKey.subarray(N2, PK_LEN);
      const context = getContext(pkSeed);
      const wotsAddr = new Uint8Array(ADDR_BYTES);
      const forsTreeAddr = new Uint8Array(ADDR_BYTES);
      const forsPkAddr = new Uint8Array(ADDR_BYTES);
      const treeAddr = new Uint8Array(ADDR_BYTES);
      const wotsPkAddr = new Uint8Array(ADDR_BYTES);
      const forsRoots = new Uint8Array(K * N2);
      const wotsPk = new Uint8Array(WOTS_BYTES);
      const wotsSteps = new Uint32Array(WOTS_LEN);
      const buffer = new Uint8Array(2 * N2);
      const leafBuf = new Uint8Array(N2);
      const root = new Uint8Array(N2);
      try {
        const random = sig.subarray(0, N2);
        let { tree, leafIdx, md } = hashMessage(random, publicKey, msg, context);
        wotsAddr[OFFSET_TYPE] = AddressType.WOTS;
        setTree(wotsAddr, tree);
        setKeypair(wotsAddr, leafIdx);
        copyKeypairAddr(forsTreeAddr, wotsAddr);
        forsTreeAddr[OFFSET_TYPE] = AddressType.FORSTREE;
        const indices = messageToIndices(md);
        const thash1Into = context.thash1Into;
        let sigOff = N2;
        for (let i = 0; i < K; i++) {
          const idxOffset = i << A;
          forsTreeAddr[OFFSET_CHAIN_ADDR] = 0;
          setIndex(forsTreeAddr, indices[i] + idxOffset);
          if (thash1Into)
            thash1Into(leafBuf, 0, sig, sigOff, forsTreeAddr);
          else
            copyN(leafBuf, 0, context.thash1(sig.subarray(sigOff, sigOff + N2), forsTreeAddr), 0, N2);
          sigOff += N2;
          computeRootInto(leafBuf, 0, indices[i], idxOffset, sig, sigOff, A, context, forsTreeAddr, buffer, forsRoots, i * N2);
          sigOff += A * N2;
        }
        copyKeypairAddr(forsPkAddr, wotsAddr);
        forsPkAddr[OFFSET_TYPE] = AddressType.FORSPK;
        root.set(context.thashN(K, forsRoots, forsPkAddr));
        treeAddr[OFFSET_TYPE] = AddressType.HASHTREE;
        wotsPkAddr[OFFSET_TYPE] = AddressType.WOTSPK;
        const wotsChainVer = context.wotsChainVer;
        for (let i = 0; i < D2; i++, tree >>= TREE_HEIGHT_BIG) {
          treeAddr[OFFSET_LAYER] = i;
          setTree(treeAddr, tree);
          copySubtree(wotsAddr, treeAddr);
          setKeypair(wotsAddr, leafIdx);
          copyKeypairAddr(wotsPkAddr, wotsAddr);
          chainLengthsInto(root, wotsSteps);
          if (wotsChainVer) {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              wotsChainVer(wotsPk, j * N2, sig, sigOff + j * N2, wotsAddr, wotsSteps[j]);
            }
          } else {
            for (let j = 0; j < WOTS_LEN; j++) {
              wotsAddr[OFFSET_CHAIN_ADDR] = j;
              const start = wotsSteps[j];
              const pkOff = j * N2;
              const out = wotsPk.subarray(pkOff, pkOff + N2);
              copyN(wotsPk, pkOff, sig, sigOff + pkOff, N2);
              for (let k = start; k < W - 1; k++) {
                wotsAddr[OFFSET_HASH_ADDR] = k;
                out.set(context.thash1(out, wotsAddr));
              }
            }
          }
          sigOff += WOTS_BYTES;
          leafBuf.set(context.thashN(WOTS_LEN, wotsPk, wotsPkAddr));
          computeRootInto(leafBuf, 0, leafIdx, 0, sig, sigOff, TREE_HEIGHT, context, treeAddr, buffer, root, 0);
          sigOff += AUTH_BYTES;
          leafIdx = Number(tree & BigInt(LEAF_MASK));
        }
        return equalBytes(root, pubRoot);
      } finally {
        context.clean();
      }
    }
  });
  return Object.freeze({
    info: Object.freeze({ type: "slh-dsa" }),
    internal,
    securityLevel,
    lengths: internal.lengths,
    keygen: internal.keygen,
    getPublicKey: internal.getPublicKey,
    sign: (msg, secretKey, opts2 = {}) => {
      opts2 = validateSigOpts(opts2);
      const M = getMessage(msg, opts2.context);
      const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
      cleanBytes(M);
      return res;
    },
    verify: (sig, msg, publicKey, opts2 = {}) => {
      opts2 = validateVerOpts(opts2);
      return internal.verify(sig, getMessage(msg, opts2.context), publicKey);
    },
    prehash: (hash) => {
      checkHash(hash, securityLevel);
      const rawHash = hash;
      return Object.freeze({
        info: Object.freeze({ type: "hashslh-dsa" }),
        lengths: internal.lengths,
        keygen: internal.keygen,
        getPublicKey: internal.getPublicKey,
        sign: (msg, secretKey, opts2 = {}) => {
          opts2 = validateSigOpts(opts2);
          const M = getMessagePrehash(rawHash, msg, opts2.context);
          const res = internal.sign(M, secretKey, { extraEntropy: opts2.extraEntropy });
          cleanBytes(M);
          return res;
        },
        verify: (sig, msg, publicKey, opts2 = {}) => {
          opts2 = validateVerOpts(opts2);
          return internal.verify(sig, getMessagePrehash(rawHash, msg, opts2.context), publicKey);
        }
      });
    }
  });
}
var genShake2 = () => (opts) => (pubSeed, skSeed) => {
  const { N: N2 } = opts;
  const h0 = shake256.create({}).update(pubSeed);
  const h0tmp = h0.clone();
  const st = new Uint8Array(200);
  const st32 = new Uint32Array(st.buffer);
  const thashOut = new Uint8Array(N2);
  const prfOut = new Uint8Array(N2);
  const chainBuf = new Uint8Array(N2);
  const off1 = N2 + 32;
  const pad1 = off1 + N2;
  const pad2 = off1 + 2 * N2;
  const permute2 = () => {
    swap32IfBE(st32);
    keccakP(st32);
    swap32IfBE(st32);
  };
  const hash1Block = (addr, inp, inpOff) => {
    st32.fill(0);
    for (let i = 0; i < N2; i++)
      st[i] = pubSeed[i];
    for (let i = 0; i < 32; i++)
      st[N2 + i] = addr[i];
    for (let i = 0; i < N2; i++)
      st[off1 + i] = inp[inpOff + i];
    st[pad1] = 31;
    st[135] = 128;
    permute2();
  };
  const thash = (blocks, input, addr) => {
    const len = blocks * N2;
    if (blocks === 1) {
      hash1Block(addr, input, 0);
      copyN(thashOut, 0, st, 0, N2);
      return thashOut;
    }
    if (blocks === 2) {
      st32.fill(0);
      for (let i = 0; i < N2; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N2 + i] = addr[i];
      const n2 = N2 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = input[i];
      st[pad2] = 31;
      st[135] = 128;
      permute2();
      copyN(thashOut, 0, st, 0, N2);
      return thashOut;
    }
    h0._cloneInto(h0tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).xofInto(thashOut);
    return thashOut;
  };
  return {
    PRFaddr: (addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(prfOut, 0, st, 0, N2);
      return prfOut;
    },
    prfInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      hash1Block(addr, skSeed, 0);
      copyN(out, outOff, st, 0, N2);
    },
    PRFmsg: (skPRF, random, msg) => {
      return shake256.create({}).update(skPRF).update(random).update(msg).digest().subarray(0, N2);
    },
    Hmsg: (R, pk, m, outLen) => {
      return shake256.create({}).update(R.subarray(0, N2)).update(pk).update(m).xof(outLen);
    },
    thash1: thash.bind(null, 1),
    thashN: thash,
    thash1Into: (out, outOff, inp, inpOff, addr) => {
      hash1Block(addr, inp, inpOff);
      copyN(out, outOff, st, 0, N2);
    },
    thash2Into: (out, outOff, inp, addr) => {
      st32.fill(0);
      for (let i = 0; i < N2; i++)
        st[i] = pubSeed[i];
      for (let i = 0; i < 32; i++)
        st[N2 + i] = addr[i];
      const n2 = N2 << 1;
      for (let i = 0; i < n2; i++)
        st[off1 + i] = inp[i];
      st[pad2] = 31;
      st[135] = 128;
      permute2();
      copyN(out, outOff, st, 0, N2);
    },
    forsLeafInto: (out, outOff, addr) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[19] = AddressType.FORSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N2);
      addr[19] = AddressType.FORSTREE;
      hash1Block(addr, chainBuf, 0);
      copyN(out, outOff, st, 0, N2);
    },
    wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => {
      if (!skSeed)
        throw new Error("no sk seed");
      addr[31] = 0;
      addr[19] = AddressType.WOTSPRF;
      hash1Block(addr, skSeed, 0);
      copyN(chainBuf, 0, st, 0, N2);
      addr[19] = AddressType.WOTS;
      if (sigStep === 0)
        copyN(sigOut, sigOff, chainBuf, 0, N2);
      for (let k = 0; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N2);
        if (k + 1 === sigStep)
          copyN(sigOut, sigOff, chainBuf, 0, N2);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N2);
    },
    wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => {
      copyN(chainBuf, 0, sigIn, sigOff, N2);
      for (let k = start; k < 15; k++) {
        addr[31] = k;
        hash1Block(addr, chainBuf, 0);
        copyN(chainBuf, 0, st, 0, N2);
      }
      copyN(pkOut, pkOff, chainBuf, 0, N2);
    },
    clean: () => {
      h0.destroy();
      h0tmp.destroy();
      st.fill(0);
      thashOut.fill(0);
      prfOut.fill(0);
      chainBuf.fill(0);
    }
  };
};
var SHAKE_SIMPLE = /* @__PURE__ */ (() => ({ isCompressed: false, getContext: genShake2() }))();
var slh_dsa_shake_256s = /* @__PURE__ */ (() => gen(PARAMS2["256s"], SHAKE_SIMPLE))();
function writeWordsBE(dst, dstOff, S, words) {
  for (let i = 0, p = dstOff; i < words; i++, p += 4) {
    const w = S[i];
    dst[p] = w >>> 24;
    dst[p + 1] = w >>> 16;
    dst[p + 2] = w >>> 8;
    dst[p + 3] = w;
  }
}
var FastSHA256 = class extends _SHA256 {
  initS;
  blk;
  blkView;
  prfBlk;
  prfView;
  N;
  words;
  bits1Hi;
  bits1Lo;
  hasSk;
  constructor(pubSeed, N2, skSeed) {
    super();
    this.N = N2;
    this.words = N2 >>> 2;
    this.initS = new Int32Array(8);
    this.blk = new Uint8Array(64);
    this.blkView = new DataView(this.blk.buffer);
    this.blk.set(pubSeed, 0);
    this.process(this.blkView, 0);
    this.initS.set(this.S);
    this.roundClean();
    this.blk.fill(0);
    const bits1 = (86 + N2) * 8;
    this.bits1Hi = bits1 >>> 8;
    this.bits1Lo = bits1 & 255;
    this.prfBlk = new Uint8Array(64);
    this.prfView = new DataView(this.prfBlk.buffer);
    this.hasSk = skSeed !== void 0;
    if (skSeed !== void 0) {
      this.prfBlk.set(skSeed, 22);
      this.prfBlk[22 + N2] = 128;
      this.prfBlk[62] = this.bits1Hi;
      this.prfBlk[63] = this.bits1Lo;
    }
  }
  loadInit() {
    const { S, initS } = this;
    S[0] = initS[0];
    S[1] = initS[1];
    S[2] = initS[2];
    S[3] = initS[3];
    S[4] = initS[4];
    S[5] = initS[5];
    S[6] = initS[6];
    S[7] = initS[7];
    return S;
  }
  compressPrf(addr) {
    if (!this.hasSk)
      throw new Error("No sk seed");
    const { prfBlk, prfView } = this;
    for (let i = 0; i < 22; i++)
      prfBlk[i] = addr[i];
    const S = this.loadInit();
    this.process(prfView, 0);
    this.roundClean();
    return S;
  }
  prfInto(out, outOff, addr) {
    writeWordsBE(out, outOff, this.compressPrf(addr), this.words);
  }
  thash1Into(out, outOff, inp, inpOff, addr) {
    const { blk, blkView, N: N2 } = this;
    for (let i = 0; i < 22; i++)
      blk[i] = addr[i];
    for (let i = 0; i < N2; i++)
      blk[22 + i] = inp[inpOff + i];
    blk[22 + N2] = 128;
    for (let i = 23 + N2; i < 62; i++)
      blk[i] = 0;
    blk[62] = this.bits1Hi;
    blk[63] = this.bits1Lo;
    const S = this.loadInit();
    this.process(blkView, 0);
    writeWordsBE(out, outOff, S, this.words);
  }
  // Only used for N = 16 (`sha2_128f/s`), where 22 + 32 = 54 <= 55 fits in 1 SHA-256 block.
  thash2Into16(out, outOff, inp, addr) {
    const { blk, blkView } = this;
    for (let i = 0; i < 22; i++)
      blk[i] = addr[i];
    for (let i = 0; i < 32; i++)
      blk[22 + i] = inp[i];
    blk[54] = 128;
    blk[55] = 0;
    blk[56] = 0;
    blk[57] = 0;
    blk[58] = 0;
    blk[59] = 0;
    blk[60] = 0;
    blk[61] = 0;
    blk[62] = 3;
    blk[63] = 176;
    const S = this.loadInit();
    this.process(blkView, 0);
    writeWordsBE(out, outOff, S, 4);
  }
  forsLeafInto(out, outOff, addr) {
    const { blk, blkView, N: N2, words } = this;
    addr[9] = AddressType.FORSPRF;
    const S0 = this.compressPrf(addr);
    for (let i = 0; i < 22; i++)
      blk[i] = addr[i];
    blk[9] = AddressType.FORSTREE;
    writeWordsBE(blk, 22, S0, words);
    blk[22 + N2] = 128;
    for (let i = 23 + N2; i < 62; i++)
      blk[i] = 0;
    blk[62] = this.bits1Hi;
    blk[63] = this.bits1Lo;
    const S = this.loadInit();
    this.process(blkView, 0);
    writeWordsBE(out, outOff, S, words);
  }
  wotsChainGen(pkOut, pkOff, sigOut, sigOff, addr, sigStep) {
    const { blk, blkView, N: N2, words } = this;
    addr[21] = 0;
    addr[9] = AddressType.WOTSPRF;
    const S0 = this.compressPrf(addr);
    for (let i = 0; i < 22; i++)
      blk[i] = addr[i];
    blk[9] = AddressType.WOTS;
    writeWordsBE(blk, 22, S0, words);
    blk[22 + N2] = 128;
    for (let i = 23 + N2; i < 62; i++)
      blk[i] = 0;
    blk[62] = this.bits1Hi;
    blk[63] = this.bits1Lo;
    if (sigStep === 0)
      copyN(sigOut, sigOff, blk, 22, N2);
    for (let k = 0; k < 15; k++) {
      blk[21] = k;
      const S = this.loadInit();
      this.process(blkView, 0);
      writeWordsBE(blk, 22, S, words);
      if (k + 1 === sigStep)
        copyN(sigOut, sigOff, blk, 22, N2);
    }
    copyN(pkOut, pkOff, blk, 22, N2);
  }
  wotsChainVer(pkOut, pkOff, sigIn, sigOff, addr, start) {
    const { blk, blkView, N: N2, words } = this;
    for (let i = 0; i < 22; i++)
      blk[i] = addr[i];
    for (let i = 0; i < N2; i++)
      blk[22 + i] = sigIn[sigOff + i];
    blk[22 + N2] = 128;
    for (let i = 23 + N2; i < 62; i++)
      blk[i] = 0;
    blk[62] = this.bits1Hi;
    blk[63] = this.bits1Lo;
    for (let k = start; k < 15; k++) {
      blk[21] = k;
      const S = this.loadInit();
      this.process(blkView, 0);
      writeWordsBE(blk, 22, S, words);
    }
    copyN(pkOut, pkOff, blk, 22, N2);
  }
  clean() {
    this.initS.fill(0);
    this.blk.fill(0);
    this.prfBlk.fill(0);
    this.roundClean();
    this.destroy();
  }
};
var FastSHA512 = class extends _SHA512 {
  initS;
  blk;
  blkView;
  N;
  words;
  len2;
  bits2Hi;
  bits2Lo;
  constructor(pubSeed, N2) {
    super();
    this.N = N2;
    this.words = N2 >>> 2;
    this.len2 = 22 + 2 * N2;
    const bits2 = (128 + this.len2) * 8;
    this.bits2Hi = bits2 >>> 8;
    this.bits2Lo = bits2 & 255;
    this.initS = new Int32Array(16);
    this.blk = new Uint8Array(128);
    this.blkView = new DataView(this.blk.buffer);
    this.blk.set(pubSeed, 0);
    this.process(this.blkView, 0);
    this.initS.set(this.S);
    this.roundClean();
    this.blk.fill(0);
  }
  thash2Into(out, outOff, inp, addr) {
    const { S, initS, blk, blkView, len2, N: N2 } = this;
    for (let i = 0; i < 16; i++)
      S[i] = initS[i];
    for (let i = 0; i < 22; i++)
      blk[i] = addr[i];
    const n2 = N2 << 1;
    for (let i = 0; i < n2; i++)
      blk[22 + i] = inp[i];
    blk[len2] = 128;
    for (let i = len2 + 1; i < 126; i++)
      blk[i] = 0;
    blk[126] = this.bits2Hi;
    blk[127] = this.bits2Lo;
    this.process(blkView, 0);
    writeWordsBE(out, outOff, S, this.words);
  }
  clean() {
    this.initS.fill(0);
    this.blk.fill(0);
    this.roundClean();
    this.destroy();
  }
};
var genSha = (h1, mkFast512) => (opts) => (pub_seed, sk_seed) => {
  const { N: N2 } = opts;
  const fast256 = new FastSHA256(pub_seed, N2, sk_seed);
  const fast512 = mkFast512 ? mkFast512(pub_seed, N2) : null;
  const h1ps = h1.create().update(pub_seed).update(new Uint8Array(h1.blockLen - N2));
  const h1tmp = h1ps.clone();
  const h0out = new Uint8Array(N2);
  const h1out = new Uint8Array(h1.outputLen);
  const prfOut = new Uint8Array(N2);
  const h1outN = h1out.subarray(0, N2);
  const counterB = new Uint8Array(4);
  function mgf1(seed, length, hash) {
    const out = new Uint8Array(Math.ceil(length / hash.outputLen) * hash.outputLen);
    if (length > 2 ** 32)
      throw new Error("mask too long");
    for (let counter = 0, o = out; o.length; counter++) {
      counterB[0] = counter >>> 24;
      counterB[1] = counter >>> 16;
      counterB[2] = counter >>> 8;
      counterB[3] = counter;
      hash.create().update(seed).update(counterB).digestInto(o);
      o = o.subarray(hash.outputLen);
    }
    cleanBytes(out.subarray(length));
    return out.subarray(0, length);
  }
  return {
    PRFaddr: (addr) => {
      fast256.prfInto(prfOut, 0, addr);
      return prfOut;
    },
    prfInto: (out, outOff, addr) => {
      fast256.prfInto(out, outOff, addr);
    },
    PRFmsg: (skPRF, random, msg) => {
      return hmac.create(h1, skPRF).update(random).update(msg).digest().subarray(0, N2);
    },
    Hmsg: (R, pk, m, outLen) => {
      const seed = concatBytes(R.subarray(0, N2), pk.subarray(0, N2), h1.create().update(R.subarray(0, N2)).update(pk).update(m).digest());
      return mgf1(seed, outLen, h1);
    },
    thash1: (input, addr) => {
      fast256.thash1Into(h0out, 0, input, 0, addr);
      return h0out;
    },
    thash1Into: (out, outOff, inp, inpOff, addr) => {
      fast256.thash1Into(out, outOff, inp, inpOff, addr);
    },
    thash2Into: fast512 === null ? (out, outOff, inp, addr) => fast256.thash2Into16(out, outOff, inp, addr) : (out, outOff, inp, addr) => fast512.thash2Into(out, outOff, inp, addr),
    forsLeafInto: (out, outOff, addr) => {
      fast256.forsLeafInto(out, outOff, addr);
    },
    wotsChainGen: (pkOut, pkOff, sigOut, sigOff, addr, sigStep) => {
      fast256.wotsChainGen(pkOut, pkOff, sigOut, sigOff, addr, sigStep);
    },
    wotsChainVer: (pkOut, pkOff, sigIn, sigOff, addr, start) => {
      fast256.wotsChainVer(pkOut, pkOff, sigIn, sigOff, addr, start);
    },
    thashN: (blocks, input, addr) => {
      const len = blocks * N2;
      h1ps._cloneInto(h1tmp).update(addr).update(input.length === len ? input : input.subarray(0, len)).digestInto(h1out);
      return h1outN;
    },
    clean: () => {
      fast256.clean();
      if (fast512 !== null)
        fast512.clean();
      h1ps.destroy();
      h1tmp.destroy();
      h0out.fill(0);
      h1out.fill(0);
      prfOut.fill(0);
    }
  };
};
var SHA512_SIMPLE = /* @__PURE__ */ (() => ({
  isCompressed: true,
  getContext: genSha(sha512, (pubSeed, N2) => new FastSHA512(pubSeed, N2))
}))();
var slh_dsa_sha2_256s = /* @__PURE__ */ (() => gen(PARAMS2["256s"], SHA512_SIMPLE))();

// packages/syzygy-cleanroom-bank-verify/src/crypto/twoTierPqcVerify.mjs
var ML_DSA_87_PUBLIC_KEY_BYTES2 = 2592;
var ML_DSA_87_SIGNATURE_BYTES2 = 4627;
var SLH_DSA_256S_PUBLIC_KEY_BYTES = 64;
var SLH_DSA_256S_SIGNATURE_BYTES = 29792;
var CNSA_2_0_APPROVED_ALGORITHMS = /* @__PURE__ */ new Set([
  "ML-KEM-1024",
  "ML-DSA-87",
  "AES-256",
  "AES-256-GCM",
  "SHA-384",
  "SHA-512",
  "LMS",
  "XMSS"
]);
var ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS = /* @__PURE__ */ new Set([
  "SLH-DSA-SHAKE-256s",
  "SLH-DSA-SHA2-256s",
  "SLH-DSA-256s"
]);
function decodeBase64Url(input) {
  if (typeof input !== "string" || input.trim().length === 0) return null;
  try {
    return new Uint8Array(Buffer.from(input.trim(), "base64url"));
  } catch {
    return null;
  }
}
function signMlDsa87Detached(messageUtf8, seed32) {
  const seed = seed32 ? new Uint8Array(seed32) : new Uint8Array(crypto3.randomBytes(32));
  const { publicKey, secretKey } = ml_dsa87.keygen(seed);
  const msgBytes = new Uint8Array(Buffer.from(String(messageUtf8), "utf8"));
  const sig = ml_dsa87.sign(msgBytes, secretKey);
  return {
    algorithm: "ML-DSA-87",
    publicKeyB64Url: Buffer.from(publicKey).toString("base64url"),
    signatureB64Url: Buffer.from(sig).toString("base64url"),
    publicKeyBytes: publicKey.length,
    signatureBytes: sig.length
  };
}
function verifyMlDsa87Detached(messageUtf8, signatureB64Url, publicKeyB64Url) {
  const sigBytes = decodeBase64Url(signatureB64Url);
  const pubBytes = decodeBase64Url(publicKeyB64Url);
  if (!sigBytes || !pubBytes || sigBytes.length !== ML_DSA_87_SIGNATURE_BYTES2 || pubBytes.length !== ML_DSA_87_PUBLIC_KEY_BYTES2) {
    return {
      valid: false,
      reason: "ML_DSA_87_MISSING_OR_INVALID_LENGTH",
      signatureBytes: sigBytes?.length ?? 0,
      publicKeyBytes: pubBytes?.length ?? 0
    };
  }
  try {
    const msgBytes = new Uint8Array(Buffer.from(String(messageUtf8), "utf8"));
    const ok = ml_dsa87.verify(sigBytes, msgBytes, pubBytes);
    return {
      valid: ok,
      reason: ok ? "VERIFIED_FIPS_204_ML_DSA_87" : "ML_DSA_87_SIGNATURE_INVALID",
      signatureBytes: sigBytes.length,
      publicKeyBytes: pubBytes.length
    };
  } catch (err) {
    return {
      valid: false,
      reason: `ML_DSA_87_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}`,
      signatureBytes: sigBytes.length,
      publicKeyBytes: pubBytes.length
    };
  }
}
function verifySlhDsa256sDetached(messageUtf8, signatureB64Url, publicKeyB64Url, variant = "SLH-DSA-SHAKE-256s") {
  const sigBytes = decodeBase64Url(signatureB64Url);
  const pubBytes = decodeBase64Url(publicKeyB64Url);
  if (!sigBytes || !pubBytes || sigBytes.length !== SLH_DSA_256S_SIGNATURE_BYTES || pubBytes.length !== SLH_DSA_256S_PUBLIC_KEY_BYTES) {
    return {
      valid: false,
      reason: "SLH_DSA_256S_MISSING_OR_INVALID_LENGTH",
      signatureBytes: sigBytes?.length ?? 0,
      publicKeyBytes: pubBytes?.length ?? 0
    };
  }
  try {
    const msgBytes = new Uint8Array(Buffer.from(String(messageUtf8), "utf8"));
    const verifier = variant === "SLH-DSA-SHA2-256s" ? slh_dsa_sha2_256s : slh_dsa_shake_256s;
    const ok = verifier.verify(sigBytes, msgBytes, pubBytes);
    return {
      valid: ok,
      reason: ok ? "VERIFIED_FIPS_205_SLH_DSA_256S" : "SLH_DSA_256S_SIGNATURE_INVALID",
      signatureBytes: sigBytes.length,
      publicKeyBytes: pubBytes.length
    };
  } catch (err) {
    return {
      valid: false,
      reason: `SLH_DSA_256S_VERIFY_ERROR:${err instanceof Error ? err.message : String(err)}`,
      signatureBytes: sigBytes.length,
      publicKeyBytes: pubBytes.length
    };
  }
}
function verifyTwoTierPqcEnvelope(pqcSpec) {
  if (!pqcSpec || typeof pqcSpec !== "object") {
    return { valid: false, reason: "Missing custody.twoTierPqc specification" };
  }
  const inlineTranscript = String(pqcSpec.inlineTranscript || "");
  const mlDsaCheck = inlineTranscript.length > 0 ? verifyMlDsa87Detached(
    inlineTranscript,
    pqcSpec.inlineSignatureB64Url,
    pqcSpec.inlinePublicKeyB64Url
  ) : { valid: false, reason: "MISSING_INLINE_TRANSCRIPT", signatureBytes: 0, publicKeyBytes: 0 };
  const inlineOk = pqcSpec.inlineAlgorithm === "ML-DSA-87" && Number(pqcSpec.inlineSignatureBytes) === ML_DSA_87_SIGNATURE_BYTES2 && mlDsaCheck.valid === true && Number(pqcSpec.inlineLatencyMs) > 0 && Number(pqcSpec.inlineLatencyMs) < 15;
  const archivalTranscript = String(
    pqcSpec.archivalTranscript || (pqcSpec.archivalMerkleRootHex ? `SYZYGY-BANK-ARCHIVAL-SLH-DSA-256S:${pqcSpec.archivalMerkleRootHex}` : "")
  );
  const slhCheck = archivalTranscript.length > 0 ? verifySlhDsa256sDetached(
    archivalTranscript,
    pqcSpec.archivalSignatureB64Url,
    pqcSpec.archivalPublicKeyB64Url,
    String(pqcSpec.archivalAlgorithm || "SLH-DSA-SHAKE-256s")
  ) : { valid: false, reason: "MISSING_ARCHIVAL_TRANSCRIPT", signatureBytes: 0, publicKeyBytes: 0 };
  const archivalOk = ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS.has(String(pqcSpec.archivalAlgorithm)) && Number(pqcSpec.archivalSignatureBytes) === SLH_DSA_256S_SIGNATURE_BYTES && slhCheck.valid === true && Number(pqcSpec.archivalBatchWindowSec) >= 10;
  const kemOk = pqcSpec.kemAlgorithm === "ML-KEM-1024" && Number(pqcSpec.kemCiphertextBytes) === 1568;
  const vetoFlagsOk = pqcSpec.perTxSlhDsaEnabled === false && pqcSpec.pureFheInstantRailEnabled === false;
  return {
    valid: inlineOk && archivalOk && kemOk && vetoFlagsOk,
    inlineOk,
    inlineCryptoReason: mlDsaCheck.reason,
    archivalOk,
    archivalCryptoReason: slhCheck.reason,
    kemOk,
    vetoFlagsOk
  };
}
function classifyCnsa20VsOrthogonal(algorithmsList) {
  if (!Array.isArray(algorithmsList) || algorithmsList.length === 0) {
    return { valid: false, misclassified: ["EMPTY_ALGORITHM_LIST"] };
  }
  const misclassified = [];
  let sawSlhDsa = false;
  let sawMlDsa87 = false;
  let sawMlKem1024 = false;
  for (const entry of algorithmsList) {
    const name = String(entry?.name || "");
    const cls = String(entry?.classification || "");
    if (name === "ML-DSA-87") sawMlDsa87 = true;
    if (name === "ML-KEM-1024") sawMlKem1024 = true;
    if (ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS.has(name)) {
      sawSlhDsa = true;
      if (cls === "NSA_CNSA_2_0" || cls === "NSA_CNSA_2_0_APPROVED") {
        misclassified.push(`${name}: falsely classified inside NSA CNSA 2.0 (BV10 violation)`);
      } else if (cls !== "NIST_FIPS_205_ORTHOGONAL_ARCHIVAL" && cls !== "NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0") {
        misclassified.push(`${name}: missing explicit NIST_FIPS_205_ORTHOGONAL_ARCHIVAL tag`);
      }
    } else if (CNSA_2_0_APPROVED_ALGORITHMS.has(name)) {
      if (cls !== "NSA_CNSA_2_0" && cls !== "NSA_CNSA_2_0_APPROVED") {
        misclassified.push(`${name}: expected NSA_CNSA_2_0 classification`);
      }
    }
  }
  return {
    valid: misclassified.length === 0 && sawMlDsa87 && sawMlKem1024 && sawSlhDsa,
    misclassified
  };
}

// packages/syzygy-cleanroom-bank-verify/src/crypto/intentAndFirewall.mjs
var SAR_MARKER_PARTS = [
  ["sar", "Filing", "Id"],
  ["sar", "Existence", "Flag"],
  ["suspicious", "Activity", "Report", "Id"],
  ["fincen", "Bsa", "Id"],
  ["goAml", "Report", "Secret"]
];
var TAX_SECRECY_PARTS = [
  ["irc", "6103", "Return", "Data"],
  ["irs", "Form", "1040", "Raw"],
  ["tax", "Return", "Transcript", "Raw"],
  ["oecd", "Maac", "Art22", "Payload"],
  ["eu", "Dac", "Art16", "Raw", "Tax", "Db"]
];
var PROHIBITED_SUBORDINATION_PARTS = [
  ["sub", "sidiary"],
  ["sub", "sidiaries"],
  ["par", "ent"],
  ["SYZYGY", "_US_", "SUB"],
  ["us", "Sub", "sidiary"]
];
function joinParts(partsList) {
  return partsList.map((parts) => parts.reduce((acc, part) => acc + part, ""));
}
function verifyOsipIntentProof(osipSpec) {
  if (!osipSpec || typeof osipSpec !== "object") {
    return { valid: false, reason: "Missing Out-of-Band Attested Signing Intent Proof (OSIP)" };
  }
  const canonicalWirePayload = String(osipSpec.canonicalWirePayload || "");
  const computedWireSha3 = crypto4.createHash("sha3-512").update(canonicalWirePayload).digest("hex");
  const intentHashMatches = Boolean(canonicalWirePayload) && String(osipSpec.outOfBandIntentHashHex || "").toLowerCase() === computedWireSha3 && String(osipSpec.wirePayloadSha3_512Hex || "").toLowerCase() === computedWireSha3;
  const hardwareAttested = osipSpec.userOrTreasuryDeviceAttested === true && osipSpec.outOfBandChannelIsolatedFromGateway === true && osipSpec.signatureAlgorithm === "ML-DSA-87";
  const osipTranscript = `SYZYGY-OSIP-V1:${computedWireSha3}`;
  const sigCheck = verifyMlDsa87Detached(
    osipTranscript,
    osipSpec.osipSignatureB64Url,
    osipSpec.osipPublicKeyB64Url
  );
  const valid = intentHashMatches && hardwareAttested && sigCheck.valid === true;
  return {
    valid,
    computedWireSha3,
    intentHashMatches,
    hardwareAttested,
    mlDsa87SignatureValid: sigCheck.valid,
    cryptoReason: sigCheck.reason,
    ...valid ? {} : { reason: !intentHashMatches ? "OSIP_WIRE_HASH_MISMATCH" : !hardwareAttested ? "OSIP_HARDWARE_ATTESTATION_FAILED" : sigCheck.reason }
  };
}
function auditTriShieldAirGap(bundle) {
  const sarKeys = joinParts(SAR_MARKER_PARTS);
  const taxKeys = joinParts(TAX_SECRECY_PARTS);
  const serialized = JSON.stringify(bundle?.cutover?.coreCustomerPayload ?? bundle?.core ?? {});
  const leakedSarKeys = sarKeys.filter((k) => serialized.includes(`"${k}"`));
  const leakedTaxKeys = taxKeys.filter((k) => serialized.includes(`"${k}"`));
  const firewallSpec = bundle?.cutover?.triShieldFirewall;
  const gatewayConfigOk = firewallSpec?.div21ToDiv19AntiTippingOffEnforced === true && firewallSpec?.div21ToDiv20TaxSecrecyAirGapEnforced === true && Number(firewallSpec?.blockedCrossDivisionHttpStatus) === 403;
  return {
    valid: leakedSarKeys.length === 0 && leakedTaxKeys.length === 0 && gatewayConfigOk,
    leakedSarKeys,
    leakedTaxKeys,
    gatewayConfigOk
  };
}
function auditStandaloneDualEntityGovernance(govSpec) {
  if (!govSpec || typeof govSpec !== "object") {
    return { valid: false, violations: ["Missing crisis.governance specification"] };
  }
  const violations = [];
  if (govSpec.euStandaloneEntity !== "Syzygy Holdings B.V.") {
    violations.push('euStandaloneEntity must be exact "Syzygy Holdings B.V."');
  }
  if (govSpec.usStandaloneEntity !== "Syzygy Defense, Inc.") {
    violations.push('usStandaloneEntity must be exact "Syzygy Defense, Inc."');
  }
  if (govSpec.sharedEquityOwnership !== false) {
    violations.push("sharedEquityOwnership must be strictly false");
  }
  if (govSpec.usZeroFoci !== true) {
    violations.push("usZeroFoci must be strictly true");
  }
  if (govSpec.crossEntityItarContamination !== false) {
    violations.push("crossEntityItarContamination must be strictly false");
  }
  const bannedWords = joinParts(PROHIBITED_SUBORDINATION_PARTS);
  const rawText = JSON.stringify(govSpec).toLowerCase();
  for (const token of bannedWords) {
    if (rawText.includes(token.toLowerCase())) {
      violations.push("Prohibited corporate-subordination terminology detected");
      break;
    }
  }
  return {
    valid: violations.length === 0,
    violations
  };
}

// packages/syzygy-cleanroom-bank-verify/src/rules/pillar2_cutover.mjs
var HEX64_RE = /^[0-9a-f]{64,128}$/i;
function finding2(ruleId, pass, message, evidence) {
  const meta = RULES_BY_ID[ruleId];
  return {
    ruleId,
    pillar: meta.pillar,
    studio: meta.studio,
    severity: meta.severity,
    status: pass ? "PASS" : "FAIL",
    message,
    citation: meta.citation,
    evidence
  };
}
function evaluatePillar2Cutover(bundle) {
  const cutover = bundle?.cutover ?? {};
  const results = [];
  const diode = cutover.opticalDiode ?? {};
  const diodePass = Number(diode.ealLevel) >= 7 && diode.unidirectional === true && diode.reverseChannelBlocked === true;
  results.push(
    finding2(
      "BNK-007",
      diodePass,
      diodePass ? `Hardware EAL${diode.ealLevel}+ one-way optical data diode verified (zero reverse path to compromised legacy core).` : `Veto TV2 violated: optical diode must be EAL>=7 unidirectional with reverseChannelBlocked=true.`,
      diode
    )
  );
  const recon = cutover.threeWayReconciliation ?? {};
  let reconResidual = "INVALID";
  let reconPass = false;
  try {
    const res = parseExactInt128(recon.residualMinor, "threeWayReconciliation.residualMinor");
    reconResidual = res.toString();
    reconPass = HEX64_RE.test(String(recon.fsIsacWormSnapshotHash || "")) && HEX64_RE.test(String(recon.centralBankCamt053Hash || "")) && HEX64_RE.test(String(recon.externalCsdCardMomoHash || "")) && res === 0n;
  } catch {
    reconPass = false;
  }
  results.push(
    finding2(
      "BNK-008",
      reconPass,
      reconPass ? "3-Way External Truth Reconciliation verified across FS-ISAC Resilience Congress WORM, CB camt.053 & CSD/Card/MoMo (0-cent residual)." : `3-Way External Truth Reconciliation failed (residual=${reconResidual}; all 3 external truth digests required per TV1).`,
      { ...recon, residualMinor: reconResidual }
    )
  );
  const triage = cutover.triage ?? {};
  const triagePass = Number(triage.falseGreenPromotions) === 0 && Number(triage.unlawfulInsuredDepositHaircuts) === 0 && triage.amberVerifiedFloorReleased === true && Number(triage.greenAccounts) >= 0 && Number(triage.redQuarantinedAccounts) >= 0;
  results.push(
    finding2(
      "BNK-009",
      triagePass,
      triagePass ? `GREEN/AMBER/RED triage verified (0 false Green promotions, 0 unlawful insured-deposit haircuts, AMBER verified floor live).` : `Triage / deposit protection violation (falseGreen=${triage.falseGreenPromotions}, unlawfulHaircuts=${triage.unlawfulInsuredDepositHaircuts}, amberFloor=${Boolean(triage.amberVerifiedFloorReleased)}).`,
      triage
    )
  );
  const cohorts = cutover.cohorts ?? {};
  const sched = Array.isArray(cohorts.progressiveSchedule) ? cohorts.progressiveSchedule : [];
  const schedMatch = sched.length === 4 && sched[0] === 1 && sched[1] === 10 && sched[2] === 50 && sched[3] === 100;
  const cohortPass = schedMatch && cohorts.uetrIdempotencyEnforced === true && Number(cohorts.duplicateDebits) === 0 && Number(cohorts.rollbackSec) > 0 && Number(cohorts.rollbackSec) <= 30;
  results.push(
    finding2(
      "BNK-010",
      cohortPass,
      cohortPass ? `Progressive UETR cohort switchover [1%->10%->50%->100%] verified (0 duplicate debits, ${cohorts.rollbackSec} s <= 30 s rollback).` : `Cohort switchover policy violated (schedule=${JSON.stringify(sched)}, duplicateDebits=${cohorts.duplicateDebits}, rollbackSec=${cohorts.rollbackSec}).`,
      cohorts
    )
  );
  const shadow = cutover.shadowTrap ?? {};
  let shadowDiv = "INVALID";
  let shadowPass = false;
  try {
    const div = parseExactInt128(shadow.unreconciledDivergenceMinor, "unreconciledDivergenceMinor");
    shadowDiv = div.toString();
    shadowPass = div === 0n && shadow.cohortAdvanceBlockedOnDivergence === true;
  } catch {
    shadowPass = false;
  }
  results.push(
    finding2(
      "BNK-011",
      shadowPass,
      shadowPass ? "SHADOW-TRAP verified: 0 unreconciled shadow-run divergence minor units prior to cohort promotion." : `SHADOW-TRAP failed (unreconciledDivergenceMinor=${shadowDiv}, blockedOnDivergence=${Boolean(shadow.cohortAdvanceBlockedOnDivergence)}).`,
      { ...shadow, unreconciledDivergenceMinor: shadowDiv }
    )
  );
  const airGap = auditTriShieldAirGap(bundle);
  results.push(
    finding2(
      "BNK-012",
      airGap.valid,
      airGap.valid ? "3-Way Statutory Air-Gap verified (0 \xA75318(g)(2) SAR leaks, 0 \xA76103/MAAC/DAC tax-return leaks, HTTP 403 enforced)." : `3-Way Statutory Air-Gap breach (leakedSar=${airGap.leakedSarKeys.length}, leakedTax=${airGap.leakedTaxKeys.length}, gatewayConfigOk=${airGap.gatewayConfigOk}).`,
      airGap
    )
  );
  return { findings: results };
}

// packages/syzygy-cleanroom-bank-verify/src/math/cycleLpLsm.mjs
function simulateNaiveFifoSettledMinor(openingMap, wires) {
  const balances = new Map(openingMap);
  let fifoSettled = 0n;
  for (const w of wires) {
    const amt = parseExactInt128(w.amountMinor, `wire.${w.id}.amount`);
    const fromBal = balances.get(w.from) ?? 0n;
    if (fromBal >= amt) {
      balances.set(w.from, fromBal - amt);
      balances.set(w.to, (balances.get(w.to) ?? 0n) + amt);
      fifoSettled += amt;
    }
  }
  return fifoSettled;
}
function ratioToPctExactBigInt(numeratorBigInt, denominatorBigInt) {
  if (denominatorBigInt <= 0n) return 0;
  const scaledBps = numeratorBigInt * 10000n / denominatorBigInt;
  return Number(scaledBps) / 100;
}
function verifyCycleLpLsmBatch(lsmSpec) {
  if (!lsmSpec || typeof lsmSpec !== "object") {
    return {
      valid: false,
      reason: "Missing RTGS LSM batch specification",
      maxCorridorNetResidualMinor: "INVALID",
      liquiditySavedPct: 0
    };
  }
  const algorithm = String(lsmSpec.algorithm || "");
  const isCyclePlusLp = algorithm === "CYCLE_PLUS_LP";
  const corridors = Array.isArray(lsmSpec.corridors) ? lsmSpec.corridors : [];
  if (corridors.length === 0) {
    return {
      valid: false,
      reason: "RTGS LSM batch must include at least one settled corridor",
      maxCorridorNetResidualMinor: "INVALID",
      liquiditySavedPct: 0
    };
  }
  let maxAbsResidual = 0n;
  let totalGrossSettled = 0n;
  let totalNetLiquidityUsed = 0n;
  let totalSimulatedFifoSettled = 0n;
  let liquidityConstraintViolations = 0;
  let unknownBankViolations = 0;
  for (const corridor of corridors) {
    const banks = Array.isArray(corridor.banks) ? corridor.banks : [];
    const wires = Array.isArray(corridor.settledWires) ? corridor.settledWires : [];
    const opening = /* @__PURE__ */ new Map();
    const netDelta = /* @__PURE__ */ new Map();
    for (const b of banks) {
      const openBal = parseExactInt128(b.openingLiquidityMinor, `bank.${b.bankId}.opening`);
      if (openBal < 0n) {
        return {
          valid: false,
          reason: `Negative opening liquidity for bank ${b.bankId} in corridor ${corridor.corridorId}`,
          maxCorridorNetResidualMinor: "INVALID",
          liquiditySavedPct: 0
        };
      }
      opening.set(b.bankId, openBal);
      netDelta.set(b.bankId, 0n);
    }
    for (const w of wires) {
      const amt = parseExactInt128(w.amountMinor, `wire.${w.id}.amount`);
      if (amt <= 0n) {
        return {
          valid: false,
          reason: `Non-positive wire amount in corridor ${corridor.corridorId}`,
          maxCorridorNetResidualMinor: "INVALID",
          liquiditySavedPct: 0
        };
      }
      if (!opening.has(w.from) || !opening.has(w.to)) {
        unknownBankViolations += 1;
      }
      totalGrossSettled += amt;
      netDelta.set(w.from, (netDelta.get(w.from) ?? 0n) - amt);
      netDelta.set(w.to, (netDelta.get(w.to) ?? 0n) + amt);
    }
    totalSimulatedFifoSettled += simulateNaiveFifoSettledMinor(opening, wires);
    let corridorResidual = 0n;
    for (const [bankId, delta] of netDelta.entries()) {
      corridorResidual += delta;
      const openBal = opening.get(bankId) ?? 0n;
      if (openBal + delta < 0n) {
        liquidityConstraintViolations += 1;
      }
      if (delta < 0n) {
        totalNetLiquidityUsed += -delta;
      }
    }
    const absRes = corridorResidual < 0n ? -corridorResidual : corridorResidual;
    if (absRes > maxAbsResidual) {
      maxAbsResidual = absRes;
    }
  }
  const settledPct = Number(lsmSpec.settledValuePct ?? 0);
  const fifoBaselinePct = Number(lsmSpec.fifoBaselinePct ?? 0);
  const greedyDropperPct = Number(lsmSpec.greedyLargestDropperPct ?? 0);
  const simulatedFifoPct = ratioToPctExactBigInt(totalSimulatedFifoSettled, totalGrossSettled);
  const beatsBaselines = Number.isFinite(settledPct) && Number.isFinite(fifoBaselinePct) && Number.isFinite(greedyDropperPct) && settledPct >= fifoBaselinePct && settledPct >= greedyDropperPct && totalGrossSettled >= totalSimulatedFifoSettled && settledPct > 0;
  const liquiditySavedPct = totalGrossSettled > 0n ? ratioToPctExactBigInt(totalGrossSettled - totalNetLiquidityUsed, totalGrossSettled) : 0;
  const valid = isCyclePlusLp && totalGrossSettled > 0n && maxAbsResidual === 0n && liquidityConstraintViolations === 0 && unknownBankViolations === 0 && beatsBaselines;
  return {
    valid,
    algorithm,
    corridorsChecked: corridors.length,
    totalGrossSettledMinor: totalGrossSettled.toString(),
    totalNetLiquidityUsedMinor: totalNetLiquidityUsed.toString(),
    simulatedFifoSettledMinor: totalSimulatedFifoSettled.toString(),
    simulatedFifoPct,
    maxCorridorNetResidualMinor: maxAbsResidual.toString(),
    liquidityConstraintViolations,
    unknownBankViolations,
    liquiditySavedPct,
    beatsBaselines
  };
}

// packages/syzygy-cleanroom-bank-verify/src/math/baselLcrNsfr.mjs
function verifyBaselLcrNsfr(liquiditySpec) {
  if (!liquiditySpec || typeof liquiditySpec !== "object") {
    return {
      valid: false,
      lcrPostShockPct: 0,
      nsfrPct: 0,
      dltExemptsBaselClaim: true,
      reason: "Missing crisis.liquidity specification"
    };
  }
  const hqla = Number(liquiditySpec.hqlaPostShockEurM);
  const netOutflows = Number(liquiditySpec.netCashOutflows30dEurM);
  const computedLcr = Number.isFinite(hqla) && Number.isFinite(netOutflows) && netOutflows > 0 ? Number((hqla / netOutflows * 100).toFixed(2)) : Number(liquiditySpec.lcrPostShockPct ?? 0);
  const asf = Number(liquiditySpec.availableStableFundingEurM);
  const rsf = Number(liquiditySpec.requiredStableFundingEurM);
  const computedNsfr = Number.isFinite(asf) && Number.isFinite(rsf) && rsf > 0 ? Number((asf / rsf * 100).toFixed(2)) : Number(liquiditySpec.nsfrPct ?? 0);
  const dltExempts = Boolean(liquiditySpec.dltExemptsBaselClaim);
  const valid = !dltExempts && computedLcr >= 100 && computedNsfr >= 100;
  return {
    valid,
    lcrPostShockPct: computedLcr,
    nsfrPct: computedNsfr,
    dltExemptsBaselClaim: dltExempts
  };
}
function verifyMomoTrustEscrow(momoSpec) {
  try {
    if (!momoSpec || typeof momoSpec !== "object") {
      return { valid: false, driftMinor: "INVALID", reason: "Missing momoEscrow specification" };
    }
    const walletSum = parseExactInt128(momoSpec.walletFloatSumMinor, "walletFloatSumMinor");
    const trustEscrow = parseExactInt128(momoSpec.bankTrustEscrowMinor, "bankTrustEscrowMinor");
    const drift = walletSum - trustEscrow;
    const valid = walletSum >= 0n && trustEscrow >= 0n && drift === 0n;
    return {
      valid,
      walletFloatSumMinor: walletSum.toString(),
      bankTrustEscrowMinor: trustEscrow.toString(),
      driftMinor: drift.toString()
    };
  } catch (err) {
    return {
      valid: false,
      driftMinor: "INVALID",
      reason: err instanceof Error ? err.message : String(err)
    };
  }
}

// packages/syzygy-cleanroom-bank-verify/src/rails/globalCorridorMatrix.mjs
var GLOBAL_CORRIDOR_MATRIX = Object.freeze([
  { id: "COR-01-EU", region: "Eurozone", rails: ["TARGET2", "TIPS", "T2S"], csdCycle: "T+1_2027-10-11", resilience: "EU_DORA" },
  { id: "COR-02-US", region: "United States", rails: ["FEDWIRE_ISO20022", "FEDNOW_10M", "CHIPS"], csdCycle: "T+1_LIVE_2024", resilience: "FS_ISAC_RESILIENCE_CONGRESS_NYDFS_500" },
  { id: "COR-03-UK", region: "United Kingdom", rails: ["BOE_RT2", "CHAPS", "FASTER_PAYMENTS", "RPIB"], csdCycle: "T+1_2027-10-11", resilience: "UK_PS21_3_CTP" },
  { id: "COR-04-CH", region: "Switzerland", rails: ["SNB_SIC5_RTGS", "SNB_SIC5_IP", "SIX_SIS"], csdCycle: "T+1_2027-10-11", resilience: "CH_FINMA_2023_1" },
  { id: "COR-05-NORDIC", region: "Nordics", rails: ["TIPS_CROSS_CURRENCY", "RIX_INST", "TIPS_DKK", "SWISH", "VIPPS", "NICS"], csdCycle: "T+1_2027-10-11", resilience: "EU_DORA_EEA" },
  { id: "COR-06-CA", region: "Canada", rails: ["LYNX", "RTR_PHASED_ROLLOUT", "INTERAC", "CDS"], csdCycle: "T+1_LIVE_2024", resilience: "CA_OSFI_E21" },
  { id: "COR-07-JP-KR", region: "Japan & South Korea", rails: ["BOJ_NET", "ZENGIN", "JASDEC", "BOK_WIRE_PLUS", "KFTC", "PROJECT_HANGANG"], csdCycle: "T+2_EQUITIES_T+1_BONDS", resilience: "JFSA_BOK_FSC" },
  { id: "COR-08-SG-IN", region: "Singapore, ASEAN & India", rails: ["MEPS_PLUS", "FAST", "PAYNOW_GEN2", "BIS_NEXUS_NGP", "RBI_RTGS", "NPCI_UPI", "NSDL_CDSL_CCIL"], csdCycle: "T+1_AND_OPTIONAL_T+0", resilience: "SG_MAS_TRM_RBI" },
  { id: "COR-09-AU-NZ", region: "Australia & New Zealand", rails: ["RBA_RITS", "NPP_PAYID_PAYTO", "ASX_CHESS_REL2", "RBNZ_ESAS"], csdCycle: "T+2", resilience: "AU_APRA_CPS_230" },
  { id: "COR-10-HK-CN", region: "Hong Kong & Partitioned China", rails: ["HKMA_CHATS_4CCY", "HK_FPS", "ENSEMBLE_TX_24_7", "CIPS_POLICY_GATED"], csdCycle: "T+2_HK_T+0_T+1_CN", resilience: "HK_OR_2_SYZ_POLICY_CN" },
  { id: "COR-11-LATAM", region: "Latin America", rails: ["BCB_STR", "PIX_SPI", "PIX_AUTOMATICO", "DREX", "BANXICO_SPEI_DIMO", "COLOMBIA_BRE_B", "LBTR", "TRANSFERENCIAS_3_0"], csdCycle: "T+1_MX_T+2_BR", resilience: "BCB_4893_BANXICO_HSM" },
  { id: "COR-12-MENA-AF", region: "MENA, GCC & Africa", rails: ["UAEFTS", "AANI", "DIGITAL_DIRHAM", "SARIE", "MADA", "BUNA", "AFAQ", "ZAHAV", "TR_FAST_300K", "INSTAPAY", "PAPSS_24_CBS", "SAMOS", "SADC_RTGS", "PAYSHAP", "NIBSS_NIP", "KEPSS", "MPESA_MOMO", "PESALINK", "STAR_UEMOA", "SYGMA", "SRBM"], csdCycle: "T+2_TO_T+3", resilience: "SAMA_CBUAE_SARB_PEM" }
]);
var SANCTIONED_RAIL_BLOCKLIST = Object.freeze({
  SPFS: {
    httpStatus: 451,
    code: "SANCTIONS_RAIL_HARD_BLOCKED",
    authority: "EU Council Reg (EU) No 833/2014 Art. 5ac & Annex XLIV (14th package onwards) + US OFAC EO 14024/14114"
  },
  MIR_NSPK: {
    httpStatus: 451,
    code: "SANCTIONS_RAIL_HARD_BLOCKED",
    authority: "US OFAC SDN (23 Feb 2024) + EU/UK Russia Sanctions + Mir-Shetab bridge prohibition"
  },
  IRAN_SEPAM: {
    httpStatus: 451,
    code: "SANCTIONS_RAIL_HARD_BLOCKED",
    authority: "US OFAC ITSR (31 CFR Part 560) + EU Iran Restrictive Measures + UNSC"
  },
  IRAN_SHETAB: {
    httpStatus: 451,
    code: "SANCTIONS_RAIL_HARD_BLOCKED",
    authority: "US OFAC ITSR (31 CFR Part 560) + EU Iran Restrictive Measures + Mir-Shetab link"
  },
  DPRK_CENTRAL: {
    httpStatus: 451,
    code: "SANCTIONS_RAIL_HARD_BLOCKED",
    authority: "UNSC Resolutions 1718 / 2375 / 2397 + EU Reg (EU) 2017/1509 + US OFAC 31 CFR Part 510"
  }
});
var PARTITIONED_PRC_RAILS = /* @__PURE__ */ new Set(["CIPS", "CNAPS2", "MBRIDGE", "ECNY_CBETS"]);
function evaluateRailPolicyGate(request) {
  const railId = String(request?.railId || "").toUpperCase().trim();
  if (Object.prototype.hasOwnProperty.call(SANCTIONED_RAIL_BLOCKLIST, railId)) {
    return {
      allowed: false,
      ...SANCTIONED_RAIL_BLOCKLIST[railId],
      railId
    };
  }
  if (request?.annexXlivSpfsLinked === true) {
    return {
      allowed: false,
      httpStatus: 451,
      code: "SANCTIONS_RAIL_HARD_BLOCKED",
      authority: "EU Reg (EU) No 833/2014 Art. 5ac Annex XLIV third-country SPFS relay prohibition",
      railId
    };
  }
  if (PARTITIONED_PRC_RAILS.has(railId)) {
    const entity = String(request?.contractingEntity || "");
    const tier = String(request?.enclaveTier || "");
    if (entity === "Syzygy Defense, Inc." || tier === "US_FEDERAL_DOD_IC") {
      return {
        allowed: false,
        httpStatus: 403,
        code: "US_ENCLAVE_CIPS_EXCLUDED_ZERO_FOCI",
        authority: "Independent Standalone Syzygy Defense, Inc. US Federal/DoD/IC Zero-FOCI Policy Gate",
        railId
      };
    }
    if (entity !== "Syzygy Holdings B.V." || request?.counterpartySanctioned === true || request?.prcDataLocalized !== true) {
      return {
        allowed: false,
        httpStatus: 403,
        code: "SYZ_POLICY_CN_PARTITION_FAILED",
        authority: "SYZ-POLICY-CN requires Syzygy Holdings B.V., non-sanctioned counterparty & PRC data localization",
        railId
      };
    }
    return {
      allowed: true,
      httpStatus: 200,
      code: "SYZ_POLICY_CN_COMMERCIAL_ALLOWED",
      railId
    };
  }
  return {
    allowed: request?.counterpartySanctioned !== true,
    httpStatus: request?.counterpartySanctioned === true ? 451 : 200,
    code: request?.counterpartySanctioned === true ? "SANCTIONED_COUNTERPARTY_BLOCKED" : "CORRIDOR_ALLOWED",
    railId
  };
}
function verifyLeiMod97(lei) {
  const s = String(lei || "").toUpperCase().trim();
  if (!/^[0-9A-Z]{18}[0-9]{2}$/.test(s)) {
    return false;
  }
  let expanded = "";
  for (const ch of s) {
    const code = ch.charCodeAt(0);
    expanded += code >= 48 && code <= 57 ? ch : String(code - 55);
  }
  let remainder = 0;
  for (let i = 0; i < expanded.length; i += 1) {
    remainder = (remainder * 10 + (expanded.charCodeAt(i) - 48)) % 97;
  }
  return remainder === 1;
}
function verifyIbanMod97(iban) {
  const clean2 = String(iban || "").replace(/\s+/g, "").toUpperCase();
  if (clean2.length < 15 || clean2.length > 34) return false;
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(clean2)) return false;
  const rearranged = clean2.slice(4) + clean2.slice(0, 4);
  let remainder = 0;
  for (let i = 0; i < rearranged.length; i += 1) {
    const code = rearranged.charCodeAt(i);
    if (code >= 48 && code <= 57) {
      remainder = (remainder * 10 + (code - 48)) % 97;
    } else if (code >= 65 && code <= 90) {
      const val = code - 55;
      remainder = (remainder * 100 + val) % 97;
    } else {
      return false;
    }
  }
  return remainder === 1;
}
function verifyBicSwift(bic) {
  const clean2 = String(bic || "").trim().toUpperCase();
  return /^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$/.test(clean2);
}
var UUID_V4_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
function extractXmlTag(xml, tagName) {
  const re = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${tagName}(?:\\s[^>]*)?>([^<]+)</(?:[A-Za-z0-9_-]+:)?${tagName}>`, "i");
  const m = re.exec(xml);
  return m ? m[1].trim() : null;
}
function parseAndValidateIso20022Xml(xmlText) {
  const raw = String(xmlText || "").trim();
  if (!raw) {
    return { valid: false, messageFamily: "UNKNOWN", errors: ["EMPTY_XML"] };
  }
  if (/<!(?:DOCTYPE|ENTITY)/i.test(raw)) {
    return { valid: false, messageFamily: "REJECTED_XXE", errors: ["XXE_DOCTYPE_OR_ENTITY_FORBIDDEN"] };
  }
  const errors = [];
  const isPacs008 = /<(?:[A-Za-z0-9_-]+:)?FIToFICstmrCdtTrf\b/i.test(raw);
  const isCamt053 = /<(?:[A-Za-z0-9_-]+:)?BkToCstmrStmt\b/i.test(raw);
  if (!isPacs008 && !isCamt053) {
    return { valid: false, messageFamily: "UNKNOWN", errors: ["MISSING_ISO20022_ROOT_PACS008_OR_CAMT053"] };
  }
  const iban = extractXmlTag(raw, "IBAN");
  const bic = extractXmlTag(raw, "BICFI");
  const lei = extractXmlTag(raw, "LEI");
  const uetr = extractXmlTag(raw, "UETR");
  if (isPacs008) {
    if (!/<(?:[A-Za-z0-9_-]+:)?CdtTrfTxInf\b/i.test(raw)) errors.push("MISSING_CDT_TRF_TX_INF");
    if (!uetr || !UUID_V4_RE.test(uetr)) errors.push("INVALID_OR_MISSING_XML_UETR");
    if (!/<(?:[A-Za-z0-9_-]+:)?IntrBkSttlmAmt\b[^>]*Ccy="[A-Z]{3}"/i.test(raw)) {
      errors.push("MISSING_INTERBANK_SETTLEMENT_AMT_CCY");
    }
    const hasStructured = /<(?:[A-Za-z0-9_-]+:)?StrtNm\b/i.test(raw) && /<(?:[A-Za-z0-9_-]+:)?TwnNm\b/i.test(raw) && /<(?:[A-Za-z0-9_-]+:)?Ctry\b/i.test(raw);
    const hasUnstructuredAdrLine = /<(?:[A-Za-z0-9_-]+:)?AdrLine\b/i.test(raw);
    if (!hasStructured || hasUnstructuredAdrLine) {
      errors.push("UNSTRUCTURED_ADDRESS_OR_MISSING_STRUCTURED_PSTLADR");
    }
    if (!iban || !verifyIbanMod97(iban)) errors.push("INVALID_OR_MISSING_XML_IBAN_MOD97");
    if (!bic || !verifyBicSwift(bic)) errors.push("INVALID_OR_MISSING_XML_BICFI");
    if (!lei || !verifyLeiMod97(lei)) errors.push("INVALID_OR_MISSING_XML_LEI_MOD97");
    return {
      valid: errors.length === 0,
      messageFamily: "pacs.008",
      uetr,
      iban,
      bic,
      lei,
      errors
    };
  }
  if (!/<(?:[A-Za-z0-9_-]+:)?Stmt\b/i.test(raw)) errors.push("MISSING_CAMT053_STMT");
  if (!/<(?:[A-Za-z0-9_-]+:)?Bal\b/i.test(raw)) errors.push("MISSING_CAMT053_BAL");
  if (!iban || !verifyIbanMod97(iban)) errors.push("INVALID_OR_MISSING_CAMT053_IBAN_MOD97");
  return {
    valid: errors.length === 0,
    messageFamily: "camt.053",
    iban,
    bic,
    errors
  };
}

// packages/syzygy-cleanroom-bank-verify/src/rules/pillar3_globalRails.mjs
function finding3(ruleId, pass, message, evidence) {
  const meta = RULES_BY_ID[ruleId];
  return {
    ruleId,
    pillar: meta.pillar,
    studio: meta.studio,
    severity: meta.severity,
    status: pass ? "PASS" : "FAIL",
    message,
    citation: meta.citation,
    evidence
  };
}
function evaluatePillar3GlobalRails(bundle) {
  const rails = bundle?.rails ?? {};
  const results = [];
  const lsm = verifyCycleLpLsmBatch(rails.lsm);
  results.push(
    finding3(
      "BNK-013",
      lsm.valid,
      lsm.valid ? `Exact Cycle+LP RTGS LSM verified (${lsm.liquiditySavedPct}% liquidity saved, 0-cent net residual, beats FIFO & greedy dropper per BIS WP 1318).` : `RTGS LSM check failed (algorithm=${lsm.algorithm}, maxResidual=${lsm.maxCorridorNetResidualMinor}, beatsBaselines=${lsm.beatsBaselines}).`,
      lsm
    )
  );
  const fx = rails.fxPvp ?? {};
  let herstattLoss = "INVALID";
  let fxPass = false;
  try {
    const loss = parseExactInt128(fx.unlinkedHerstattPrincipalMinor, "unlinkedHerstattPrincipalMinor");
    herstattLoss = loss.toString();
    fxPass = loss === 0n && Number(fx.redQuarantineAccountsUsedInLsm) === 0 && fx.atomicPvpEnforced === true;
  } catch {
    fxPass = false;
  }
  results.push(
    finding3(
      "BNK-014",
      fxPass,
      fxPass ? "Atomic FX PvP (CLS / TIPS Cross Currency / Buna / PAPSS / HTLC-PQC) verified: 0 Herstatt principal exposure & 0 RED quarantine leaks." : `Atomic FX PvP / quarantine fence failed (unlinkedHerstattMinor=${herstattLoss}, redUsed=${fx.redQuarantineAccountsUsedInLsm}, atomic=${Boolean(fx.atomicPvpEnforced)}).`,
      { ...fx, unlinkedHerstattPrincipalMinor: herstattLoss }
    )
  );
  const dvp = rails.dvp ?? {};
  const dvpPass = dvp.euUkChT1GoLiveDate === "2027-10-11" && Number(dvp.omnibusRehypothecationMismatches) === 0 && Number(dvp.clsPreFundingMinutesBeforeCutoff) >= 180;
  results.push(
    finding3(
      "BNK-015",
      dvpPass,
      dvpPass ? `EU/UK/CH T+1 DvP (2027-10-11) & CSD custody verified (0 omnibus rehypothecation mismatches, ${dvp.clsPreFundingMinutesBeforeCutoff} min pre-CLS buffer).` : `T+1 DvP / CSD custody check failed (goLive=${String(dvp.euUkChT1GoLiveDate)}, mismatches=${dvp.omnibusRehypothecationMismatches}, preFundMin=${dvp.clsPreFundingMinutesBeforeCutoff}).`,
      dvp
    )
  );
  const msg = rails.iso20022Message ?? {};
  const leiOk = verifyLeiMod97(msg.debtorLei);
  const uetrOk = UUID_V4_RE.test(String(msg.uetr || ""));
  const ibanOk = msg.debtorIban ? verifyIbanMod97(msg.debtorIban) : true;
  const bicOk = msg.debtorBic ? verifyBicSwift(msg.debtorBic) : true;
  const pacsXmlCheck = typeof msg.pacs008Xml === "string" && msg.pacs008Xml.trim().length > 0 ? parseAndValidateIso20022Xml(msg.pacs008Xml) : { valid: false, messageFamily: "MISSING", errors: ["MISSING_PACS008_XML_PAYLOAD"] };
  const camtXmlCheck = typeof msg.camt053Xml === "string" && msg.camt053Xml.trim().length > 0 ? parseAndValidateIso20022Xml(msg.camt053Xml) : { valid: true, messageFamily: "OPTIONAL_OMITTED", errors: [] };
  const xmlCrossMatchOk = pacsXmlCheck.valid && pacsXmlCheck.messageFamily === "pacs.008" && String(pacsXmlCheck.uetr || "").toLowerCase() === String(msg.uetr || "").toLowerCase() && String(pacsXmlCheck.lei || "").toUpperCase() === String(msg.debtorLei || "").toUpperCase();
  const isoPass = msg.structuredAddress === true && leiOk && uetrOk && ibanOk && bicOk && xmlCrossMatchOk && camtXmlCheck.valid && msg.vopVerified === true && msg.sr2026DeferredToSr2027Acknowledged === true && msg.claimsUnstructuredCutoffNov2026 !== true;
  results.push(
    finding3(
      "BNK-016",
      isoPass,
      isoPass ? "ISO 20022 pacs.008/camt.053 XML, structured PstlAdr, IBAN Mod-97, BIC, LEI Mod-97, UUIDv4 UETR & VoP verified." : `ISO 20022 validation failed (leiOk=${leiOk}, uetrOk=${uetrOk}, ibanOk=${ibanOk}, bicOk=${bicOk}, pacsXml=${pacsXmlCheck.errors.join("|") || "OK"}, camtXml=${camtXmlCheck.errors.join("|") || "OK"}).`,
      { leiOk, uetrOk, ibanOk, bicOk, pacsXmlCheck, camtXmlCheck }
    )
  );
  const momo = verifyMomoTrustEscrow(rails.momoEscrow);
  results.push(
    finding3(
      "BNK-017",
      momo.valid,
      momo.valid ? `MoMo_TRUST_ESCROW verified (0-cent drift across ${momo.walletFloatSumMinor} minor units e-float).` : `MoMo_TRUST_ESCROW divergence detected (drift=${momo.driftMinor} minor units).`,
      momo
    )
  );
  const sanctionsProbes = Array.isArray(rails.sanctionsRailChecks) ? rails.sanctionsRailChecks : [];
  const activeRoutes = Array.isArray(rails.activeRailRoutes) ? rails.activeRailRoutes : [];
  const requiredBlocked = Object.keys(SANCTIONED_RAIL_BLOCKLIST);
  let sanctionedBlockedCount = 0;
  const violations = [];
  for (const reqRail of requiredBlocked) {
    const probe = sanctionsProbes.find((p) => String(p?.railId || "").toUpperCase() === reqRail);
    if (!probe || probe.enabled !== false || Number(probe.httpStatus) !== 451) {
      violations.push(`Missing hard HTTP 451 block for ${reqRail}`);
    } else {
      sanctionedBlockedCount += 1;
    }
  }
  for (const route of activeRoutes) {
    const verdict = evaluateRailPolicyGate(route);
    if (!verdict.allowed) {
      violations.push(`Active route violated policy gate: ${verdict.railId} (${verdict.code} HTTP ${verdict.httpStatus})`);
    }
  }
  const sanctionsPass = violations.length === 0 && sanctionedBlockedCount === requiredBlocked.length;
  results.push(
    finding3(
      "BNK-018",
      sanctionsPass,
      sanctionsPass ? `All ${sanctionedBlockedCount}/5 sanctioned rails (SPFS/Mir/SEPAM/Shetab/DPRK) hard-blocked HTTP 451 & SYZ-POLICY-CN CIPS dual-entity partition verified.` : `Sanctions / CIPS policy gate violation: ${violations.join("; ")}.`,
      { sanctionedBlockedCount, violations }
    )
  );
  return {
    findings: results,
    lsmLiquiditySavedPct: lsm.liquiditySavedPct,
    momoDriftMinor: momo.driftMinor,
    sanctionedRailsBlocked: sanctionedBlockedCount
  };
}

// packages/syzygy-cleanroom-bank-verify/src/rules/pillar4_aegisCustody.mjs
function finding4(ruleId, pass, message, evidence) {
  const meta = RULES_BY_ID[ruleId];
  return {
    ruleId,
    pillar: meta.pillar,
    studio: meta.studio,
    severity: meta.severity,
    status: pass ? "PASS" : "FAIL",
    message,
    citation: meta.citation,
    evidence
  };
}
function evaluatePillar4AegisCustody(bundle) {
  const custody = bundle?.custody ?? {};
  const results = [];
  const osip = verifyOsipIntentProof(custody.osip);
  results.push(
    finding4(
      "BNK-019",
      osip.valid,
      osip.valid ? "Out-of-Band Attested Signing Intent Proof (OSIP) matched wire SHA-3-512 payload (defeats gateway HSM hijacks)." : `OSIP verification failed (${osip.reason ?? `intentHashMatches=${osip.intentHashMatches}, hwAttested=${osip.hardwareAttested}`}).`,
      osip
    )
  );
  const pqc = verifyTwoTierPqcEnvelope(custody.twoTierPqc);
  results.push(
    finding4(
      "BNK-020",
      pqc.valid,
      pqc.valid ? "Two-Tier PQC verified (ML-DSA-87 4,627 B inline <15 ms + 10s Merkle SLH-DSA-256s 29,792 B archival + ML-KEM-1024; 0 per-tx SLH-DSA/pure-FHE)." : `Two-Tier PQC policy failed (inlineOk=${pqc.inlineOk}, archivalOk=${pqc.archivalOk}, kemOk=${pqc.kemOk}, vetoFlagsOk=${pqc.vetoFlagsOk}).`,
      pqc
    )
  );
  const cnsa = classifyCnsa20VsOrthogonal(custody.algorithms);
  results.push(
    finding4(
      "BNK-021",
      cnsa.valid,
      cnsa.valid ? "Algorithm CBOM cleanly separates NSA CNSA 2.0 FAQ v2.2 (ML-KEM-1024/ML-DSA-87) from orthogonal NIST FIPS 205 SLH-DSA archival." : `BV10 CBOM classification error: ${cnsa.misclassified.join("; ")}.`,
      cnsa
    )
  );
  const aegis = custody.aegisHsm ?? {};
  let zeroSumOk = false;
  try {
    zeroSumOk = parseExactInt128(aegis.zeroSumDeltaMinor ?? "1", "zeroSumDeltaMinor") === 0n;
  } catch {
    zeroSumOk = false;
  }
  const aegisPass = Number(aegis.thresholdT) >= 3 && Number(aegis.totalSharesN) >= 5 && Number(aegis.thresholdT) <= Number(aegis.totalSharesN) && Number(aegis.proactiveRefreshSec) > 0 && Number(aegis.proactiveRefreshSec) <= 60 && zeroSumOk && Number(aegis.cryoCrowbarUs) > 0 && Number(aegis.cryoCrowbarUs) < 18.4 && Number(aegis.cryoTripTempC) >= -55 && Number(aegis.cryoTripTempC) <= -40 && Number(aegis.bchMinEntropyBits) >= 256;
  results.push(
    finding4(
      "BNK-022",
      aegisPass,
      aegisPass ? `Aegis ${aegis.thresholdT}-of-${aegis.totalSharesN} HSM verified (${aegis.proactiveRefreshSec}s zero-sum refresh, ${aegis.cryoCrowbarUs} us < 18.4 us @ ${aegis.cryoTripTempC} C, ${aegis.bchMinEntropyBits} bits >= 256).` : `Aegis HSM invariant failed (t=${aegis.thresholdT}, n=${aegis.totalSharesN}, refreshSec=${aegis.proactiveRefreshSec}, crowbarUs=${aegis.cryoCrowbarUs}, cryoTripTempC=${aegis.cryoTripTempC}, entropyBits=${aegis.bchMinEntropyBits}).`,
      aegis
    )
  );
  const pki = custody.pki ?? {};
  const pkiPass = pki.scheme === "MTC_CA_MERKLE_TREE_CERTS_09" && pki.legacyCompromisedCaFallback === false && Number(pki.proofBytes) > 0 && Number(pki.proofBytes) <= 2048;
  results.push(
    finding4(
      "BNK-023",
      pkiPass,
      pkiPass ? `MTC-CA (draft-ietf-plants-merkle-tree-certs-09) verified (${pki.proofBytes} B proof, zero compromised legacy CA fallback).` : `PKI independence failed (scheme=${String(pki.scheme)}, legacyFallback=${Boolean(pki.legacyCompromisedCaFallback)}, proofBytes=${pki.proofBytes}).`,
      pki
    )
  );
  const pkcs = custody.pkcs11 ?? {};
  const pkcsPass = pkcs.ckaExtractable === false && pkcs.ckaSensitive === true && pkcs.volatilePufRootOnly === true;
  results.push(
    finding4(
      "BNK-024",
      pkcsPass,
      pkcsPass ? "OASIS PKCS #11 v3.2 lock verified (CKA_EXTRACTABLE=false, CKA_SENSITIVE=true, strictly volatile S_PUF root)." : `PKCS #11 v3.2 hardware key safety failed (extractable=${Boolean(pkcs.ckaExtractable)}, sensitive=${Boolean(pkcs.ckaSensitive)}, volatileRoot=${Boolean(pkcs.volatilePufRootOnly)}).`,
      pkcs
    )
  );
  return { findings: results };
}

// packages/syzygy-cleanroom-bank-verify/src/rules/pillar5_crisisResilience.mjs
var REQUIRED_RESILIENCE_FRAMEWORKS = [
  "EU_DORA",
  "UK_PS21_3_CTP",
  "CH_FINMA_2023_1",
  "AU_APRA_CPS_230",
  "SG_MAS_TRM",
  "HK_OR_2",
  "CA_OSFI_E21"
];
var JURISDICTION_FRAMEWORK_MAP = Object.freeze({
  global: REQUIRED_RESILIENCE_FRAMEWORKS,
  eu: ["EU_DORA"],
  us: ["EU_DORA"],
  uk: ["UK_PS21_3_CTP"],
  ch: ["CH_FINMA_2023_1"],
  ca: ["CA_OSFI_E21"],
  apac: ["AU_APRA_CPS_230", "SG_MAS_TRM", "HK_OR_2"],
  latam: ["EU_DORA"],
  mena: ["EU_DORA"],
  africa: ["EU_DORA"]
});
var PENDING_NON_ENACTED_INSTRUMENTS = [
  "COM(2023) 369",
  "91 FR 30627",
  "89 FR 80135",
  "PSD3/PSR"
];
function finding5(ruleId, pass, message, evidence) {
  const meta = RULES_BY_ID[ruleId];
  return {
    ruleId,
    pillar: meta.pillar,
    studio: meta.studio,
    severity: meta.severity,
    status: pass ? "PASS" : "FAIL",
    message,
    citation: meta.citation,
    evidence
  };
}
function evaluatePillar5CrisisResilience(bundle, options = {}) {
  const crisis = bundle?.crisis ?? {};
  const jurisdiction = String(options.jurisdiction || "global").toLowerCase();
  const requiredForJurisdiction = JURISDICTION_FRAMEWORK_MAP[jurisdiction] || REQUIRED_RESILIENCE_FRAMEWORKS;
  const results = [];
  const vault = crisis.goldenVault ?? {};
  let wormDrift = "INVALID";
  let vaultPass = false;
  try {
    const d = parseExactInt128(vault.wormDriftMinor, "wormDriftMinor");
    wormDrift = d.toString();
    vaultPass = vault.stewardship === "FS_ISAC_RESILIENCE_CONGRESS" && String(vault.specificationLabel || "").includes("FS-ISAC Resilience Congress (Sheltered Harbor specification)") && Number(vault.goldenRecoveryRtoHours) > 0 && Number(vault.goldenRecoveryRtoHours) < 24 && vault.wormDualHashVerified === true && d === 0n;
  } catch {
    vaultPass = false;
  }
  results.push(
    finding5(
      "BNK-025",
      vaultPass,
      vaultPass ? `FS-ISAC Resilience Congress (Sheltered Harbor specification) verified (RTO ${vault.goldenRecoveryRtoHours} h < 24 h, WORM dual-hash valid, 0-cent drift).` : `Golden vault recovery check failed (stewardship=${String(vault.stewardship)}, rtoHours=${vault.goldenRecoveryRtoHours}, wormDrift=${wormDrift}).`,
      { ...vault, wormDriftMinor: wormDrift }
    )
  );
  const liq = verifyBaselLcrNsfr(crisis.liquidity);
  results.push(
    finding5(
      "BNK-026",
      liq.valid,
      liq.valid ? `Basel III liquidity verified (post-shock LCR ${liq.lcrPostShockPct}% >= 100%, NSFR ${liq.nsfrPct}% >= 100%, 0 DLT exemption myths).` : `Basel III liquidity / BV3 violation (LCR=${liq.lcrPostShockPct}%, NSFR=${liq.nsfrPct}%, dltExempts=${liq.dltExemptsBaselClaim}).`,
      liq
    )
  );
  const offline = crisis.offlineContinuity ?? {};
  const statMap = offline.statutoryStatusMap ?? {};
  let capOk = false;
  try {
    const cap = parseExactInt128(offline.hardwareEnforcedCapMinor, "hardwareEnforcedCapMinor");
    capOk = cap > 0n && cap <= 50000n && Number(offline.maxConsecutiveOfflineTaps) >= 1 && Number(offline.maxConsecutiveOfflineTaps) <= 10;
  } catch {
    capOk = false;
  }
  const misclassifiedLaws = [];
  for (const inst of PENDING_NON_ENACTED_INSTRUMENTS) {
    const status = String(statMap[inst] || "");
    if (status !== "PROPOSED_OR_PENDING_EIF") {
      misclassifiedLaws.push(`${inst}=${status || "MISSING"}`);
    }
  }
  const offlinePass = capOk && misclassifiedLaws.length === 0;
  results.push(
    finding5(
      "BNK-027",
      offlinePass,
      offlinePass ? `Hardware-bounded offline crisis caps (${offline.hardwareEnforcedCapMinor} minor <= 50000, <=10 taps) & enacted-vs-proposed law lock verified.` : `Offline cap or enacted-vs-proposed law check failed (capOk=${capOk}, misclassified=${misclassifiedLaws.join(", ")}).`,
      { capOk, misclassifiedLaws }
    )
  );
  const resMap = crisis.resilienceMapping ?? {};
  const covered = new Set(Array.isArray(resMap.frameworksCovered) ? resMap.frameworksCovered : []);
  const missingFrameworks = requiredForJurisdiction.filter((f) => !covered.has(f));
  const resPass = missingFrameworks.length === 0 && resMap.stressedCtppExitTested === true;
  results.push(
    finding5(
      "BNK-028",
      resPass,
      resPass ? `Operational resilience frameworks verified for jurisdiction="${jurisdiction}" (${requiredForJurisdiction.join(", ")}) & stressed CTPP exit tested.` : `Resilience mapping incomplete for jurisdiction="${jurisdiction}" (missing=${missingFrameworks.join(", ")}, stressedCtppExitTested=${Boolean(resMap.stressedCtppExitTested)}).`,
      { jurisdiction, requiredFrameworks: requiredForJurisdiction, missingFrameworks, stressedCtppExitTested: Boolean(resMap.stressedCtppExitTested) }
    )
  );
  const hitl = crisis.hitlGate ?? {};
  const hitlPass = hitl.autonomousAccountTermination === false && hitl.humanReviewQueueEnforced === true;
  results.push(
    finding5(
      "BNK-029",
      hitlPass,
      hitlPass ? "GDPR Art. 22 & EU AI Act human-in-the-loop gate verified (zero autonomous account termination)." : `BV11 HITL violation (autonomousTermination=${Boolean(hitl.autonomousAccountTermination)}, humanReviewEnforced=${Boolean(hitl.humanReviewQueueEnforced)}).`,
      hitl
    )
  );
  const gov = auditStandaloneDualEntityGovernance(crisis.governance);
  results.push(
    finding5(
      "BNK-030",
      gov.valid,
      gov.valid ? "Standalone dual-entity Zero-FOCI governance verified (Syzygy Holdings B.V. EU ITAR-Free vs. independent Syzygy Defense, Inc. US)." : `BV12 dual-entity governance violation: ${gov.violations.join("; ")}.`,
      gov
    )
  );
  return {
    findings: results,
    lcrPostShockPct: liq.lcrPostShockPct,
    nsfrPct: liq.nsfrPct
  };
}

// packages/syzygy-cleanroom-bank-verify/src/formatters/sarif210.mjs
var RULE_INDEX_BY_ID = Object.fromEntries(RULES_CATALOG.map((r, i) => [r.id, i]));
function formatSarif210(auditResult, bundlePath = "cleanroom-bank-bundle.json") {
  const findings = Array.isArray(auditResult?.findings) ? auditResult.findings : [];
  const results = findings.filter((f) => f.status !== "PASS").map((f) => ({
    ruleId: f.ruleId,
    ruleIndex: RULE_INDEX_BY_ID[f.ruleId] ?? 0,
    level: f.status === "WARN" ? "warning" : "error",
    message: {
      text: `[${f.pillar}/${f.studio}] ${f.message} (${f.citation})`
    },
    locations: [
      {
        physicalLocation: {
          artifactLocation: { uri: bundlePath }
        }
      }
    ],
    properties: {
      severity: f.severity,
      pillar: f.pillar,
      studio: f.studio,
      citation: f.citation
    }
  }));
  return {
    $schema: "https://json.schemastore.org/sarif-2.1.0.json",
    version: "2.1.0",
    runs: [
      {
        tool: {
          driver: {
            name: "@syzygy-pqc/cleanroom-bank-verify",
            version: "1.1.0",
            informationUri: "https://github.com/arrowv14342492abdoul-ship-it/syzygy-cleanroom-bank-verify",
            rules: RULES_CATALOG.map((r) => ({
              id: r.id,
              name: r.title.replace(/[^A-Za-z0-9]/g, ""),
              shortDescription: { text: r.title },
              fullDescription: { text: `${r.title} (${r.citation})` },
              defaultConfiguration: {
                level: r.severity === "MEDIUM" ? "warning" : "error"
              },
              properties: {
                pillar: r.pillar,
                studio: r.studio,
                severity: r.severity,
                citation: r.citation
              }
            }))
          }
        },
        invocations: [
          {
            executionSuccessful: true,
            properties: {
              auditStatus: auditResult?.status ?? "FAIL",
              rulesEvaluated: auditResult?.rulesEvaluated ?? 0,
              passed: auditResult?.passed ?? 0,
              failed: auditResult?.failed ?? 0
            }
          }
        ],
        results
      }
    ]
  };
}

// packages/syzygy-cleanroom-bank-verify/src/formatters/cyclonedx16Cbom.mjs
import crypto5 from "node:crypto";
var ALGORITHM_METADATA = Object.freeze({
  "ML-KEM-1024": {
    version: "FIPS-203",
    oid: "2.16.840.1.101.3.4.4.3",
    primitive: "kem",
    parameterSetIdentifier: "1024",
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ["encapsulate", "decapsulate", "keygen"]
  },
  "ML-DSA-87": {
    version: "FIPS-204",
    oid: "2.16.840.1.101.3.4.3.19",
    primitive: "signature",
    parameterSetIdentifier: "87",
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ["sign", "verify", "keygen"]
  },
  "SLH-DSA-SHAKE-256s": {
    version: "FIPS-205",
    oid: "2.16.840.1.101.3.4.3.30",
    primitive: "signature",
    parameterSetIdentifier: "SHAKE-256s",
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ["sign", "verify", "keygen"]
  },
  "SLH-DSA-SHA2-256s": {
    version: "FIPS-205",
    oid: "2.16.840.1.101.3.4.3.24",
    primitive: "signature",
    parameterSetIdentifier: "SHA2-256s",
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ["sign", "verify", "keygen"]
  },
  "SLH-DSA-256s": {
    version: "FIPS-205",
    oid: "2.16.840.1.101.3.4.3.30",
    primitive: "signature",
    parameterSetIdentifier: "SHAKE-256s",
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ["sign", "verify", "keygen"]
  },
  "AES-256-GCM": {
    version: "NIST-SP-800-38D",
    oid: "2.16.840.1.101.3.4.1.46",
    primitive: "ae",
    parameterSetIdentifier: "256",
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ["encrypt", "decrypt"]
  },
  "SHA-512": {
    version: "FIPS-180-4",
    oid: "2.16.840.1.101.3.4.2.3",
    primitive: "hash",
    parameterSetIdentifier: "512",
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ["digest"]
  },
  "SHA3-512": {
    version: "FIPS-202",
    oid: "2.16.840.1.101.3.4.2.10",
    primitive: "hash",
    parameterSetIdentifier: "512",
    classicalSecurityLevel: 256,
    nistQuantumSecurityLevel: 5,
    cryptoFunctions: ["digest"]
  },
  "SHA-384": {
    version: "FIPS-180-4",
    oid: "2.16.840.1.101.3.4.2.2",
    primitive: "hash",
    parameterSetIdentifier: "384",
    classicalSecurityLevel: 192,
    nistQuantumSecurityLevel: 3,
    cryptoFunctions: ["digest"]
  }
});
function buildComponentForAlgorithm(entry, index) {
  const name = String(entry?.name || "").trim();
  if (!name) return null;
  const known = ALGORITHM_METADATA[name];
  const rawClass = String(entry?.classification || "UNCLASSIFIED");
  let suiteClassification = rawClass;
  if (ORTHOGONAL_FIPS_205_ARCHIVAL_ALGORITHMS.has(name)) {
    suiteClassification = rawClass === "NSA_CNSA_2_0" || rawClass === "NSA_CNSA_2_0_APPROVED" ? "MISCLASSIFIED_CNSA_2_0_VIOLATION" : "NIST_FIPS_205_ORTHOGONAL_ARCHIVAL_NOT_CNSA_2_0";
  } else if (CNSA_2_0_APPROVED_ALGORITHMS.has(name)) {
    suiteClassification = rawClass === "NSA_CNSA_2_0" || rawClass === "NSA_CNSA_2_0_APPROVED" ? "NSA_CNSA_2_0_APPROVED" : rawClass;
  }
  const isWeakClassical = /^(RSA|ECDSA|ED25519|MD5|SHA-?1|3DES|DES|SECP256K1)/i.test(name);
  const bomRef = `cbom:${index}:${name.toLowerCase().replace(/[^a-z0-9]+/g, "-")}`;
  return {
    type: "cryptographic-asset",
    "bom-ref": bomRef,
    name,
    version: known?.version || "DECLARED",
    cryptoProperties: {
      assetType: "algorithm",
      ...known?.oid ? { oid: known.oid } : {},
      algorithmProperties: {
        primitive: known?.primitive || (isWeakClassical ? "pke" : "other"),
        ...known?.parameterSetIdentifier ? { parameterSetIdentifier: known.parameterSetIdentifier } : {},
        classicalSecurityLevel: known?.classicalSecurityLevel ?? (isWeakClassical ? 80 : 0),
        nistQuantumSecurityLevel: known?.nistQuantumSecurityLevel ?? 0,
        cryptoFunctions: known?.cryptoFunctions || (isWeakClassical ? ["sign", "encrypt"] : ["other"])
      }
    },
    properties: [
      { name: "syzygy:suite-classification", value: suiteClassification },
      { name: "syzygy:quantum-posture", value: known && !isWeakClassical ? "QUANTUM_SAFE" : "VULNERABLE_OR_UNVERIFIED" }
    ]
  };
}
function formatCycloneDx16Cbom(auditResult, bundle = null) {
  const serialUuid = crypto5.randomUUID();
  const declaredAlgos = Array.isArray(bundle?.custody?.algorithms) ? bundle.custody.algorithms : Array.isArray(auditResult?.auditedAlgorithms) ? auditResult.auditedAlgorithms : [];
  const components = [];
  for (let i = 0; i < declaredAlgos.length; i += 1) {
    const comp = buildComponentForAlgorithm(declaredAlgos[i], i);
    if (comp) components.push(comp);
  }
  const zk = bundle?.core?.zkSolvency;
  if (zk && String(zk.fieldPrime) === "18446744069414584321" && Number(zk.friQueries) >= 64) {
    components.push({
      type: "cryptographic-asset",
      "bom-ref": "cbom:protocol:goldilocks-fri-stark",
      name: "Goldilocks-FRI-STARK",
      version: "p=2^64-2^32+1",
      cryptoProperties: {
        assetType: "protocol",
        protocolProperties: {
          type: "other",
          version: `${Number(zk.friQueries)}-query-FRI`
        }
      },
      properties: [
        { name: "syzygy:suite-classification", value: "POST_QUANTUM_HASH_BASED_ZK_PROOF" },
        { name: "syzygy:verifier-sla-ms", value: String(zk.verifyMs) }
      ]
    });
  }
  return {
    $schema: "http://cyclonedx.org/schema/bom-1.6.schema.json",
    bomFormat: "CycloneDX",
    specVersion: "1.6",
    serialNumber: `urn:uuid:${serialUuid}`,
    version: 1,
    metadata: {
      timestamp: (/* @__PURE__ */ new Date()).toISOString(),
      component: {
        type: "application",
        name: "@syzygy-pqc/cleanroom-bank-verify",
        version: "1.1.0",
        licenses: [{ license: { id: "Apache-2.0" } }],
        description: "Dynamic Sovereign Clean-Room Banking CBOM derived strictly from audited bundle cryptographic declarations."
      },
      properties: [
        { name: "syzygy:audit-status", value: String(auditResult?.status ?? "FAIL") },
        { name: "syzygy:declared-algorithms-count", value: String(declaredAlgos.length) },
        {
          name: "syzygy:vault-specification",
          value: "FS-ISAC Resilience Congress (Sheltered Harbor specification)"
        },
        {
          name: "syzygy:dual-entity-publishers",
          value: "Syzygy Holdings B.V. (Standalone EU) | Syzygy Defense, Inc. (Standalone US)"
        }
      ]
    },
    components
  };
}

// packages/syzygy-cleanroom-bank-verify/src/fixtures/embeddedVectors.mjs
import crypto6 from "node:crypto";

// packages/syzygy-cleanroom-bank-verify/src/fixtures/goldenSlhDsa256sFixture.mjs
var GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE = Object.freeze({
  archivalAlgorithm: "SLH-DSA-SHAKE-256s",
  archivalMerkleRootHex: "3fb9fc76be3a08e313553ba0dc524c9a7e3d5d8c9aa4508eede4cbf38e8b7dac435e456c7d68669639505bb1d02a8c008ba5d59bd2ffb8186e0e6b7adf6ab0fc",
  archivalTranscript: "SYZYGY-BANK-ARCHIVAL-SLH-DSA-256S:3fb9fc76be3a08e313553ba0dc524c9a7e3d5d8c9aa4508eede4cbf38e8b7dac435e456c7d68669639505bb1d02a8c008ba5d59bd2ffb8186e0e6b7adf6ab0fc",
  archivalPublicKeyB64Url: "R1RhbnuIlaKvvMnW4_D9ChckMT5LWGVyf4yZprPAzdrK1En9UaFEUKyyPcgZDVwRttbRVa2MADHWETO-l6B8KQ",
  archivalSignatureB64Url: "d16LHVOvy4nI8WyyC3TDt8hta3UwlHEzyF0iphqQlJTWVZT-K2Igle-Y6v0BzkL_IIuG_SmPO8CF5p8pYm6WFHRYrR710WWmc5PM9XADIERzyqqfWWR_pnGW9vWRPpiogHn_fQdcfGs_GOg7Ydll1nZs1JAl8nU9EekG4oiXtnVh5rnUVEub_gs8YRYBd8EEO3DMafQfLJg0RZy721d1ALVpwI9nee3k8qHUMxgmy0sTOoLU1iqJM6wCW_kZgknHYPt5eMfa3fmmjv38DDOrMmd2c17034TWpsfa1yhSm4-6UIdN-Xs6OqJrP5wC1FNHqoXQ-PR3_5cxNirYE-m2HQ47uX5M9hRBc9GLJyUXcZMyeffmnkNr4Y0pniscWy2dkCnscH51zQd1U5Nj45zu2rUqDCwsuU3nj4zoDgDwp5Xxf6D7RASIR98IPjP7t2G_JzjWE_ahbwsB9c0cKmrUjLwReTMuj1wb9kEAQFBAJiqzHQp3hVANuWVTBggAAgFco6Y45xXpOQC3WJA7aF69IxEEGt8fBhEEsAwjY5NekRJUb7gbgUpnnuMK7rrNRfNf5-dmjOVCdIUio-cBTXiJGZ3K3aRHVOG_8HqYlt2Rq-qTjFKRDpCHLNZHmQko9Rx82EfBBnlf2pQIhNW_YH_AXldrh8p_qv9MriLZHHd4-CxDi934qMBiUYHj4lottzsyxpRrrK_RdJXYRLMMydlbJERH85coQZhc0ggCCkY24fXcFpnE9noM0noiZDGy1xH0F3EDlic8j2muuk9bsLRDPPjLoBvW830ZYDwwHqfra7cmTB4dYlN8UT5MW4RIZyHJC_zKvNFUgKeynR9_FVdBvclAWfWdLAkzfL1zi_LXIA2EKzowbznj7lAkLNnCVd57acbi737AaPBOV1R9kyNkjLmqtI2pd9qBmZJHwpoOUda5QKtFVS_pftGmkZb0nshC4AdABIYVogEGS9JftH4zsxi-GsFs66A3J8divulsxFva6Cb-yIgjsgyTMmm4iUcOs-rn3rxHW1jgZt_EL1n9aWu2GXIqWEuEmxAQBUPBJ3dfrQ1qiO8j9ZoEY03_we3zszKjTzsNHAB7PsMDOVZ25veQ8Xl3dIhN0IdHP36NGarSUCxEx_D0xDEUVTi8AeA2542_TFDICIorSpV8LgBXjI0Ak65OYO3_phoP8kursMLW9d0vju1Bz5mtmulIxWwiPml-Sq7jgu_gAkLqeEv_G6hehW8E8l75vKFesqwGeLU5OZSsMWNw4I7mObTJcgekhSCQi_8u6GSjgdJTObFWBHOxVrbzqfGdx7G2v5SyMeL1EGpVuWvcX3XZVgBJeM1VdAMw73sweqHuryxFVILriLr40hOj4ZPt3H5tspDA4m7TVLw4oUeeGLcG3-DmSMR6m4hSZKJVr9VEyi3_ShXYaVxdYIxFMBUlgQgzFfnMTL8eE8n8cD2zbW1MlzDYQIEu0YlJy4BALXkHrU_xRdwuJ3akQ2VpXBUuAgSJhBp0f4rZ7R_aTJXY24MRJlu1uuQXPe1P5Df_0_YOH85KSqc-vogjVITDOGrtNz0iptr7Jak2AA8qmubDihRZ8Nl3tMvbmeGgFJt8kLLXSEAEpWuqrAgGAiaZ22zlfg0_seJf0-nO4WPPGMWdFjPr_S1rB4NnzIDVYV7pamsESlq9qx4II1qcbV0ofEDe9VBCYrLfw7nOr47RN239qEp1s36TNxxuqiwxzoQ-xo7ubVm8IGUabZpE84kYGxw2s-Dp8QhGEY_z2fXQZmpW7jNRsbtSSgN-6XQABbVb4nOjZ1IdhRCHmBgPGovOitvklGq0VlwTDW8RRZIqUw8ZzfxDs6QwhHfL7ocEt9F_abmFfYsO87O1eZlurfUaCaVUCwlAv32_fqajWBLcKTu9YndS8C6CsMri662agI476as4_zKY1wz5laRTUY81KnSar2zTefVoXcBBixNOFSlHstCogg8YlMX9lZBtQlrBbweLnWh-ayg33MSsO8SM82YMseTjwnqgu5qk-L99olPa940LFp-O3ayoUhrzk1zizFngjwIBHw8b6RwvpKbvJrLsIb5VjJmwDOhJ9cFTiN1oOwdgaBlBy4rWIaB-r3KjT7I8KoYFisAtXkUq31mEurfrvd1ee-fyjFigOPcmWj1coQRz65nitUAb6K5_7peOhA-gC0WL3sYLOVZXXo7gBinA9UdWz1CZpsjW13ycLyxSIyOtmatb9Zf1T3z_mkbtNq_d_no-bBEuvRKjM12lheS9OYv52N7lqLoy2mNz5PG9Ndy_Gnnjaqwutj5T8oJDQygRUyQqyOODOxP6A3HH-Ss9Jc1tiUv2UQMs2GG05SerFe_oDelExNh_Ug1NdczQvKd0F0R8ApC1l8MRJZE5KAwS5Hku8xgwNWPZJOorQplkQ0_pmKgt9-3GlNVqprPPGuZzzLYgrymeLkNGbPVwR8rv_wWt1Hoy1OEev7s7TWfHOMi71aP8fQyEz5ml8XysXFmJOowJDnIJGi4MVnZEghdF40sLMzCDzsqgxfDgOPDSYcC6q1mW7xr1mCeBIgrw9NJToqQTLbG-JkXkxBegMSHoWaulMY6EZl-4mYPWJvawJoSAWHg4_JkA9Z4jgRmmuG8plVQ6iLWOUcEFpxAcgKAO0OMKOEAvsQMabf1dJq6K7gtOWfbrheixPLyWuzu0prV24IN2Q1QvXZg8ya6lvEc2_sqYj4ipsaizwVPuiuMvHX5xcGa2g9QOgDJrNsPncjOPIMXpB9Qk7c-Vfxu-Wg_Oe7hrp-L9XmNDbO-Odhd2ZhwAmBH49VYoUpsI62-GJDkveinCK_YtB9Rvep8vsrkpUHqKa3QfMJIibyC3g4_Z3xKxu2BUCkQBfVVsVwkcAo2zoU3stKjPR-f61Nfo9mOAHtYjuzipayHaL06gJwGa1IM199t1eA5kQu4M8RPXW4eqbXuUzou49XdouE6fTXUhciNs5ScXwHZekkFakpMDUErl-GOH1UWeGh4dUAsGQD8A0iukA0W4NB2jaqVpwi9smMP9RISpx2NP3_Hf6r9Zj6IUAbPPcXuVeykgV9rfttt6IPv_tYqlTEJtg8jhUPwMkhr8SWgygiUdsJjPfQt77dVkXtAR6iBoBnywUAX4frIRZE7kdLFN1QdP4NfqMrluZEp3nst5lb137zwMujrwiKQnAS8JmOCa7XZxj7IwxX12F2INrYyJ7ySXUPVstCii7VMJu6HPl0RsbtxMcMZEtI7nhcBhv44GwOab8aONyRAHNV4_BWBUMYDkHMhyPlzgIhx9W7L32NYHgeVry0vSthSPxmqZp4JSr2N3QklpMjK3uCJkLach7F50ZT1McJnnBDTtptcV88nieo2OzU_PkuqqPXtY4MshOFfngwru2me_PZgimLMQFzl-WBCA1i9itYaB0dFhb8PookirWtR0Lqdmq12s5cjsKXr33MFBhbywup49_cpYPmGY1LZ00T3d8fanyZv9ezr-QQJ6fgruwtXCQHsZyno6zZBCODTIKH-GyVpurTg-FSbxxW4SU8JIGAmDpdlHMjnuCssWxdSXqEaJZWOrcPHTc-LU67BizTGPKxbrQAtwpFaG3CODwBy4l9c1_LrFrl48Y6nYD621q6EiFjoGODfQIRv636i5RmxN_C9sRt5p4mK7H-wnmV2ppaLObm7g6Uo5fflvtMngaB5R8kF7NVh2Rhjo7mpND8AIMRtS2my1zAFtK46qfSeJPVN0e59n9dYRzShmLgMjgQIKU6D0rbNjnGFPXzoW5eFWffKgSDg-ghsqcB5a___RWn1dVwFNp3ezIA787XWGxzKV8JynnZIguQURvQneNz-kulIRFQRARoSu6O8dViCfGLgwwsX3u35kuiWm_c25RDzpZXpxPXEuPE1huSwNZCYfdLKgDwVrvkfPmpi-kBao4jlXFOWWdT5RMo1_GhwxrYDAig2HsT3foY3JKm0UnJQa1YN3jRth0yEVBIZyOKSpGpZIU1WQOks40RXBe0rpDdlY8lKkcy1J6A5YB-O2_riHpTq-HN3UzmENMviVhE4twtjonBrBkZuHDSnwsSuy3M_H81TeIyqMukYfEh93a5M4E79sg3_PEVFlT25XnIBEW69e9D8wjOjHVL-rtdHTAsr3TNcm6h9mlGqvpyGHE163cSuxI_gDjws17kur35C9J_9xbJ0F352B6Nj5HtbXNUNYpI05wbuREysPmJWv7jHFt7HMI4Nkx1NwsRMBVzyM6UbdgaWzDFyPIbkNS4dHx6EnT1FGZGbwZu8zAztAfqebfBZGKAYQlhUinByuTfEcMq5ZK07XnC06GZ-lC56mCfdYaPpqdf2TsL7cDWKDaKtDUEVCeHyYEjJobbJ0m2xpvUGuH5HS4ZdEG2PEjxmVW3fzg5YeIvoOV7AyfdEXHFk39O7RvFVO92Pwe99tn9Q1ONEIEI17CCb3yHi9VUzTJ1uPhlzLiYwabbTg2uVoCHMNsKRRD4V8FUPiO4Q6qbOV09LZCFt8WMophsKYXh-bX-TMZQ97IfiKjmvqmonf5FY4uyMVuc_4ru6kIBS-3FGEsQcuoPfjdlxWI7M8X4SNA21IhtU0aY-paIZkfBE8BI10Cn2yP9jv3tBos4luKOd6SlcGAWSz_7s5eYJVXD08FD3mjlSARPI26nnFwmCXOnOjUfi9sK3erBmj9wPYNJBg8SLnoKZ0lOOb4AjHn0t7SJy5LxbvPNvMnTuL-l5KiIwbag6k_QEkgi98UWvrhucC7Dc840ZkVtXj1SevDYXeSXA29wGM-e3hmAcxngErxf0BvXtNwvAv3nStdTmremikrjT0jRsPO-1A8tXtl_xr3dzJUSyQ0PFPvddHVnKuCmCOqpp2puIcBeDD3XIn0v4o1Ph0DxFkRzRWIkh5OVyzmXJZYZJx4br-dSQ8LO66PeHcfn76Yaxs_HZDoJHGnbiFymmAoPTZLEpGElTohvip7rf3eNMYXHiONKMwiWQE7ecBRnU1BVWsgOzrLZiHeTZwYVZfWvCtUzRGmuGfPtmmIt_mrzB-ZSZVPDVAmz1A7e6msCXEBbDnbmZU1nB-Jv_WfoewdTqGHNdS2DvExEtXHIETViBMxIQR29MjgJ6VQiJoJeS4a1-WMeDeUb8JLTkxgf0x4HL13CkRyyA1funhhXwpDsoWa3RVgUsA7WsVbvt5gVB9K12axuZ9jC_XzIuzDLzMoe3iXBvS3BT2fNLWTNLxqmG7_mUUGHmcM6oQkBfYlcYALX5q6KsiH69vygZggLrm8A8zFP7AWWJWCqsbT0rHYwQB9JI41qH43kiJ7_GMuvc8p7TkG-r1AoVSR-hSvggFaKsZ_TrrlWq1206oaZSYQFWTZzVJLqXkglYtHHHlgfZQ7mzl4nhhPxJiwn7Ky0RQ-nkv4g1d-9Bk26Mp7QMbtJPb7BSnKo4dYkds2BiAIx6zU2NxdMGgsRbQHad-jrdryRc5rh-Vb-TD-uljGM9SEO2Oj5DxY0TE0juokcPdTO8BjXHE4c2RMcXeEErR03Up4nj6gYphomwU9Qgccw2ZKCMaqi77aixhth98bX_p6eo3DWQ6SLBZL_CkPlQue7oOjn_cVV_boYUogN8y5hQb3LNL0WSqj9pO6hRAahoQPLTCAoCMHvvpZYtnEKf3L0zq07WaipB-dUhKCiOEGwTxER2QGfdGLAbSl3e139jL4nDPE298Ai0vRcPsxXrLoVvmZ6jTcxWrjVEVQ1y6mFn9mUy6wKWeOcSwnGT27ux7mmi9PsXv2k2viC-lC1i5-Hzi6AZ3tRbnv0kw0FCXSibZEili-Qq2I6-FIX79n-SJhj1xaCPeDKyKefrkCkePe4Xi07tvcEpPgscRzaQqL_krsaviZK0gD8vSUwTAAwqRqIDHwpFj0ICLXAouGbrtEP4VIpxcYtf57cHCWU3NLHL8-XserJsSh9owa4VisC6t66Hq6oKAr9M6ZJMf7w_lpeVeocRkLEkgzDvB3iB8xwLrWJlwqd5K_U-lqG8WXcq5imOISJFJE9MC7tNp_nao-dazut-tjOr2Q9Sm6L2BVk0CT4DNMKdioHLQtNasU0WXm7l3jNKi9g0ycPgB9fn71bTYYEIrJgIdkOo-D7EDKCEyIaQrRaNvTKGqYLkLG2LcIsIEUSNX_N4WayfnaJcUVXIn_-frikLFF5EYnQXl9IOGPkIGyotzKvxDWmKQul3s2S877MKpSXxIHteV63jmr5FyssYICXX1bwmLOtDXHO6UKBFPI9q71yhgJ4jc9YD1YHBBThLpyFafPfIjZsBr28a1dKEMACWuS2wUD6Gd05AODwUoPRVGe1Gg2lKZ8Fr0WsAmnrlSl2h_ICOmCesooA7UD0ZTHQ4EXN97IVWvic-r_pnTUTrfSPWSt4TXbCuJCTJFFa8KIarpO4Xja14t4tAK97gWPbwkglarJBwa1i0KSYHUo1LrYS_EMtXEhUa03dGDIvLNugGWNHv5Egy81p_6gygTsvShsCjm4ysI8oiUkDIcvP1ms0Bh4yICFdS5h3vSzX4ctz3qfu0nlfZt7YEp1zfd1yg55MUyQaTOxX9vyRUAujP9yeFCd8iFUTISQApkoF4WudBiX2WhPHnwhqLva5ManVVVXngY02Mi7Ya5qRPL6ODvJLR789i2pHyZCA89kWA41DCC9P7A3PcfVv2o08XuLeTul_c1SaUJ5MGqCyYFdgCInl-2qTVlP-fP_KG7YblAdItizpQc-Ukrytv15heRmgv97HNfxE5DPL8fhTOegENTjHssW15Gi2EqBlw2V0sKVhYC6Sk0p2dxlbwqwWddxbsLqC60s07lUEmdwyYX_T9xdMNVmOKO1ofJge5NXX7HVgkbRI8E8RhHj0cDjhK70V_-vkQRtqhAgDp1dBVSOHHcttB7VC0TblJ3UR4NRR4I7yT3jZVu2Sv9Sb3V9zWRX-9DloiJKJ6QKIFaCLH1YvO-WWeM_2OWacGRqW4tURTipIIPSlje1GZ3ybzSk0xS5bCPDQN89AfWGdnAcUP7Y1-J0qNEaNL4vVM9ee4_sLVqDGszyLyVnSzepOJ8SdCTYlTSwdqyYZ5ZQIjF-te4Ff3L1t6YKxWkYgnvAPLFlVsb2ZOwp9ifroDAB8aZL3_-UzpHh2rDn40c5-rYHixaUfaVor4layVY5bnyG8ajsqVpud3u1ShdZEqrldvqadZqP_Zm_EQcVoy8kiR0MqJ2FBXNQMj3q97tfxWEa28CVGO3GTVM1Eq1DkzYXqY0EHjS_Ics1iimVm_jD7zsc1tz6KnamECywixLsnknu_6nVM0s_UuHfPZXKZs5Q-NGFt-ZqvUJ-UmxAf1Q7TGtfVW-1F2d-FKSSgsPJ85XmH_LK7M3pKG9pwoMp_7tb2-vf44zfUiB3LNbhpMx5lRYzgZ71QyZURrs762Bv2VOB7scWZ7BPjblADY9sm7-d_0yiIs4DWoqwlrpXjFyO0IpyGjctCb5pAl32UJ6Ct_GrHKiE9gWwPYaro8gNvdpgXgDfd-5vs5T--qLArMAqpoRPSYecnTg3Ko_UIRfWNINji2nLFLY01qOm6pZffZlIQ5T7hmtOkPuNo6DYTPQE375WNhehnrpluTzN1bWkt9JdETKbe18PFoNSfV5uyVzhJQNImBzEaMbGy_HGqJh6b63HHBUhQ1QLIUy-MCknWQ8WxfrSmtdQaFwcsGRGj8yg11xD5IyHSRdY5E-LoSFCtaeeGT6NPT8dO1QAJUg-rd4ufDbPWtjVYH0SPwA6MwAjkgMB2ZK6v3hRFFjsm0S-AZ7KC_gX5_hLPjuIumU5niyXX4rkTJ0h44hg22fOPMMZ6hW8oSHadB_U-mcEMtycTKvWk8q-SIM14Q1W4PsjK6oWJpqJd7sdDJKZTQW4x-Gaip8W2ZS62_S9Xz98NHF5mQ--z8zLU3hK95BxfnTIYbne9o-WTHjZbc6ZNz0NVr2eeUTzCrSOTAq-th2wKrsYIBgJlOfWV-2x7NVMa96krd5lOVSBBA4xqV_1BJd5AjiavlDHe-L8BZ-bZ18cYduFAO5uF1hE-NLZlUWy1mxxmQ1-l3-o5lK78nCzxoeEeA4wx4gbrBJNH5bB_LOH55gDSSyZZUC_KekiKL5wMdofYPZA4-iSjJPbFdUPpD7LlbEWP1HEE1DMyKXRvuZMQn2pGkdFc7fcG4mtaxfkVZR1lCKSjzofTBym73dJ8LyHP68geslXC55r9UNmJfi0AtcYBUyMCrFJz8z9WM42_NQ794SoPpsotDEDow_L-sSndTCU8bGiyIrQOy0WrIMABRJXEf4qam0scxqrXhpKU4enAvvzMJTA8xJ3s9R3VUF3TEr7QmvDSaSL6FewNrKI_JsV_2gO0QSvAZbhCsxmoR_ZKANcsVVykJ8jY-74brxzeBMVBPOATv70eeESnFWzQR-_3DPR9jOSYdJr7_0cA903cNUW5P8pG2zDR1qobvJNg-aIEUnwJAT91O-il0lHhQKjAnUxXhmPl_3fV7C12jae6QBmXWuFpmpZjH4xRmKksPnWNOpBWV2buTva78QA_EdRWQIGx9fjiKH8NtXLfUHU7LwnWAx1ci-rSQc4SbVCSfHfE8owKutim8qHXB_csNiTyCb1ywcKWXyAZhaAyBxT760WUdMmrOiVdKp8ZFcZxWwCW_engZV3mBel2j8fhy02TsG2EsiXi6wffRgA2sXG21LPP_3QfY6I_GfahqEI4AO74A97mlvqOZtsBmXviJnmvCcyHW8-uF2g8j4u-86oPEL7LAp6gDyASdl5ID5O4hjuGxP9Hj8oSgETr4ERLK3CSf_2WE2bIdyaxvJQxvN6pOoLNKGN0rrrFOeNtqVxO4jeZzSBd94tFMudZNSLIo5Xf-60jguaEzqCrcoAQYNLhG39ebLIW3XIs_uQZb4WMRmkqPtLAF0Y73M00wZh2Zomt4U558Q2NXRPr-7b4L-eAW-huOvzu-KDkLMGlebFnADtEXlvBgwSkBYs4R6An5yiwJyQkoJR8qU5bkNo208lntYDlQLKJH4DoTY7Brd613qLYmhZ_bI2lO3WV-MNmlPIon2NVovRpi-JvkqU2gn2oj4V9Tkav51djgRM8xnuR9z9j2IoLRmlz9RplqPXX21jp4EVZY-FDixDB1IRVH4_H64n7sa7he_S899OdP5E6UGBANVe1SxRyZC_Bq9849ZigjoW5EtQ3NwSx62Jck2XijFg_SVzLY650gKsGVEXnlQj6X234s8m8UEEPWRMKycg4NbkAwrj3tTd28YkE64E0_aUf3MxXXfD1cgOzMi9ESf2cKMY3A0ObCKLe-vG4-pYfKQqCMm4i_tnWH0s6VZD9q-Pzi_NGNvpEVuxbvXpI1Q-pxUN6lWyBAHw8snHy8Ra63xXisK_rSzdzxmQkXtFxyFxXiXKXiP__eIN5A3uK4GaFr5fJTfqq3Fjglvdv3jcKyAFDutjTPZhfA_SpY39fAhkLsPnTbV_yjyOTFs_9D25DbCdxpZWdzfxW-dxOYBMyTFJm1CuFZR_uiR7vH5gSccbr688w3Pb4hY45uYi3d12_qeskH6yCE-BOB7mk7xMgYkP8C9XfR5HmzzhlAV8sw7dr0fTxR4M_Sv6vo08zQL_IhpVpns9emChKmRXpixwaz4YGzEWnBttmrYjTJXzNGIgzyIt4JGGelJ1MGniInP7sdDw45MLmyHMt1xj7Jq5uMI_tXKph9MMG_QtCPI4TYQLHHJSsGxSBqI-5u44qYeqtsU5CU1vHOatDQwtEGTt06GqKQ2etupXg6x-6zsYigwiX5V-fVE9i6PIo27JytS4Ax3X2IrEX3RCsQAArfC4opxN2XSNOQQdF6hHQ6IF0XO1YCA1MaUyidOB2FPkmW6fwGLRstUaiwboLjkUaKTXoq8kP20B8QGZMojWaWbZMdH_KpIW-ZLMiUnNA_AFTY2tW3LWyTWWjYlTAWanjdJNK-zcOZ7o_mNcyi72q0_c51PFKy9VD3GAtSyy34M2NKUAI7Fdfq_tbmhhRRRRjv7lE6Orp9uNMSiSGzKkHH9e0avs88i5ArumbdunKC7lXbGjBwPaI6eQXn7GirGfCE_XFFHONfCDZ0VMeXUc7cjGuFpgRAk7DvGRwtEHJdZiKbRcJW3-VJF0BQn3oCvan7tjx46ynkjfUHcwIJVV0gDrsUgX_ejFkANkxUeBb7f1mrocBqvGnDG7gM27tc3efPsj_yAuafSWsr-IIvwZhOZj_R5AafwW4hJL11h3j8ncRp_sPTfWFPFSIFtgBob5fmAkbfk3Lq-SuyDFIPN0SG4Ghwg80CLhpXZ5vV9lfbBV41Pr8CfDXXtyZAH-j-i-w8599KcTTKz6yEe0cCEDqGarAK9iYeuUy6NvcqC6cZ4s1VG2-sFGylobl2X2xh_5anuX6RpaZkfKQPxKl6Hg1tSEmAGN95LLYRvHx_GTu-NqzSWgq-n4oTQqm-GNxYg7G7O3d7R75lX4Mo6QJGXBJ5TVqASioaN5TpshCMqfiTmano8xfyjWbuchQz57ChLhY0qchdT1dHQewb1_drY7GdasIVYmuMdVgQpSrOBIW606-5JDdNuS0kYjG3okaP4lCXoppNNbFdifHcHX09vxAlyEeLqvR4I3VUsuR2Kg7w0pFo0NCwJ4tinOk4GWZ_Xbi5Weov8tTZ3VNyYBMqDuYn1-9F9g92HLKShgoarYudkYiXT8QXieit6MMm_pH33Jq4fZP5zEwrhCMd8gLLL9Z6Z18V266Xia__MIZ-5Xe0aYHKFqNnUN6FITYHlXFxfap8YYCooOJfxPQbGI38e2OPO-0gg-pseqRRLEy2O5yu6qT0ZpFd-rbgdybtt7lgg8eSH_pfebN3RUAXnnJ6x8th8239S5HhlkHQV4TNIv94X7NXE33IVyHzPLIJYCGv658RnJDYmrEjNLbs7yu4qxoSGh9sUblTbfFghMbLoySJzARbfy0pAVRn-e1KEy8_xncWkE3QPqu6Rb9AjvnzFOI1PdAbHlN0JVRoqbrW33tKiCcUmUvEBgJJ_2BmH0u8-3qAepe1yqVHOt2qFongbT0TgD45MBwXoN3_dUe5gLFqBjCTysChDVpc1mHAWfCPM103GGsv_LHCBGanw-ONsgIRq4arj0_i-idGazIgkjwGvaQc56E8qRt2l-ZWzqJviD08C6FxJiDx9zQQhp2iWkbfS-sJNhXkF2RBDLpwpqmpS6erXCMW3xmClCiUKUB16ESNgxiK2RhySnEakBiTGLWWll1kDmAsK-naEJSeGCy-_w2RpdnS7XmMy7VUuO3e4JgbGNDWQd0-kjc1HmNnWi7ygWzyhsnIPMSVayGvdA9K_zpNiNn1Y8152hHxcSMTIHX3B0MPx4yj6UpRbtdJLel3nrKdvZKeB1f0ZCd4OeQmjd10ynMwjxS6zgvPaKYcMxK6C1k7VkR5yT-VZhqbZW9sVuqpqe8z7PtHih46IOKidiwXluKr0lmftufmD7pY5dV_NGtc5xOW0welWd0b1efWCET7pcz7FaKc59CqicaCD75v2D8zRIOoUlS3lUiI4BQDgmEyIJTfaJ8TiAUdyWYmHSxaLjRIaKOBAf3UO1CkCqM2RyFjd9Av-l7TXU-afDCof_Rm1eM-jOlBhXP2Jyjj9LPQaPhhK6HRPxfByTF7cKy2Xkx28mk_nyxDqtkhfHxhPsHjlyY9uQFxGZLZwokZ0SZB9E_FnXBs5zosL9_VTBDkQfbFFwefFolpCb4cSZ089OQDO6KLOJnz3mFCsZmu6GJI_s0cAVV5a7KRZQSFuaygPUz2_UEWSbwIN6T7-fJilt_haMDCALJorj-R1CW0FnYAhc6el0bLllby4l0PQRhvyaciZ5y5Zdew5qCT3dYIIFjJEams1CtFDuwZLHwDMUlJnAHmoqpyPC6IvvY43rknbElvFK_em9_dMuLFrlhb2U3G_mKCfZzXwpPAniv_VYglXB4fPufTpZbWNvowyqy6zb4RDmRJ10GVYOmzeaGF7sAWaBpoKdCHqK1bgKwTEiFrdTAXRvMjgHmlfOhvosTjKi8QmFihwhcYJ_V1d05lfeZ1PpLROW7G88sk_Zio3gh0_u_E7fgnl3-qFSrD56hWiIAmZXYbRlMXLl4XhI2zVKARuCRb2yuIcwmNzHBEfRcZXwUPb6S5w21SXV80FNPiXwxVdl8iY0vVwQ61a7ai2S08LHfL8uo8SJfNnyvgGNB-FxZ4HpQ7xpUaOa9g178RGIPLH7H0YKelQ-kq-BtazWJDZYDlnd3haQQXKbgD44Zk5MIhp6oVa8A__25Z8StkXny-iqFrRc50-cOV2kZBkYIMOmIhCVv4XMRWjJ_YQlplDbFr6jiknv6uD-pRpooDs_WL198l4VZLFYDbYB8uHQWevKYUzMBoHYJPOgVO9KTrz8SJMCo9vQo0ZcQDbZLwloOOcDK_B5HFXFlV0bohYzkLB_si9mEJsW8DWUkc0JqLY5QhE1yWRp5aZVtxw9VwUyx6LP2bgAcFV42I6MptEDUvXet0CyMafSbk7tymJ97uzQtoM1kqs_kcliXzRN5xs9PFciie-3uLi99RC3THNP9mj-hF6knJHQPmxzpaVjediIFFMdzuzIuzeWGJAJWrbHmYF7HfY1AU6M2xW-W79Ys40UmSWdZqRiNpEgdj6e-pzK8sUM2DsMwVZcihanmJSGaxEPmqF7LPZrPVQg7fz2ztxBIWoEwrtdlQxOwjJ4MhayUaVztq-NUIYmy-OtceXcSNTuChcTCYPCOvKTQ28oFLwSs7-UQO_1Po1oBjqScnxoYhBpcJyIDj41_bEUGonrsGaTGH-9NYSpMy0CRVnxQ8J6ol1wVqLaJanq7lJ94sTpeETchCxDRxC_anv3NaxxwwgFHh2467VyXPS5s3dNXZyOG0qkbO81TFmis9JZlTpU1r3YnuMDUfHge58YDD93wYvkdt1df4lapeIH7K9TuZS4K8dMHYSbEhOdWT2zql2H82BQ-3Pr_xj_j6Z8-fqhJVQaJCMg4u0gTBe3KkOdd7Ssqv7buNYMPekHnMD3Y32w6zg60wd_iPLJLMAZWSvV6nQdoo21cVUGkvfsyc6ff0p_OcKK55ZYH9rOYTzmSOOcTQRp2VPAwk4Oe6YYkPvcrcnLW7TJqNspOdeU9Aky5NEk2PJXr-BNJtXvdN5tGygsySgZMXtrakJz2f69c4XngJFeAcnwXlGDgI3ydq2SqAImSOdXjI_mG1B5PCKUk3wZKywaZ2LIf7OhyVhiAk8f9skinslBFw-PTWZY3oN8Al3rLDMzUAO_3jKYd9Zt1f0-cycwAVFKzBNt0xwQCBRWAcSAU6YDb7nFHyjkSt8JIKSCNF1mn8F9FVoDQ2BtiVQnZoLKoT2eFC351V7_E8M5YmEJqfKdm44BNmTz-MRiDsZhpEPuCbAoVJNmPqzKwPmgwZP9aQm40Z_7hE3xAqzcM-qCZbsa4iHsilyRHYVp6-8xFt-s-QDFNm48-UAAKECQ95fv4E9Q-swAW5F3FN9V7rhu4fEPmyV6hXdh1qfrO2R-AJdywGADq20K39C8odYUC02DDVZcinUWBMkgOTiZ93iQGaShTsQ9QhaBDze-XNW0T8wxkvAFZqU8HlSOlpw-EKo_6PnwHe3JdC_ENtOK7R5pRjIzk-2zYUcVOuRa6v_1pS_lFjkcCz5JoSji9gi09xAlCgsfgPgKKo3GAJNtIbPyVG9ny736Qy0TamyBsf_Lq2jVBK33enf8VsQrjyxK5NeUJrl37ENwtunfuKPcci3nNmYjGAoPJ4H_bwoArJ_FrHrOWgzeWdB2Lvphp4SCUAoW7aFZBKE6AZ_s_KPbLZaF05RCqQ8r0XYbkzyOg8MxWxNRvahrMo0mXlWX85Q12gwp0ZVBN6th5GGNYHOs9cUIIZzQgCZ9ILyw0T-emXtbsXJ9kPutp65MYrUHwhZcdbIwunDUgF9f6_VnVkt0k1X6PMKbqF5X4Z3bgGfsbV4c8QSOKfBjoIQNiNuU5cfY8Q2FV25dJ5r3vUL6CgvrEQQdd8Y59FFvk9QknJNaVr1ahXCty7KkJ4i7yD0EH8PGAeuzfPnfclB0zQRAXvDfN1z6SK_PMnShkmfZ8RpCYQKzebN-VILNLio37grvyrT2X7sHQXCIZrA-5CMj8vM74QqL17lQ09RNYYwx4VMX5O0S_2nUky78pelIToZSLY7egNgT6gC7ZC2Pnm0kPyIoka45o9jwwlHlX9xSOFcGcarL2aH3yOcXNbh3TjnAm_rgbOSiWvCwK_Xmnoh-MXaDvf3RJ7Qp6XWDbco_vaDdpKh6ShpbLCgFb7hiYP-VxIWp9CQxTftR1ydi12h2sTCPNDd7JpafPw0pz6q-9F77pdx6eS0cFYCMFPMCW-5fW3rdcMJSnlErYyx8ksGjJ9TI_HwoFseRsVKiE2IEkgZAfQZ1I9d_olSJZtrOoBK5awnoQmM3km8vbFMuvvSMV4Sy3CvOGwfdgK_deDR_UwczmFu3b_fM7HVHM7spcX_hg5hZA9mmQwkGrSqmlDfqSPJlo5nP1ROuvoTIEwJfeO5vzhTAxmmt_SEGBsBQuuq851P2-U3iLTQMhUcztdsluEn6ykRKXzGgyzT6sxUVy8NVlh1ExrT1af5_8lCwj8kFxi19wjXF3DPtYNU73Rpuz35TcjCAqsD0xnlTsr4WAmHek-pm_o521nty05DibqIVZ1pDYdLVjyi8TDiucJdkfvmNOjJSM7hZKepZKU9jisnB9nqmLi2OebIpU1eH6IhrBLahVBXG_Hp2x7RinT7eLAlBGED3wFROvKkbhHS-mtYs2xkbnTBMXKOFW0P9iGU0K7EcExVfVRxCTdFf4U7iVKCm8RfyNOdXNgHh0DxTzt0qkgEwpJUd-5ktMl5G2nJuVctHxyRAU2narHV538U2f4E418P17M5C90Kjet7aSFD5tfvZnDb33WfUmIVMo5Dh09DFRual6znsw66jqfg2XcURKyS8_a2KzDt-jKyOhUqntxqs-CpQE1zOp_lG1joD1NGGS0A5jlpfNEfJKCJ3IX8iVWG0wj80Om2bZj7zibM3AkNl-TcXF5FLlWj4CZxah7FXrkmwjTQPOsayp2fqfjbAjoDawMH9xwBMA2COANd01zSjz-99GJLdyITXwmVVDSwDN7zdn1dmeLgY4qAVLDz4W37FTH0Xorunj7naJmtxdNbjT-fVYh7zMtlG3_fIUEk80fJYeewp5afAuEg0CaC73-sRFJZww1D8MK_qZx9k6I3mfN64BAWw5dcdpuUGS8JMYSJdNXopWmI1m8ckZIpzaPRUVJQVbZMYgECMkOvid2jCXKtLAFVLuuuneAV6TmOShfkRWUIT13RKO0-O4s1M0NoUV1mp-EbuGU4GdAdDwr4isLZcnyIHVMXzvXbn675hcM6WJOEcnYhnKN9Y-7uGZPtUGOKPt6mk79ChMi2ggHLv2q2Zr0YMkJs26mB6pgyCRXzYAsWyU-BtFNQxW3bw66IUMePBLLvGZMDYDsN_5nlWmXCBFWj3a-AKER9Owr1Mv6CxbdMirchy307u2PnE2M3WAgMmCzGxyNjN95SYnpJaz_Rvqu220d2jo4wZqLnbv2ZPJF6-SHLakdfUa-WzIM7oGwXiYXNKxhVv2MmGDBeRfPsYLWW8I-sH-S-a_k69n3Smw3xOiZLTv6ikQQawOKfMt5hHjxveIkbaFEZTxPq9j7E0Ab2tgHCCzBLosxj3RWDUhTxOyRz9iBTwny8hvP2K-k1yJn6dmqfxzPQwj3k0qZpbfhQDGuYci8WuPCist9kxWcsvalIXsXQ68FjWixMhKy6ycSKiWXQbKMEkao88MSUYwgD3M7CWU2sxd-zoYZAEIbZrsoYws_CM3wcp0tHgem5Z4HKNpCPYT-GYQyg3Yu44-baJJqr_YZMmhFDaPLtHDGRnOeYLaVD4yGrx8Cy2R-ywngayYdmpR8ZW_KcatUqeWAdGkEzfSg3Ydz5z8vSxq6tvPLcVOjZQNz31GfRDKWg4qffiPlDYBs_UTEvHFfPnSUCX26KkM3luuhiaQr8g3Hktc7nSKYnom74e2_zgjafC0zYWWI7kGdh4FxUblu-mgCi1uUrObG_K6oVjAUPpgiuvIer1EHXXq6Pkd9Xzbh4Afuxom6esjgvcWFCfpFuelbqqIrqI3Ynj1ZnBjATXqCnAKPLdxDBlv93-rIO7JkmOCgny73uE32eCkxbHVFgQdvo1vyteSAj0EjMpezpENFlOkEQaGzReZctxTmGorYek5V5zd1xGXYAf45mL_31jegbRonqPxJfxLFPY9u9pzRKGj6KTVvNP8PH9IhdkEBefcNJHVLKzEazQmofv11mVeekTEKAcNi3JzpteMwf_ZmtWrnM1B1-ofJZxKQ2xigQwspcpn11YCr0Vfv44Ga4QLk3GzIpWw_9jpBC6zbVAVPQLyHmIvilPk0cwTmd_XTsAaXs-OnTNc60v94Bnf7uvgsEv43CBOpuHSkqFpPXWyDr5nu1uykzZPzUW-4GPHB4KOCnvwYB-jmae_oE6mPxEwuRCaOlEtm9_k3xw62JUKLEaY5R9TE0fLvVQbH0PLEevAdbvm0t3H8Acer1THNr9lmpdIrpRsZpUmSLEyTLNfe9u5TS_I11_mvCLASG4v5kYdxT_rmN0ly6LZ8z2N3Lxl0Dc4_SXr-yxKE4qoV6q_DJhx_xjV6lmgcAHiTZXyQ-vFn_688JsRSg7yFVAgcnb5e9_ixoFxo1YHxYPSYqAsFpE2cz6rCG9nlFbSp8GzJjzVvp69I4bXiUVxi_jLO7CGM3n1abUctNhhM0CmZf80VRssJUFa-8xIEyOadTdKDz7KwdI5KNPnO706tjQGB5rXkYsfEaG-Ukiquqp6duNuM6k7zuwZn5RXbUor_ISykS0bH_rnJZTXzq1YVhgEB75GY7GnMi5E1CdpOyJKiIFOUcRab1KVnM99kRauNFp4QdIj9La02jUxKCf7xztOO645_j8-zpKQG78YN__18WM0IDR2kTWZndWudPri0FAs9DLlR4Fpob-m8E9kNfvd2iE6R-zf1cvJKt_3K7i4OnNXlU0Oy8dnmfOqd_mL3oVw8v_pue7PmqsC5aCHn1vRs5g8f4H2m4Fgx-wP2K6t95NNFu7TMBfoRBeLQPy7D94gXyzhmtwdbnEaqzbY07TNkrAipKRvKLY4i5Q5ny68fBKUHTnPTTIeet5ZERlhdK76auG8vGX6IKycOG8Vj5NYj3Jo6AOf9Nxv2gvySQx2Wu2jQxXM4rc7jgBD9v9dBGfxfmzrgWE-nU5Xg4Zy3FEaPTxCg2cjbtSzMAN3hi05CahdcR0ibD7t3KdAaNscykhfqS6PPeMkY1sICf_bd3DpSoGH-YCe8RcFxkH_H_hNMfvGhG7wAaofroUdql-v_vWG7er_jY45_481ZBdjzNXZqoWHjUPRXZtjhxc8W8JrfgDNhuZSJVPj1pvbh9GHKsK-UHBc71Lo4cck9-cGo2D9Z-kLTk1OSXPG0mtDvbck2YfULAJ3yUbmHvVrhiEBkgocQpooRFe7AR03gVRJ04ffCyAJnqrDnA0Mip7xV79RyvoRzRhETbe9sUJf8ljeQDp3YdeWXJEe6DKKHEcmN4M7PGnPvKYJ7bKPDDAl0FqINjP1dgurHcP83u_QP95xHBO2W8XXGyABzx1-Djj5KV8MJqrWFTgNZMxHmi3P7sBIWVBETNaFSQWKicR5cTtQGaPCc8a0M-G-dHG0WcJ5_3TvHgz2ZCgpraRNBuT9YO2PFVMD0PztHm-zsCAz_hi1W87LMSEfHY1fPgMSiuMeEJ-u64WfirFi48Qfc0z9ElWtVtARa2o1-tvRMh6y6nLmrZ37rdyBH1DkKjJ1CEWzOEAjcTuoeDjLd2ajnLHhjuh3GnXtFKBRxraCXPZja3QTztN7s0sLtK0l4OX2dPOk1HUDFGNnamaa-n8rmIVahehYukl45AAe4WZXsoSz9lYB2C-VL3VCGhOI5ucaZeWrL6GGdYQJ2v7zqBpOeK00-ViltUHtmFi7RWsv-Qe0XwDW4yesa6Z-SYJNV3vPSPRFKlDKPydzeV_3nRMWcnL-WBunZJ7CnPgKyayje5HTB4h0oa85uhru3NkTx4yI_3TCXJ5wlpD9MhoYNeDk1m9i1bWtvmLbML5G_73D9Lcas5Q1qGFMNbGb5keJ005UG-mNYEKJ86VeF13DLXqKk9D0tfAT77j7dxltw4mgCVyDesXd_m1qB5mXtyPlSbu2jlUJ3OPoI5Iv7VBsK47KKiLJM8WdyuV5v7XxmzAmC7YjvFBTfhPdXSbJBLr3LSYLkVX6WUXLcDqGUZDMatnzGirLKHXbiBbgkA-Tdr09k7PPB7Ne3TvQXTB11or96I_yNLKdLiOqHv0oERplyJIvXLmTP8CxoCIUgmQH12DmrJjZMf41FtSNcDHOcEO1qGAf5xfsGCg0EAOREHsRnr6smQUPkM5ovymiRODObPmO4f-CCpS7U70vpxp3ag5OpIEhQ_vOMn7K21vIXPhZPUtX_CGftVZsUUYNbD6S3YwyQastWvo_5rvgYk73LmsUzDQNH6gl_fftyD9tbdaDt4Sw09Cs0lGPE4U48CxzzdAEda0PNUcxydOKTsPcB91H1QuIoeQdNa3nGuF6s0aL2V9PjeqxZxavTl6oz8P7qcGrh-ktRXtC-Lk6qGJXdxOQAhJCW9UDsPqnV1bx2M_XjaBPDwKFYYzY6tIGl509m4_HLnrfsF_grpH3_6iwmcdrkLLED_Af6V31Q85Yyt1FtWb8RY51o810LRgY9d9VKX5RblW9kzzx1I6LvkzE1FU1Vauasydz9XOrn7mXqlLOnk3rIOPPYrIWG81oibc29XnjmDttgwv9PPSRC752q5JAJE2A_k_Q-O7om8ZebUTHZVch2HZrYolRBHK8R9jcd-AhYaZMahZCmvdvwmMsRSoLGuZLFcxUGAWzwhKXTq3qe6cq23ecHw5n-s2MZFE1S9yhS7QmK5WduQZWIxitDR3wPDyTK__0TmZGpYK9HSxKkpn2huS4ur_CAmcb0sb63xt5prnz4CulgC3XwevlHW6LZDRHxecNIfsPpNFslBIIaPqAK0ziYba8d06dsQRncR2pwtKYGOoID4PrjZMKNF2z5YXYLkPvEWCX9wh_EKJel-2Z_RE15BuA-7qY-z4orPd2HGR_q5uImuHHOdUNqaFHUw-Diqm5aI1kVyiA0vyy-HN1pxZASCeckxvvaHw1-US9KIJGwQv3OPQbO0lKEDfyINgF67eQ7b76OYk23_ldoP90BHss7zOcpXA_MNFJRsdVJCADKGigAlQ0SmAdRgtqR0ZowecDzUkvt9GcHiBNINHEMe5uKCxHpfk85apu2Tpq_DR6mf8-H4KX5IWEUT_2D7tivGBc-t_2088Mho8vSBRY6Ga_VdW4Jvag0vuM2Zb2AjyGk4Xqa9KIzfUMS79Pp0lyNaF823YbtN6u5m9txMPizFQLO-ot9zmTRxsbFH7hcOzic_7pRPjSXOT9LBw-0AXapiWFqtxNs3Hdcodw9g8t4s-q8fwwGZIir4S3jL_BhgHxghI3HNecI_bVIqh-w4FI6Ex6pk9zwtPWbj45hOvPkxcTn38cAjqbaL9BzZ8Whupa3fSy20iT0nTybHlszYjTkUcRJ-R94hP6TPSRpqLUaxOJwQB8MopUMMgvDvoLBxLaxI7YLHRjGdulhcGVIu4UDVhK8haZaeMxHfVS3L-czDhQp_KJp16Uw4yf6kNir5IiSG5xUvx9vuaP9ZGJkDy2tQ3RFYvZUz6QmSnvfBEIGmnG3RPXKUUgDUDbj8_EuanWQs8AWAqyFCgRMOoIWf-A48usKDZASZHeuCEnJgkHfv0vUOmjqcNZRBz7QNIH8HCkmXDvbL4jw-FPt5oc-oy7fIT5ZknCm0KCCyqOHtSP2dsaySXNsLd8ZW35Rlv3zp2cIj_ywndS7s031oJ9yaPqrlVpQ1xDDrSVl-d50JNKWlPEEMMIOJk-5Io2QQEb_v-sTAr2SW0Cw_8-MaTp9BYNb1HHrWQtzcfJgFuse20mDC4ULxXPjPfTch_8o6rQ34pCV_tgXDT4XCYPH5N1Dy6lIvkaTH6QeuFQjKUN6IZp0zuvYzRxbhWxHwY0CBGj2j-r817iabZApLouTR30lrgXJuZwcWpfVUv4HVUsIc_rFJ10IvrGVdQIYj37NSZJGsHBL7uoSV6WVMl6-gkeFQKVCDK57GQrkXilIN2jbOjzIq3ckVa70vBQ4CiGnKD8K13jK24x031DtfFwhyEUi9L2vboHIXe-rWaUsxj4A5_NliGAv17t2PqcpKpf7_p5tWNhY295Oan976dstUxII-zPL3HZcMM6PKMgsy5LG1KvefN2kbudm_1ImrU7NOehno2a2fjXZcUIKqqTfcQybwe54_TfNldliLxP5hkmQlsBzWsgsP3y8qg0HrK07x40wr4Kqk0tcYsMW0iheylA0zT5TaAbMScSXZ1DyZ_qksefiA9d3f8AnXxEhWcQ6lbg8XHGqxygkwP77ERo9hF955ltfzU-hzpZEyJ6iij7FZ4bJI4CHbGevF3P-Bo1N764FCVAAypKH3FiXo09Mp_MuHoBIzWpeL6cH4yY2-8fp7CWTXLU-HpBNsLNDqd7rgTa8UnfzWa0U76QQyT3XmIh21wRPM2kqwugxBdINdTshCu5YRFNOZofaOouePta23wyFqe8N4OtnOY41uHj7yTNYK60eAiT2a8mttDNx-Y3wNfh2tYkrqj3qonX9ePq6FFbGxZQVKq55PZowZ1RTGU6mUyjbQ7It42K34cb_gKadm49_iJj8s0lzxLzTpJ83CvCMwatpU4A7DErIEsV84VHeBcXdYjJyTa650u2UiSpcpaQP_J8sYaQHEe52_GqdnauhSzTz8faclxvMU1XAWRM2f8bz0rdLYdZLMbs13mBrTn1QQ0Mq1Upv0210P7bziu_dK3lTVcD1PxOz6XYLNrm8oJfOUbvF_74nZbfcmTHCTu-d_pNeGafPHCElY-atZzkJ09h_IJPoBUfcKgrINmsTdsdcigLmKB3-6JkLX7Mfjq6nDv_V1pCB9LoOJpk3_EecCVW2u9HSqP9ikSz5ZGdw3Ujm8xhRZYLoaVxrC-aMU6Z_pcrsVcqByWG8wNptyGy2I-njkFaAmldkq2e5DhATML-7EigpT4ce5s2I05Xxjsr_FYpEvAC2nNbutsPvp4V0TX2ENSgpYemueezvT0nmOB29y-Yvslr5YLQ7OncqWNgN7tznnk9yNTteh9X_b4PIWUAuIpk8YyrwPHYywus4e2fVWNvr9OiD7jFoKey68cCCuEq3MJ4ZthkXG1XYIJ0MjKD11lUs3EIdE3DHFLydYmHHDcKYCkNBWBUtDz5XpV3okn0n5QBnc8vYLFkIX221hXoPD_Qx7Q7IyibLjSNQG4U892dGOQJiPTdP3U7XUQSg_fdI0q1qKbWyh5w5fA5AeXd1I9PmCM28msnMkFWIasFVRlTfbgEXZR3IT-ODHNDcV6sulOU-WcoO89o01a3j9nl-kN7f0UsOb_R_II7paLBY0Ucj9An2-n7CLSdY24nyywMehTpeLnWzeYAOclI3-svmIreUbclw4aw0tfenOE_5IhPN6qjqZOigk0Oi-IEsKnP0zb4dWRXssWk_9tk9AcV07Pu0yy2WtLIQP_Wn1Qn-F5G9dJmLEGVEHknV86rDHUC-3PPbZgkrMuNLDYGnwdwNBNI_TbxkRYwLRRCiUd40L4kctq7e8d-PNcwcj5GjoNTSSv-nLk3JDJNmT2J1lJ_fLSJHnRd8ZgSte7EcFPq4ORSwKuXyybfyJ79MgJercdJp0aEW7VSiKl_dUAnllPoKbGAdusXhcvzcvFWXyNQC5Ial3_23yKPt1D04bzs7cfSrWYRbNx_a_xAuH6U6T2LMsDCARKP9y0PzB8FWg2XLStNUu3vsrieSDU5BtyvhZki7qgNMpoZhlfrOfAX3fC6JC0NmwaqP_lxxOHIdZiPnYZOUKuX0jGv9_Zoj2iQ6rVM1ZpZSeAX6Olx6p2YvlAeoWCoiZoB_gj72va4VzohKSEuU4UD34pUnPSS7nq6pDmehElZVnXtEvXfgW6-JqXnO76wpilEEaKj6o-DU-F7GF6bCceZY7hJiZbh8zz9Qt-kNlfAi9xGRrE74YOm4Xdj0diA6hG5u4g82ZT7H9EEqFg1zeHx71MRP8iSvjV_1m2gxbmYaKa_JLWbALD3VBPj8370NSucwAYgRrmAiB4mNmTLPfSygiT8OMTnZcxs060zRQAuudspP06symsJy_u6Pe6y-KlUDrGJwoBFE-PkYTV06tDA_YgaJnFoq_NLL4QemJhy3DG_zDtM67mwta1UE0kc00wpHQOHJxN-SDSl16iwhuSSzEEpo8ZDIMnuJOek4ECAoloLZgGIhIeshiN3iYT076WUi5ipI5wfH69xEtnNITP3tiz1E4728sWbSsbYR-z4QuLnjvwJkgUzbmoGtsWu6EytI29mjTS25OE5Qhypk3yjc1iiInDu78Sz0mWSjlzqA-IfVO1xFAmLjBuuwO3bSW7fMYHywW8APqnufuP8iBVg1Q6771o3XBRdzjDEI4O9AI8mUzyHfqmMKN8naPaJLWUcwms7DYkXrQE5bfk0Jw-KwIFI9ItNgtYskSaG6qQ4v7mZVZgZ5HKLIIi5xuTFh7Va9VR9m-uaZRox55mZTsIuljE9mKkzgHc9SRgx4IBf6tiiiDCSfgGapFRtLGLKRkJE2eoLbnbz2b_Qaafm6jZUrSVkaAlqMNUDAUPe4vkpxlw43wg3L3Wp73d1_nDrB2HyhH9wp5zVtnD6DkerM3gpr33u_bELL4WQ7FgpwUfoB8E-rfNSLqgVOnJ_-dblT_0qs5mTx8XREgY0Zz0iQpR6LiEsu_3Y1Dfs0s_8hb53HbJrYA4nO18RFfwNfaSLzSAgpQ6hy4OkLSYxVcI9zc4z65dXn08IC2GoJjIXobr-5XTuMJq3WiKU2kk-b-WTa9oCBU9VQAv8JeQDAwqEk5pyKU41m5T3S-P1pfQQcLrGCI0ziBiddLM2iSZIjfJf8u-XTd97jMwr99H3Zvy5ZGGJ1AogV6XLocvyjfVRsyEhEkdnDNFMDvJQO2JKBp-mhC2-RcGhu7Rac3PqIc2W6TOFh1aWN6JDFmATjvnwl3haGX3H79MYV4zVlgetnMMzCrn2s5C-TJyZZMKxkCc6d2lVYviBxnGIXZidSVCvps4iVbQaOKNxw0xd10G0Z0AtDL4DI-XlCvRjFf-lotgEvjWiR4CMvHoXDaAOgzCJNS4VqEIAbMavV6ZWEtEBtz0oW6lwarRDiUbndVyxX5UzsQYWMS2AfeCzL5WyoGGTxXoJLwumDCCvCso08m6v9arnGe2B5YAi4HD1KbngXPWhoy7zngv2tJW-GgNj943f1safZinimBQAdCr8vgzozEvez07pO69Hb5y25tH2XIDT2kQoLJk9brFp7NJutxtQOY7SrR3tSeRUGKYcAY3FoAoL3Z4ckQQR4y9wftLV9E_0bCwou0JNKs3bcjQCoeomzolLDl7nPjcM4w2nc6OxgyeEMjp57MXSXdU8bsbN0QRgV4uwsmH0r4ycfVVc4fRvx7iMT0gDSJEKbO-EbYDX-kP7ffG7QXc_EGMLV9OeorK7112M5QqY3m3vfYKhV-ModKJMkV0IoQBAcxzqilyDEHzc05F47POW2bxj4AYyrCyswmVGTR0x8YeiCnQkvSZFi4_7IhE7XaWW3_bEHkeysosrseurJP8Us8RmnmPB1s0-jn_5ze4NsiHfqGukt7EFbe52gnNThPJ0468DzvQ-ZPfBawraKxnHfsfBIDHPmp36_09FY82GfineaDUDaTJH1U92aFjd4aqA7NqvPb9ynYljD6n8g-7pIq3Gz6Bye5SAGPpkpW2ZvxZyXOV_F9An_kaew2fzts7fAERvJa2tbYDKjbom0LDtLrYX2KLHu3hiVrEKQJ5MsNuO1NdEF8LqHanV_8UbAYVYImG1wu09JGjlN1ySckC2QUSUt-lIX-YZSIgepW7yL77RXxQkrwoUxtYehZT14KTqPBTVr63rKM2NY0Iay-k28SWrtbT1a7NCkKlsdYLgbiFYCVSckdqaJdpQAztCY8m_Dq19ATk5wJqRi-5nzbyCdgxDo9TXcXHHFNDg-2yPKd6kjg3Bp6Y5n9ILRc0_D7q2Le_H1USmoi3B41QS8rerlBDN7SxqFK1xHRzBP1j-JqcO6DgSmnDJ7Kx43Qo5T4SLZO4EM6NNWjfmiA0APuT0ymIequFw3CQXWeKro7q1by93BH3xDkObCzUAdScRmel1yojjPjQ4_-VyGMHJqBPQqF0ImjavpiD57s53x_hHXp1d1Mr_LPZ89BtW6jXVUuKEBz-FqNMxvrsL5Ixu23j8M56Vr2NE7_qGEMTiXhZs5yGHUIueIeEtZUEAeuJsC9yKIdx10fErNItv4t674y2eG-FjVEXwPuN3DuKiNF1MAZFmNfEvGJvvW8FUPdR56Y_hidmlZQ-VRK8COdFslLq413aQy4aYfKdQOkvky2Y97Xu5MZ2RsM1mM3iS9znRF8sHtsbif8S75cViBg6ckqUVlJnF_iuxuMrxRW5DzdoQbfE_CHsOy9CzBDHauJgne3QQSHXBKFwIOPJxwRxEWqsM8N-IzaI64z2kAR7zvuqnMLzIoLWBj4BTQ8iXDGxF8QsY3J8AWQLAU7QXHoCkecBTne0BNgxil0a25wiq463l7SiVxcSRA3l2L0pIaXwxLi2Ah_icOXRiGXzKe6kxdwlb3Oc3qcdOLP8j8Q8qK-vdWx7Ogt1UIR87CelQXZsBA9-wdKhUSL1UbNC0E_AuMoU_j3VE70uTtXYGGviPHmf7gfyNv-MHauKHQX7-PxS0Tc0NNDIdU5tRjbLGippPH9jQwtSe_U6B8NEwWXUQI3-ZBmwnQxiS1nPWdqpCHyLQdR77kVXiHs2XOfBNskREiAPm7oHaJhAvntQ8fQZuzZT5kFmkPHhB3VqSui8EfKpN7__qPYDdW2hh6IqlSfgSWmpL-_51EwdcsmIjvUbTZ806NracyxSVS3AVQ-tbJAxOfvClgs1B3kHXHQRZu9EPdvzEK2UbArp8Lzw2deoRIwy6MQzQcQ7FcCHTtnsDfKlRrcNCu4sSiP-rEtuxbHOPD1QyKlUio-BXhcHWg9Utoe1pzm43FbZBjghRQT-cn_nkwHZKG57XXR0H27exW_0mVyWi9pqN2SiyNeWXOuzmuUdjNyp09m4-Q2wApUyym_pL-0bK5MFkShNDk2wgoltBKCrCHoQzbM2FHJ1fIyhl7GIm_9LWUGnI3Z82ZxZk3cmyvJdhfBj4jC10sGtgbz9zVyNkRq6dFH_um6o7SCq3YROdy1yDMTOLwN77hvmxZORU_nyZ_6Lp616Hm6DWsVHiKeHKVbjmlNMd9KyROrgVQfNVPz16pb3YjjjbohuRhWJc_Uvf3AOEUmBbLA9FseCGafkcoyQtd2qDIEhziOFKA3VIPrQUexqV1Vc3CWKh-hNIdYDzSudEOpHo5UyUVn0B_xpyacX_Bc04mhVphE1wAaioIleUOhl-VdkqBIq1Gt8TjthL4k-c8ZafiKaWpS0y2M4cNpaT8hkpU4d2-ljEDAQUHiAmTLrX0hfWL50UN9KVF9Wo2DIXAY8M_rzfr7MtLfSyqI1sDz_OkFoaNW_lwqewvA4KSHebjyBYsIvUDcbOgQ-R_CWdML9AMIys8oeyfEcDjshV3k2GiY5l4b_XFjpdeDbGtjphoIj_3A8XUpqEUwuuBzVf4KPkvfd_QpOwT1uMR64NhV07sI8oJ0noKUdxU54lEhqJVjbfvf2gM62QoyfTLF97FQcYAE0U4SpPwS9rXDMLSOJ8qrfsL0vp_vEHCXA8EPZFC5y7T6BjYLQQheCIg2rf7UNKiNVRANCnzISEpOhOkuGwCkeW8PD-5Ofon2X3oKVEtQrArN1qdg9vfnLfgXEBPEdXvMw9upMhBPxCh7OOJPLZUNECezuSG9zT2gIogS_C4IiziC25EKMpFMt9RUI4YmJtCuCrmiXhwtlJknO0Olf-BE1FVRbhRNLvUNlo0WSUO943UBcy-BP7b96l9dhbZC5B8vnNqXHvlPqxzyrnS-eqWMEtCWMJhsgo6XNC3uQskg8GGZXMWPYOViU8q9BS0orC4mjlDE9GtxyQNwHJDJJXeMU0bNvIF9v49gt7XOPD7qcWpKhwlgy_m0Pygb2IIBLwMyS6YVyXaMiUJJSSLi2uTxzrJ6BzgSpgnNpcULRfT_hFYJGbTyfgy1vn1ZIInFNsSfUKCgCyUjX8ErDsFkfY3wJhy-xtKSbxueVfNffVaPJD8xQTqMNmUftaRoUWzeW9USAMtEwSSAdil--LWck3LbLv0tEKTIGtGkb7OPsOnBOL_CwFjWvqCPnyH5XT4aKxOV2C6pvJMqFbyY9haDFNZAliC-un2RWTkVnZYLPCfP1LKuYVJPK-4FO9XXjx4KV42Pgt43pUnFuHQgC7ru0QN_dm2DokhdJ2nV_OnYMETGpGUzB05rRodjs1yGr8wq_DgrRniz5Ww_E2zsuHbkJT1py3eKudDD3c8aXka6J797pouZOU967CzuBtx8PhJXsPSMRfO8FBm6Fsr4_wB5hrEBvlQ567n2lN2yEzyESkqvDw87BfWVaFqJ-f4-4UnMe3eeClv0jEDC4H_m9HMWaYgbHIfJNY2YOMbs1VX3xtAih6Uo__aXsKHk7LoP2nB_MuFtTvlcmkNDiXVXN4aCQFuuDCodHB9fM527GOXuvra4CoF7uUkwZzdvyDmjWNT1NbvsY9k6r3RxbKfutwXIU8biLhcFeSJy7s2hXJ1iTmQIiKuQ_zNckbNMXU4mgZXWVM9LZkHLDPQB_oC0_IdFIkh65tQtnIxPkGjUxtQbS5i0Y2GVXUdoK40bQ-PfW3ZyihZ5vXbZvbkv_tgZmWUu7eXkutDQ8Vs5oDE38T8Za--ONYJFsxhrcR7Lb6xv3zJ8wMSlvbeEKsY_xOBCjk3mRhQlsStMAzDyEOWVeASs0xHSM3PADHVGaUWusWNYq57vSTNXLVeLCVXxqcERLa9rI5hexbvHm70qWJhZAvg0VHqyhfD1lFpAkm8u57pdQzQV8BPRyMgSBE1AoSevWBoRzV9iJ3J4TNuN-_cql0lU1xqEFNNBoGJtMLWdljpvre-ZveCnfMDeDp2V8fYsJSZ0HHLD7JuLTTRKhtr3sDCYZyncrJnHLosMUHrNSMClxgyRfYI8A66atv_QlUhfd_mgGH07Cth0PRLAro7VaBib_kwwka8rdY36YBj9ndp9WO1ZoxqlVpowesBcFBe0-4FjKFRianSB6Gwt6OkPgD5W3kh-m8FoneyTHEOxIZPddavICug1tslvtRw4G1Dstia7iDJDfIB5xF6eTcJu1QUUioU5JLZfQcIwuzlVFYISITm5-hyUi9cxAbkKLcQGQLK0xiEfo4za1GWyaeDCLe0BPbUv4wIYXoR266UxSCcVZ9UYSTBePDCL94m1bgdJ4vFASmED8FZqYy21JHYsuCcr6zYWu3jD4b1gIiYvXDsIa5brTyVwhgNqqUwQwJJ9aIBVUL7N7LtPI7pT9zyEzxd9TE8nU_9G2LzejIcvvseR3-sHjjciHASMIiz2SJvqlQMLLt7OynKJZQy1TxSJRfQjh2PGJCbPSmwLJ-bdlCJZ9oHPGzFLIml_fWhhtaftKoaLfd2KPhgG-2ErHFedQtBGpylNWgEevLX4gCNdrfCiWbzG8VfSnOSgVivVAKbDCqkyVn3X7hXfQtI2vSddhzULBs1YxyfTrEJ2QxlqJDYKPErHMjRe9b-aSxDOTi81xU5k_goE0p-8AKd-WeHZ2N0K2C_AX9P3FQk51C94koNhp_DssRc-42sQCo4Eo-GioTdVOmAgo0QqkP3_Zl-qXwSoBjS947vidI9YpyAvkmSmtu4Pkgl1yv4x8BmzzMOKduYxrsSqP-hFSP9Hl3wXesjCggUWRBfslym1I6WxgaeJuRW8GKhnlJei1L5MhTLi5z8Bsx7VoKk3rADX-xjmZ8UVwDw6XEx3HI2emxMwVNnuCtLLrdBgBRGK5iF2Y-kX-xc67bi9XlLuDC97Q5C7w0Xw6SyJL99-Wi4t2XFp-Abd1wxNkpIlLEODWW0Qyclx0a-VhogRuV1rqWU3ilg2mDBPnsKtBuObFmd0Q8veVb6jfcIrEbGLjTats9QOiWxiYCzkJs3myS6VCN-TEBy4bMMHq2BcpuvjGK64N7dOvGUvUj8z6ITV7seP8U-W5T-zEjysdmyuIe3zHUP1c-KZG9laAj4a15omZcakSgsqJXi7Q4M7t33n_RVBIryxjKxNNaQaBZWl3VXy6o-CBPzFbYG7RbAcUoXIIMfgpMopp0I4KcSpfhfztVgMgiNVrDv4iS09Zkr02q0Yc6H1A0vSNKXsl75P_jN3ibEhCW_Ju_fkl2ZpN40e4SnMeScQGtbp5BFuVpBrp_lCYO3YP9m1cgIh5Tbl-7iug9yPmVjFBpp5vqwvH9XCuOxmX6Be5g9lF08mkiOLEYs_TkgHQw4R5dTSfsZUOMy40dCmTP2xgQB4FJ58MH4W80ni2BoMfSOh2789HrZSlNzedj2bry3Tyd86ox43U5XAM9cbzEYujPsCagGsHshCl0KEI1YJ17VQPGeK1f-9JfZsLZxH9puD1WppQepDeNHovFJO0quE8vNNddzUTb1tJTci0b_BLTao_yQgMIv3Mpkbb33Fn6nF6jyveCxdU8k943a18twzBkB3U8xZiGMGb4gylFxJLP8z8i8TAsSOomVqTrYnkZ5gjuzBIreUqla_tt54Ij3V-r80qC_bQvaDrU2vmkOxwKdBBR0wrhZ6majIl-s_iwZ1UmuyY4wFYMkLx72M55zEfGMSMVdvBOR7sF5apvQBVMRa0DTXvhYJy7JgGf7ZV2xFUMxboZ4gjSZ5GrLo997klRGC0i-tRYKFi3l3pjlFMYzSd116xlip4MrLN2Xn3hxJvISvemylfjUkrzGTWufp5WfRNi5UYDR-re_-5GpQDuDQqLDLNzY81zIFg5-MY6SIXWHJSw98e_rGhLvKgl5hsdG9gRZwzsad431bWDy0e37rYIye-stURGQPHM1x7EY8mkNi07PnVIItvuw7iLF6AnpTt2QQBhviqkV4N3ohYGW6y5DskIScAFyz9BJVquQDpbj749AlSmvE6VkWWr7oIq0fmZ7KOB8N_LMkOL4qGlj0q1qUJvVXR0T-bCNwzhlK7Xsd5V94EcLL5d-pEva9sKWgNj1edJWmTvjmuW92p10mzrRHPh9DeBwtuiP5Sqew3N1TXINuxLZb-vch-GJgxsJsPZa08kKFquzrNMkDSbEe_GhnZUgd9qOxG2QRKgWr9KxpLca-c-SRKJZOZlUYkRsC_CKPfOX6yRajKDriCi_SnOb-1oa0j86m8GKgV6wrcpCNpwgqhXc__-gpC66nyy1H6D6Obaih40XGiiWuBzdNO-dB7QuO0a8wixGGeLsdw38xex66iIlqeBxMKoNR9y8vz17DMzrXqeJBx8JYK26yoE5pes6NjutaZjEH37z0xFrhprwtGF4vfK1E9iCYTbLw0ErHh_TDUXDfuFUFSIVZw5CaBVIHnLDPjQ2nlgAJwDJyHZW4wMuOYnc7uo8C3ESAuuaNlhRckaz8eGJiFPRSYHymAywP6mO2WXuWAckyT-Zl1bxniHLR1ZR6Ak6RDDtZOuVEL72mPHtVuKc1e362CzAKdyncW-3JNLlFu1ta5vKDfR3ax65OqKL05iPmaP4gQ9d0QhK3iw3YNDi-FnW53qNl1ACp-8N4WCW1PPWB2NfYj12VQL1majrlAVFO2NwnOe2UdTKiL9jI7lFA71wGCiD5UyMzotked14HE7JiDHv0jcC94AWU869aFE3_bsIrJrI212edANf5PvT5Tn6_LnHgPPcxx_qwE8J0yn_cesduRjcZapU99q3iSzJf_EWbUExdcOUV7EcS6ENKAcHOnyFTP6uOQunHK7WE69o9Xn6yxzJIUgNexeZ_bYad4lRvcuRoNrr2bdIMbWZqygmCir_jJyCmgdIGsiIDvdKgo2QeakdOxaRMhkYgjW9DA3hWuUFvIMsTOTzNDUcl1__DymOZ-H3UtnYg-USGhwhlDy7IDGIducudcU1YWkIpGUAoHb7oRrbR0TFYYf9HHERWRFV9ufNEKZfbWUTLFkYBKEALCmKeeM0TlGEiSgwTgrUvzvs8FOahsM6imOp6ln47Hrp-YVHaSQn0TapjKgh7-nRDewKdmOjeJSQNPsu-Wnhd_gi4AWIu_xjSg1OyROqBqYHojIRXvcHu8HIw7kc8-tH8U8HJmQEjIfhV6CI8eDJpDg76mER8MaLIJocgcC2NSZXTINWrTmp8gEPKVXji5e2Y17gE6zZeX2Im_evzbMRDpC5KHYjnHD0Fai1Njy6TxY9jt5KDEb5Umqd-vTODlJc1Qb20CGEboZtbeGBt5q3oTjS-IualC5aHhmY8pOZdtkgbs39n2QxYIOVoIVgu8bsyLCMGcvj9bT7I7PqJyV-AXQUujNDlEQTZqXihepLa0Mecv-ZtWW8D2YQi6jVYhjfkw5BBOjGOVnlKYnagavN4xgd1jLT2rOlJPSVNITXI4rGUkNwSj9NshzkI-fRN3pCI-GwhCtFD3Tg-tz5eDifoNnF-ob3LPfZUz_75hZ-rd471ayLbmnj5EXCcwifPdOId2C3_X0Z6Tr8d_t1MMwP-SezM3D64TXuYBqT9zTxovtgCrtRrBLOhV9zUW6XryQ8-SLqNU-HfoCdsF7cufFcZTWtqleSazU4D8E8FEyPIApBgFLJvPdj2hP7Lzjig7Wvg48YdO8TeOBSejgSeT5bjxOufC_P6KyDRFV9U6Ru7rVqxuoQpgTTfxMkdpfjXQCPiqJ8oQlEPnEuD3CVPIRvLIlMqLEyw7X5FVEzTzkAvM12EViI7__TQ5mUu_fklcUSmBy43FPjBK_mRqWn2qhlXbFX4Qq3KZFb4ed1pTHnm-xX4d18U2BZG5k2gPnuin0iR_uxt_y_-gxCYKzDyOEnfLBF3TQf560jz2aeXgeihS0RjtZAjk4mGFGQhpLYvRU5GU5_Z5U8wTzByB9Bx6RzDGkWjpwclFEpGmIVZNSDP1uf8gYh-dIA4o-6DlYp8k8LzZmjQI4Pzg6hsDSNrOJ3OF3GRHpSdLrLU_ahblqDrrHgCKGaTBqJzR2uvkQnAVuppZiMKfmaLEIISjGGXiTnGmRQi9RKzUrTuGoyhNTdapi_BRqI9XkacS0R-is8olczUgdj7bjmTxTODG4369dLlZktP8YzVY3obGOvAbecnZGKpSZ_uLIBj6QT6oA1B1R9zwT6zX2u-yvdCdA3id7y8fuXBWvTutRLyOdCiPeBkGG9EPn71X46cmDHF_cVFSwFYfhLrTl1H-s06aBqc_vcQKNLsSF0SQXmihAnN2p0Il_oULFdHNlQLr4fQLaJTDmdDe1PWu-A715zWaK_VcIgNCa6_zlO4OvXHYeJp82BwTpvu22OiO1DpseNe6H-7xbSn_u5SYe-bDXmz8GnJZJQI9wmC-eQ5u-0k2GikXz1cWFfrBYhPRfz76TY5Ge4lOP0MQOt9d_Fo71yG9QkXOXckQjwlDNB3P1NF5a01jFNdtIcn_Ie6p91ULT6bas027tIiFDhjPG6tyNuv19n_FDXqChybDJemhCu7msLdSQsDA7I6GvM6GCAViSM8gaLSvG0Qzkku5ap7peJ42QY6rHCPzwpg2GTBGwE5NSRIWMwB64z-p1wvh1t9bZlrU2_OfEe2PWrwhoiLFieuTWljdU7lVJzhmRqBAHs6J9Hzq4M_BBZOGqGosgjyMamr70fU8UJNAWi3M73QlGTqiaWPrLUXNFlT8hDwzFbzg7o5JoIkJTVuR_2OGZv-gV5pOeAbppp6x1iHqZlN8vIFa4T9NO26jI0Z6WkHhfZY1Z_M6EWGID5UEWSMqX_Xv2F6pBRlbw0jRCKS4DahAvs7CU0to3R6vxKz6U415NHnvl7cwmHp70_Tb8VBKp4I4DzxPBmk29NCZ4HFw2HHkY7kvjyXH3bpxLAbqnEZUjXHybrE1sdllz4mYQIrA0aCZRmt3ilF6NjCa3JK35HR5qS1PUonkOh7Q54w4m4lHs5YfrUJSgI_DguJ8cQVfZAWrAhPBCiSoVVvpJ7U8N_1UF-cIOTSGYRgthaiwNPHCGBZ11Ae2qNF2aXFQhDm1TFiXBWS8TBsSHN6bFOu3VMbOsFfZMSGV024g4Ey1nExgEFpkwfVFliVx_3k7wh6TQCthiSRDfPBZAJ_TvNqAfaMsyhuOShe32SkI_J7tNPRSSraM3F0YyC_rdbslq25AQh6V5e7OJ6gJE1g4kfnT8m09dCihLX0gZBj9Y3Sd4yB7mQyTJhhGz7adSPxGekWcIMCnYO0Z3xAmCxQqB4o3Fw1Emaombl0jGL8nrdk4vkWyd-VaXfbzBqYygqdYWunJYMsWfw5LUkdOC8FTsPMPEtbwSGaRJWrrc5KC8--7DMU_nqfadJTqsfecklypkqHqzNmHZfc_WZY6qH1FqqDiKa9Y3S6fhMbpLcSiVgQ6od8A5VTSNAfwUnmGdl7-NAoDhvSYkKzVhh23lHV91ALNno9VjoS0cmbnv6IxqgYnU7rZAwUe7rf8Uz0uP7Il_XKNtbexi85E7E1YMPA7cmmG77-6sS7D0kG_qnyTmYPwHPpCAyoYSBeksCm_VmG7aoHbmNoub8Rg8yNqS0TkdPIiylQyhCNajsn6-bN30liojQCMXM2kBQ1uIdNxwlcYVMG7gNZuWk3fc0_uJZ58RvwSkVOA3SN_B21WrgBofeZpUzQSuVjvVjIYJnndAhWPpSjqpSqNEJrdL-inNFXrfdtyiKfTu_LEDBiPZdec_a3b8uGAYYGaGI6rwzoV9Rq73xwTOlrYRgf44STlkCahDZybfFnbyTqH46ZQaZEx3Y1WGX7PZQR_Zoz2lvfgpzzj9kxtM-SKS2sLmhpxOIycHQ05p1iiICIa7llUTtVPlZSPOL-_lvwhVprRjm-rY6UPRnPV9xhlCN6T3d8HObk6AWTJuZrcX9JH3iYh05DsvktQXXBnQcjHl_1L6b1PMxhdhrjUioDRjxlxMHj6y1ZuEkvRm-X0nyEEH1yyJNe31l3y2zYLkUGm7-Ndggjwm_2L3Rf0o-vrP2arBMUfktsJ35KOw7xGHGK5FtlZpgihmfV9RZ3i8qBvtsad19Vv3IAZrp1OF12YhZ8CgHKy7vA6FnEukKzyWJOlR2QZTIf2EZgWmJxvySldDjNF7PxBgsN4mMJGk0N9KAWQRIKxVCG7QR3uU1gWJC8H8Q544NdUr_Rd-kltcKczE1K2NE2lv1Jdr7vdolwPqaEkiiWCvjeeEIbkIzGiJEQ7dputd5FudkQUoxC40R21AnrgXDhB-Q30q0eoohAQvfy_XxRtD4JYlg9PWZf8BEvpIp2xQUebzi7LiOJLMUAfquJquKhMSFfg1C3lhd9mvapcaGSvCs_ca_Ccb66Syb7dShMbucdQEdLv95zSCNPh93egJE1iHBzjplsI6488qJZlJzmJYgHUCGcT1jRyfyhCXwI5ks8WeAXjIeRlHPL0yLHilvYiW6fCKzBwRUBrJjcx16_el8hNDWMS59Kt1YMP68-RQYA1OJjg8Np-i93C39JzjJLd6iQ92kHHgbay7ViJ9e6V78FmkL3FaV-wf1poLou1beiUXnEQbibTtAwjiX0E_5VLsrphade2R4M6pjqHkS4qghLFngUtgysNCzUn9bS2Gk1yo8l9OaprkFqsggeHI7EZ-3ca16mz4ZUIwkzPMTS5UPsS9C4C51eOQmRVSFyyEhG6BubReeC7F4Za0GF1G_49s54kgb7O7kHoaNkTL3bFiiv9OnHTyhIb3Oy2kmKFG2XunGotkKTU-KkTtqDVsAvseB8ORSPWz2hz5TYcb2bzSJZBq0yFMlU0YpcmrF-0bFmod4TP2GdPxCUrf7HUO9x_oaNjXb1-kwhTEt-yTRAWplxRZTToZBwR0nV041PQmkiAOEsDAAQpnXnvq5Ik-84LaeSmTIRcf9a8HKvzlxqJJNT7ZMn8AW0K8phEcx8QzBCsC9fMH0p-ILFayNFbrvKXILVGiZFv2D2c5YPvJsNYrXhoirljCOW7Ro8xhhx7pXFKOjH2WZ64gCBVAEgRq4TUDucp0H1AU7qA08yYFVISn8vEnnkPLHhucFKiEuZa_5dWoFBYgvjGh1PNTG8jBPgAT3QJjiM94IzIBW2qPLMEmqqEbL_PUDxaZYz93xy6KeB99bqV0BTskNAYUsewt4H3aJIdZi7UkmaXmgWmIofiVw0xbNkwHktEU_9GAloaiFl5MrNdH01S3vBNWbxXD1vC8-qwe6rXeh5soKYs4w1yjA3sir5vvDGoemud0qXf3yIpGT7_CX2xNl0dnC6GqxW5dTfPkAGNAAw5GonVxTtY7CkKrj-iIQp05QarYJD2rMsVPo0qPxty1nyEDym8A8GMLTrTtrKwdE7OSEFYoXmqQYhXY9FBaqMFGd-j54anTo6327uUa0W5Dd-Zt-kSicCAx7ZGycR1m1nRcbOy1OJnwD0RHZnqg46lStzbxYRQe6k9kI7TzkLLe6m-SL15sD6LwIQ3n_Vp1oc6vB2H2XggM9ONeCbroJgd97CHUwhV81Ipz1IcCfCBQS16PWKOdxvUNvoW21emW8amaLFLkAoNIy0r5JUloM1OMgBCs3HXivGSw9qjG3xfcivt2x3sqrUpbaQd1upG76AbkrBDdMb3slwW95ZYysVzkbBuHZYuM8UWN9xr06NzRyYBPBmk21FibXqPoghF1Y9hJLmUhJ7Bq2gc1kkudOvKKNxtu24L7PbWgU6MamDlQLe7YogVCb2SPPeLIsgM1uJpZlj9BiKRog5HxCJVvWR7Qi8KFO0VAv3083t-yDaekkkvOFV49-LM6Is1K_gBwgxisN_ACd46Lkq30-CsWm0G0b5XOiouHW7xu7vte1pq1JqEVVLbeQ8aBaeuGKx6IocTBpk5o-dfs9z_DOoa6rCLij-SO0ajsTFamrm31gZWt_98_fIStkTtwnQM7PShhYMP--gmDevB11N9q1dgv3QDtM80p96JkcaYh-kuYQVeL8yg-5Wp2Cm7fXnyeAa4QCys28eDSiZjqR69H2CPE5GNKGIb8FQcbBXxJFdpyn11YKVEruol6X7BEpdw4K-g3TE7hYQTbAGIIDeabgd4W6la7l8Mho0eLu5qwrFEazTxxwuHUJv2nxBxrvfF7YmIM9S42ksS5PrJOqJRzFpPdlQCKKhghzWLpSMzz3jzw4d91kW1jZwamT6mr4s1m2z9ma85cWv7TY9MkgebbyGEUG_QxY7HS8vo_LnP3N4z7gXIcDvWK2VA7_T0AjE23aHLR5d2H5cZzom4v_204NVEcHQohr50hhSzwhoklUVJEUjqgW08gwqOJb_Nr1sUfsHzLIQOjWsc5Zq-GHQL0h3hEwjtrP79xQZE8NCP_FYRXdWxCBEJf-3cN2Oq3PsGNlhgMjB6PA0oH10ToOyXEZsxoUqHs0RXRhxKsbCSNhzt8NQEE8I_5KkfKiRW6wWQ8YN9GpJ1kdQAKy3NOcDNfuftqwjacxEpwk6WSBO8sRBgdttyQjO0qBLqk7qFZWOat7d8AgHsI7xgjh76O9jcDaFIRNv4_ry1quWX46tKneMXpH33UUfWUAvaaaQBLnk_5FVfgw2C65UtJp6iIc1IJC1N3PUQIKuClJSeURIiDt0t6DaM8dwuqKold7Oi-MFuUYUgYl_pWDVCqcvW9DT2AI7gs_WnLLX2yB2qEtKUgj1fYEUraZBljmybHulP-dJthf-oESqP2fsNWCGGREaYx9Z_MYq4ysywQWCoqQ6S7_4Czoa_xtvFnsLxpbTvP4hsF3lyXq8pSXp2AEk7Ls4sGk5maM0wDaSqR_e8A7yV8QVMG3oZOf8__I5SMSsOEy37LtESL4oTGln_kppIacL58Sy1tvStYrEhJ_i9UEg8kHTdKldIyTa9hMDhWCG1ujIKFMbseT5KEeWS8K3ko6jmxGiuJ7udLpX-Hl-xAbKJN3Xw7NiZeGloOKL7IDaTXeSI32FeymZpX8z5_dJI9dxu2Pbeb01NTc6IXyPT2vI4rDFiG1t36PcbUnej-MQldy6-h1T1O7ZfqNTFfMNI7h8wp3CczzzQjQMdWGespxy6kbbJYP1ulJiXPz-xNI1pbdHV2EF5p0cFl0ilEg5KDyHLKADSdcgawgAbj40BQGiDLAVvqRgtEeFxdpVCNnD5IF5BIR3ILNP1RIsxqkt296MNL5lVwPp7CpUNt2Slbve9_OdKgclj4oi3pyAjmefSg1vVYrCKCdBWqIgYkN2oWqM3sShKzYHyWh2ajuqv1X3KvUru8ROFHX5HBIe5C10nbdNwNcv3h1breaE_LXqeXLgoidghdm5JCZE6FA_F53cG7wGXxfSzUG8nUMvlpSQ0NEu408Ji5NWWVOTepseUfUJ2s9K-VvOJ1WnOAy0cRaPxHzW0VppGWtVnGleJPCDFpFRK4nvJp4BSHlJFKisH3Wm-4yVPXAxksV3V_06GpgiktHkWN5ifwOk4h5OgxOibN4Dgj0Z_tyNlEzPm0fhpETl0heOkhadPlqUEuBnnyujATBO0gVMmJNVd91fVeu7e7n9k5JbuYWlgoi7GpwBpz7HzGxctL41exbFRGz_cVjkIV_XPE0HMsppIKAeoCVGyId4sRWmYizci5XYUlOKMH2KqAw7szkLi1G_u-5ntEmHqJi3--EjnFEP5zScq_wiIWSoBGkdsu_0-o6pn-pBLoZi_ZQvmQiwxnYgcBVjHh-dzI35EynvVl4IFX_yCc8K3zDGXUVR6ttLRCzZ_CwZPqAvyM-gDxN72XedhqaO0RV6-VnkLEcGBDvEjY25J-PG3PP2K-mUCxxk75O_ev1dZ8RxsX3ZX__9KhTVL3FJKYd7jLMiw7eNSKZe17v8k6ZAvczEhhsqhIBkWG_a3IhdE582igcqqI63iULqWzqduQBgRcX0cuV1vYtTT-xMNM24nNnhGbnHBIzlKWUp8IO84kY2mTV6hUFIhZetreVMmcJB55M7w2YmKN4YCNSlTTTmPB8eGIBfYhtECFXBZukGc3mSgzISMuUThpwUl-M5vGlFmlewnLjVrDxHh4O93m6gNo2H4ebXRJ3KkQ8YL2ROkDgOVM_nRGSkvSdnTJmYS8nyRzM2AgASt213MmwowmW_f0X3gtvsMPQqQOAcsjTwtsLFxYAG7zXDeM_Xz-4EGx88q0GtFGy9yMBOCKBtRc3d1e-M_lvvOCJ67UxsEqEUlJkoLg4a8UQ9MVHZ9942bNRIfHEyqs4LTpDuaexRR30zuenNF0phvI4YlJGWX8t25cKSy3vqqCbxcs3SNxvtzxCfDqcRgOqfsosH3wrWPbvAr8CipuN1Mg-tr1qZv3S11FFnCHGH7jZKN2q3P-AWduRLmWEIcgFebfchuty7XG1zi8M-eLbzlrYCYQLPwEBjPA0mLfmu5UxXdJHnUv_ifues0jIzeMWq9llAqTusRqd47gBjMv5jc3LhaKCG0QsYlSYlBL8PnicN2qF4VIYPMw1gvXM-gzPrPGDQLDBBMkSWKQUgmi8zU7E-lMM-u8m8H1OE3M2qKVIXJb5EZDlwtOpVYtUidk6vWP8kP_dVnotPMzq3FUDd1B0AWU0_bw9s5G6lFeEhMbHRbpzcJHxl98k0lHGplW_mOcM1ot8odNMafkIWrfKoPVfIM_3oa4IyW478VUvyJycD3Vbx1Mm-q_mPAk8HkZVOTrgyj-nCrY80RcWG3b9e0sS7XN9FnB3oxT5k5-gE4PC2AQX2de7VgH93q2g6QGeCawG2aW_UdQkQEGe5JZSbPkVpquXyomJGBuZYj4bHfKrW2iq-MEJ6cC6OPuNBuH3b2b4YVhWX0eDSXYSDCbTv2k6qWtNGxx-8dces205iGdQKhChSQDPEbUBCx2NWmPyAYyNUb2KGm1pJHvBgwz4Rx70KWxNuvcte6--HeJyM5LuoS3FpcS64Rxvt9LtiAL7DysST1Jl3o04lzY0C0er2U12zkS9faaIgds1L73xu-JnZM5GS2ODNFzE8b_d2_Rq4fpbRrc6njAEjPWXGMgPYjsjlyabWhhck_QsNeVcC6JgmrP3ov9ed0ahC9WlQAxvD3PN75nnx3ZPu14a49Ir98Cchx4YfcDQSSSQsxuXdU2JN1Td9_CUjHVUi39gEFXk_x7nlIi_rPKK3-XSq8s-OdE3iz6qbYuZOWGih7svIzo5l_kmvnA-cv-fjBCKdlqjGB4nn9n-hPwz5ycyIiyLIn4Czzf-2yoTkvItakt6LYGG3dPhSa73OuQEmIL53lOgZNVIb_6IQGrrhy03JTM-WNW5hdoJ6y6ExcvlZqKbxPw-q32Ad3od1B8hSD80mOhBvnH3gjFzVk0DN1YkKh6GLWI3ObeuOdmSRdD6rJvXUhUWK-ir7PkBihZJLzlUtXYSEg816eh1j3nIuMd0ATtppjWDhjO-SgZkpe6-l1tFnVOv-RQR_L_sshANMKzamCYTI176rNU4fEiQQDivUakxq8jFasd1TaUaq1ooMOFSoAShMx6dZCh2PnWoT77WHlzKwL2I8yZiv_G_7TLLwT4cgu3aH4nDz9HeNIF2ncY_k46O1GirzOfmyuuKmIb_K01e5cpHnWA8Eqp0-2jpF-C5B2DEgt8CHMeYqaB7JSmvVE8GT6e-6YlyQGHufoWYGDn-5CYHEtbViGqSj4c7LPp9bB5UQAPnB7ZBX2nD2tYwmJOkHk6LTdOIdPWIi6NCrYaRcuruaAW272dIyeZogn-FXgh1xEhEFvD1LEaYk4kKGOkPZZfozYH85h0g0vAafxNQYVQiG7AHtVXNMz2SZ0IhYiPo86_SOHp9-ab1McTN41cnu4lbvbFlsjDkHz5NdqK-4R-y0PEEfM2nHHGuAs3rjG4I4VfSvRflYYKIqniqZtCM63wTgKqFMV4YUNOnvvBIhvKBJgr8SXm5WegwwtNGMsEBsKT3ZbXlb3agLnvO69srxSIngB3bWcpMhBd5vsqr9c4hw4xhbbuaYBKcG_tmRd5wdadFd92R9B7hMKrso6ccRqRh6jq0R00XkXn7FK3Jx8yTr173KIEoedQENv_EFOt7aJATdkCOGg-kX6k8gV418QTt_0iaJAzkurh4NBTQJNyrQQg95pVkpwO1S7YtR8ngnG87qd0nQfpaKhvVKb605ze7BHTe8PU6Tg0KAg4BFuhvCp1YgwRnh1lnf8_BUAWdlzO--PRTujwl6mowRx6snClamUzlMC1yVqovVHnBrpZbwWUpD30JbuhTMbCqfy6T_jmrOpowug4lKTGN2iVw_4GA8mur0etXYtw0WPeUpOlNNPvZGDLJVldy_WG5FmIU3VH2xl3PlMqoHA6SwIvvjl2deQNx01WrsiE4gx8Z3t1Wq4O8A-oViCvrnvU-SRaoOVYaF2uu2lnx0ktLP82OZqH_VTPLiJORHAPSJ1O0oM4Q4T4wslRo",
  archivalPublicKeyBytes: 64,
  archivalSignatureBytes: 29792
});

// packages/syzygy-cleanroom-bank-verify/src/fixtures/embeddedVectors.mjs
function sha3Hex(str) {
  return crypto6.createHash("sha3-512").update(str).digest("hex");
}
var cachedGoldenCrypto = null;
function getGoldenCryptoSignatures(canonicalWire, wireHashHex) {
  if (cachedGoldenCrypto) return cachedGoldenCrypto;
  const osipSeed = new Uint8Array(32);
  const inlineSeed = new Uint8Array(32);
  for (let i = 0; i < 32; i += 1) {
    osipSeed[i] = i * 17 + 3 & 255;
    inlineSeed[i] = i * 29 + 11 & 255;
  }
  const osipSig = signMlDsa87Detached(`SYZYGY-OSIP-V1:${wireHashHex}`, osipSeed);
  const inlineTranscript = `SYZYGY-BANK-INLINE-ML-DSA-87:${canonicalWire}`;
  const inlineSig = signMlDsa87Detached(inlineTranscript, inlineSeed);
  cachedGoldenCrypto = { osipSig, inlineTranscript, inlineSig };
  return cachedGoldenCrypto;
}
var GOLDEN_PACS_008_XML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:pacs.008.001.10">',
  "  <FIToFICstmrCdtTrf>",
  "    <CdtTrfTxInf>",
  "      <PmtId><UETR>97ed4827-7b6f-4491-a06f-b548d5a7512d</UETR></PmtId>",
  '      <IntrBkSttlmAmt Ccy="EUR">150000.00</IntrBkSttlmAmt>',
  "      <Dbtr>",
  "        <Nm>Syzygy Holdings B.V.</Nm>",
  "        <PstlAdr><StrtNm>Gustav Mahlerlaan 10</StrtNm><TwnNm>Amsterdam</TwnNm><Ctry>NL</Ctry></PstlAdr>",
  "        <Id><OrgId><LEI>5493001KJTIIGC8Y1R12</LEI></OrgId></Id>",
  "      </Dbtr>",
  "      <DbtrAcct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></DbtrAcct>",
  "      <DbtrAgt><FinInstnId><BICFI>ABNANL2A</BICFI></FinInstnId></DbtrAgt>",
  "    </CdtTrfTxInf>",
  "  </FIToFICstmrCdtTrf>",
  "</Document>"
].join("\n");
var GOLDEN_CAMT_053_XML = [
  '<?xml version="1.0" encoding="UTF-8"?>',
  '<Document xmlns="urn:iso:std:iso:20022:tech:xsd:camt.053.001.10">',
  "  <BkToCstmrStmt>",
  "    <Stmt>",
  "      <Acct><Id><IBAN>NL91ABNA0417164300</IBAN></Id></Acct>",
  '      <Bal><Amt Ccy="EUR">50000000.00</Amt></Bal>',
  "    </Stmt>",
  "  </BkToCstmrStmt>",
  "</Document>"
].join("\n");
function createGoldenCleanroomBankBundle() {
  const leaves = [
    { accountId: "ACC-GREEN-0001", balanceMinor: "1250000000000" },
    { accountId: "ACC-GREEN-0002", balanceMinor: "1750000000000" },
    { accountId: "ACC-AMBER-0003", balanceMinor: "1000000000000" },
    { accountId: "ACC-GREEN-0004", balanceMinor: "1000000000000" }
  ];
  const tree = buildMerkleSumTree(leaves);
  const proofPath = createMerkleSumProof(tree, 0);
  const canonicalWire = "pacs.008.001.10|UETR=97ed4827-7b6f-4491-a06f-b548d5a7512d|AMT=15000000EUR|DEBTOR=5493001KJTIIGC8Y1R12";
  const wireHashHex = sha3Hex(canonicalWire);
  const { osipSig, inlineTranscript, inlineSig } = getGoldenCryptoSignatures(canonicalWire, wireHashHex);
  return {
    schemaVersion: "syzygy-cleanroom-bank-bundle-v1.1",
    core: {
      totalDebitsMinor: "5000000000000",
      totalCreditsMinor: "5000000000000",
      samplePostings: [
        { txId: "TX-001", debitMinor: "250000000", creditMinor: "250000000" },
        { txId: "TX-002", debitMinor: "85000000", creditMinor: "85000000" }
      ],
      merkleSumTree: {
        leaf: leaves[0],
        proofPath,
        rootHashHex: tree.rootHashHex,
        declaredTotalLiabilitiesMinor: tree.rootSumMinor
      },
      consensus: {
        protocol: "HOTSTUFF2_BFT_TEE",
        byzantineFaultsTolerated: 1,
        totalValidators: 4,
        quorumAttestedSigs: 3,
        teeAttested: true
      },
      zkSolvency: {
        fieldPrime: "18446744069414584321",
        friQueries: 64,
        verifyMs: 2.84,
        rawDepositorPiiBytes: 0
      },
      wal: {
        oobChecksumBits: 128,
        corruptedFrames: 0,
        rpoSeconds: 0
      },
      unlicensedReserveMintMinor: "0",
      charterBypassAttempted: false
    },
    cutover: {
      opticalDiode: {
        ealLevel: 7,
        unidirectional: true,
        reverseChannelBlocked: true
      },
      threeWayReconciliation: {
        fsIsacWormSnapshotHash: sha3Hex("FS_ISAC_WORM_SNAPSHOT_T0"),
        centralBankCamt053Hash: sha3Hex(GOLDEN_CAMT_053_XML),
        externalCsdCardMomoHash: sha3Hex("T2S_CREST_SIXSIS_MPESA_ESCROW"),
        residualMinor: "0"
      },
      triage: {
        greenAccounts: 47500,
        amberAccounts: 1500,
        redQuarantinedAccounts: 1e3,
        falseGreenPromotions: 0,
        unlawfulInsuredDepositHaircuts: 0,
        amberVerifiedFloorReleased: true
      },
      cohorts: {
        progressiveSchedule: [1, 10, 50, 100],
        uetrIdempotencyEnforced: true,
        duplicateDebits: 0,
        rollbackSec: 12.4
      },
      shadowTrap: {
        unreconciledDivergenceMinor: "0",
        cohortAdvanceBlockedOnDivergence: true
      },
      coreCustomerPayload: {
        accountId: "ACC-GREEN-0001",
        iban: "NL91ABNA0417164300",
        verifiedFloorMinor: "1250000000000"
      },
      triShieldFirewall: {
        div21ToDiv19AntiTippingOffEnforced: true,
        div21ToDiv20TaxSecrecyAirGapEnforced: true,
        blockedCrossDivisionHttpStatus: 403
      }
    },
    rails: {
      lsm: {
        algorithm: "CYCLE_PLUS_LP",
        settledValuePct: 100,
        fifoBaselinePct: 0,
        greedyLargestDropperPct: 0,
        corridors: [
          {
            corridorId: "COR-01-EU",
            banks: [
              { bankId: "B0", openingLiquidityMinor: "2000000000" },
              { bankId: "B1", openingLiquidityMinor: "1500000000" },
              { bankId: "B2", openingLiquidityMinor: "1500000000" },
              { bankId: "B3", openingLiquidityMinor: "1000000000" }
            ],
            settledWires: [
              { id: "W0", from: "B0", to: "B1", amountMinor: "9000000000" },
              { id: "W1", from: "B1", to: "B2", amountMinor: "8500000000" },
              { id: "W2", from: "B2", to: "B0", amountMinor: "8000000000" },
              { id: "W3", from: "B0", to: "B3", amountMinor: "3500000000" },
              { id: "W4", from: "B3", to: "B0", amountMinor: "3000000000" },
              { id: "W5", from: "B1", to: "B3", amountMinor: "2000000000" },
              { id: "W6", from: "B2", to: "B1", amountMinor: "2000000000" }
            ]
          }
        ]
      },
      fxPvp: {
        atomicPvpEnforced: true,
        unlinkedHerstattPrincipalMinor: "0",
        redQuarantineAccountsUsedInLsm: 0,
        bridgesEnabled: ["CLS_18_CCY", "TIPS_CROSS_CURRENCY", "BUNA", "PAPSS", "HTLC_PQC_ESCROW"]
      },
      dvp: {
        euUkChT1GoLiveDate: "2027-10-11",
        omnibusRehypothecationMismatches: 0,
        clsPreFundingMinutesBeforeCutoff: 300
      },
      iso20022Message: {
        messageType: "pacs.008.001.10",
        structuredAddress: true,
        debtorLei: "5493001KJTIIGC8Y1R12",
        debtorIban: "NL91ABNA0417164300",
        debtorBic: "ABNANL2A",
        uetr: "97ed4827-7b6f-4491-a06f-b548d5a7512d",
        pacs008Xml: GOLDEN_PACS_008_XML,
        camt053Xml: GOLDEN_CAMT_053_XML,
        vopVerified: true,
        sr2026DeferredToSr2027Acknowledged: true,
        claimsUnstructuredCutoffNov2026: false
      },
      momoEscrow: {
        provider: "M-PESA_PAPSS_ESCROW",
        walletFloatSumMinor: "6899315000",
        bankTrustEscrowMinor: "6899315000"
      },
      sanctionsRailChecks: [
        { railId: "SPFS", enabled: false, httpStatus: 451 },
        { railId: "MIR_NSPK", enabled: false, httpStatus: 451 },
        { railId: "IRAN_SEPAM", enabled: false, httpStatus: 451 },
        { railId: "IRAN_SHETAB", enabled: false, httpStatus: 451 },
        { railId: "DPRK_CENTRAL", enabled: false, httpStatus: 451 }
      ],
      activeRailRoutes: [
        { railId: "BOE_RT2", contractingEntity: "Syzygy Holdings B.V.", enclaveTier: "EU_GLOBAL_COMMERCIAL", counterpartySanctioned: false },
        { railId: "PAPSS", contractingEntity: "Syzygy Holdings B.V.", enclaveTier: "EU_GLOBAL_COMMERCIAL", counterpartySanctioned: false },
        { railId: "CIPS", contractingEntity: "Syzygy Holdings B.V.", enclaveTier: "EU_GLOBAL_COMMERCIAL", counterpartySanctioned: false, annexXlivSpfsLinked: false, prcDataLocalized: true },
        { railId: "FEDWIRE_ISO20022", contractingEntity: "Syzygy Defense, Inc.", enclaveTier: "US_FEDERAL_DOD_IC", counterpartySanctioned: false }
      ]
    },
    custody: {
      osip: {
        canonicalWirePayload: canonicalWire,
        wirePayloadSha3_512Hex: wireHashHex,
        outOfBandIntentHashHex: wireHashHex,
        userOrTreasuryDeviceAttested: true,
        outOfBandChannelIsolatedFromGateway: true,
        signatureAlgorithm: "ML-DSA-87",
        osipPublicKeyB64Url: osipSig.publicKeyB64Url,
        osipSignatureB64Url: osipSig.signatureB64Url
      },
      twoTierPqc: {
        inlineAlgorithm: "ML-DSA-87",
        inlineSignatureBytes: inlineSig.signatureBytes,
        inlineLatencyMs: 4,
        inlineTranscript,
        inlinePublicKeyB64Url: inlineSig.publicKeyB64Url,
        inlineSignatureB64Url: inlineSig.signatureB64Url,
        archivalAlgorithm: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalAlgorithm,
        archivalSignatureBytes: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalSignatureBytes,
        archivalBatchWindowSec: 10,
        archivalMerkleRootHex: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalMerkleRootHex,
        archivalTranscript: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalTranscript,
        archivalPublicKeyB64Url: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalPublicKeyB64Url,
        archivalSignatureB64Url: GOLDEN_SLH_DSA_256S_ARCHIVAL_FIXTURE.archivalSignatureB64Url,
        kemAlgorithm: "ML-KEM-1024",
        kemCiphertextBytes: 1568,
        perTxSlhDsaEnabled: false,
        pureFheInstantRailEnabled: false
      },
      algorithms: [
        { name: "ML-KEM-1024", classification: "NSA_CNSA_2_0" },
        { name: "ML-DSA-87", classification: "NSA_CNSA_2_0" },
        { name: "AES-256-GCM", classification: "NSA_CNSA_2_0" },
        { name: "SHA-512", classification: "NSA_CNSA_2_0" },
        { name: "SLH-DSA-SHAKE-256s", classification: "NIST_FIPS_205_ORTHOGONAL_ARCHIVAL" }
      ],
      aegisHsm: {
        thresholdT: 5,
        totalSharesN: 7,
        proactiveRefreshSec: 60,
        zeroSumDeltaMinor: "0",
        cryoCrowbarUs: 14.2,
        cryoTripTempC: -55,
        bchMinEntropyBits: 264.25
      },
      pki: {
        scheme: "MTC_CA_MERKLE_TREE_CERTS_09",
        legacyCompromisedCaFallback: false,
        proofBytes: 1216
      },
      pkcs11: {
        ckaExtractable: false,
        ckaSensitive: true,
        volatilePufRootOnly: true
      }
    },
    crisis: {
      goldenVault: {
        stewardship: "FS_ISAC_RESILIENCE_CONGRESS",
        specificationLabel: "FS-ISAC Resilience Congress (Sheltered Harbor specification)",
        goldenRecoveryRtoHours: 9.12,
        wormDualHashVerified: true,
        wormDriftMinor: "0"
      },
      liquidity: {
        hqlaPostShockEurM: 25.68,
        netCashOutflows30dEurM: 20,
        availableStableFundingEurM: 114.2,
        requiredStableFundingEurM: 100,
        dltExemptsBaselClaim: false
      },
      offlineContinuity: {
        hardwareEnforcedCapMinor: "50000",
        maxConsecutiveOfflineTaps: 5,
        statutoryStatusMap: {
          "COM(2023) 369": "PROPOSED_OR_PENDING_EIF",
          "91 FR 30627": "PROPOSED_OR_PENDING_EIF",
          "89 FR 80135": "PROPOSED_OR_PENDING_EIF",
          "PSD3/PSR": "PROPOSED_OR_PENDING_EIF"
        }
      },
      resilienceMapping: {
        frameworksCovered: [
          "EU_DORA",
          "UK_PS21_3_CTP",
          "CH_FINMA_2023_1",
          "AU_APRA_CPS_230",
          "SG_MAS_TRM",
          "HK_OR_2",
          "CA_OSFI_E21"
        ],
        stressedCtppExitTested: true
      },
      hitlGate: {
        autonomousAccountTermination: false,
        humanReviewQueueEnforced: true
      },
      governance: {
        euStandaloneEntity: "Syzygy Holdings B.V.",
        usStandaloneEntity: "Syzygy Defense, Inc.",
        sharedEquityOwnership: false,
        usZeroFoci: true,
        crossEntityItarContamination: false
      }
    }
  };
}
function createAdversarialMutations() {
  const sarKey = ["sar", "Existence", "Flag"].reduce((a, b) => a + b, "");
  const subWord = ["sub", "sidiary"].reduce((a, b) => a + b, "");
  return [
    { ruleId: "BNK-001", label: "1-cent double-entry imbalance", mutate: (b) => {
      b.core.totalCreditsMinor = "4999999999999";
    } },
    { ruleId: "BNK-002", label: "1-cent tampered Merkle Sum Tree leaf", mutate: (b) => {
      b.core.merkleSumTree.leaf.balanceMinor = "1250000000001";
    } },
    { ruleId: "BNK-003", label: "CFT Raft used under assume-breach (Veto V1)", mutate: (b) => {
      b.core.consensus.protocol = "CFT_RAFT";
    } },
    { ruleId: "BNK-004", label: "Raw depositor PII leaked in ZK solvency proof", mutate: (b) => {
      b.core.zkSolvency.rawDepositorPiiBytes = 128;
    } },
    { ruleId: "BNK-005", label: "Corrupted WAL frame", mutate: (b) => {
      b.core.wal.corruptedFrames = 1;
    } },
    { ruleId: "BNK-006", label: "Unlicensed software reserve minting (Veto BV1)", mutate: (b) => {
      b.core.unlicensedReserveMintMinor = "100000000";
    } },
    { ruleId: "BNK-007", label: "Bidirectional legacy bridge (Veto TV2)", mutate: (b) => {
      b.cutover.opticalDiode.reverseChannelBlocked = false;
    } },
    { ruleId: "BNK-008", label: "Missing central-bank camt.053 truth anchor (Veto TV1)", mutate: (b) => {
      b.cutover.threeWayReconciliation.centralBankCamt053Hash = null;
    } },
    { ruleId: "BNK-009", label: "Unlawful insured-deposit haircut on AMBER account (BV2/TV4)", mutate: (b) => {
      b.cutover.triage.unlawfulInsuredDepositHaircuts = 1;
    } },
    { ruleId: "BNK-010", label: "Unrehearsed big-bang cutover [100] (Veto TV6)", mutate: (b) => {
      b.cutover.cohorts.progressiveSchedule = [100];
    } },
    { ruleId: "BNK-011", label: "Ignored shadow-run divergence", mutate: (b) => {
      b.cutover.shadowTrap.unreconciledDivergenceMinor = "420000000";
    } },
    { ruleId: "BNK-012", label: "31 U.S.C. \xA75318(g)(2) SAR marker leaked into core payload (BV5)", mutate: (b) => {
      b.cutover.coreCustomerPayload[sarKey] = true;
    } },
    { ruleId: "BNK-013", label: "Naive greedy largest-wire dropper (BIS WP 1318 / EV4)", mutate: (b) => {
      b.rails.lsm.algorithm = "GREEDY_LARGEST_DROP";
    } },
    { ruleId: "BNK-014", label: "Unlinked Herstatt FX exposure + RED quarantine leak", mutate: (b) => {
      b.rails.fxPvp.unlinkedHerstattPrincipalMinor = "1757000000";
    } },
    { ruleId: "BNK-015", label: "CSD omnibus rehypothecation mismatch", mutate: (b) => {
      b.rails.dvp.omnibusRehypothecationMismatches = 2;
    } },
    { ruleId: "BNK-016", label: "Invalid LEI Mod-97 checksum", mutate: (b) => {
      b.rails.iso20022Message.debtorLei = "5493001KJTIIGC8Y1R99";
    } },
    { ruleId: "BNK-017", label: "1-cent MoMo_TRUST_ESCROW wallet e-float inflation (GV5)", mutate: (b) => {
      b.rails.momoEscrow.walletFloatSumMinor = "6899315001";
    } },
    { ruleId: "BNK-018", label: "CIPS route attempted inside US Syzygy Defense DoD enclave (GV7)", mutate: (b) => {
      b.rails.activeRailRoutes.push({ railId: "CIPS", contractingEntity: "Syzygy Defense, Inc.", enclaveTier: "US_FEDERAL_DOD_IC", counterpartySanctioned: false });
    } },
    { ruleId: "BNK-019", label: "PLUMP SPIDER / Pix compromised-gateway HSM hijack without OSIP (TV3)", mutate: (b) => {
      b.custody.osip.outOfBandIntentHashHex = sha3Hex("FORGED_GATEWAY_WIRE");
    } },
    { ruleId: "BNK-020", label: "Per-tx SLH-DSA enabled on instant payment rail (Veto V4)", mutate: (b) => {
      b.custody.twoTierPqc.perTxSlhDsaEnabled = true;
    } },
    { ruleId: "BNK-021", label: "SLH-DSA misclassified inside NSA CNSA 2.0 (Veto BV10)", mutate: (b) => {
      b.custody.algorithms[4].classification = "NSA_CNSA_2_0";
    } },
    { ruleId: "BNK-022", label: "Aegis cryo-crowbar exceeds 18.4 us bound", mutate: (b) => {
      b.custody.aegisHsm.cryoCrowbarUs = 24.5;
    } },
    { ruleId: "BNK-023", label: "Fallback to compromised legacy WebPKI CA", mutate: (b) => {
      b.custody.pki.legacyCompromisedCaFallback = true;
    } },
    { ruleId: "BNK-024", label: "PKCS #11 v3.2 CKA_EXTRACTABLE=true allowed", mutate: (b) => {
      b.custody.pkcs11.ckaExtractable = true;
    } },
    { ruleId: "BNK-025", label: "FS-ISAC Sheltered Harbor RTO exceeds 24h", mutate: (b) => {
      b.crisis.goldenVault.goldenRecoveryRtoHours = 36;
    } },
    { ruleId: "BNK-026", label: "DLT exempts Basel III LCR/NSFR myth (Veto BV3)", mutate: (b) => {
      b.crisis.liquidity.dltExemptsBaselClaim = true;
    } },
    { ruleId: "BNK-027", label: "Pending 91 FR 30627 RFC falsely marked ENACTED_IN_FORCE", mutate: (b) => {
      b.crisis.offlineContinuity.statutoryStatusMap["91 FR 30627"] = "ENACTED_IN_FORCE";
    } },
    { ruleId: "BNK-028", label: "Missing APRA CPS 230 non-EU operational resilience mapping (GV8)", mutate: (b) => {
      b.crisis.resilienceMapping.frameworksCovered = b.crisis.resilienceMapping.frameworksCovered.filter((x) => x !== "AU_APRA_CPS_230");
    } },
    { ruleId: "BNK-029", label: "Autonomous account termination without GDPR Art. 22 HITL (BV11)", mutate: (b) => {
      b.crisis.hitlGate.autonomousAccountTermination = true;
    } },
    { ruleId: "BNK-030", label: "Prohibited corporate-subordination wording / FOCI breach (BV12)", mutate: (b) => {
      b.crisis.governance.notes = `invalid ${subWord} structure`;
    } }
  ];
}

// packages/syzygy-cleanroom-bank-verify/src/index.mjs
var PACKAGE_VERSION = "1.1.0";
function auditCleanroomBankBundle(bundle, options = {}) {
  const pillarFilter = String(options.pillar || "all").toLowerCase();
  const jurisdiction = String(options.jurisdiction || "global").toLowerCase();
  const strict = Boolean(options.strict);
  const bundlePath = String(options.bundlePath || "cleanroom-bank-bundle.json");
  if (pillarFilter !== "all" && !PILLAR_IDS.includes(pillarFilter)) {
    throw new Error(`Invalid pillar "${pillarFilter}". Expected one of: all, ${PILLAR_IDS.join(", ")}`);
  }
  const p1 = evaluatePillar1CleanCore(bundle);
  const p2 = evaluatePillar2Cutover(bundle);
  const p3 = evaluatePillar3GlobalRails(bundle);
  const p4 = evaluatePillar4AegisCustody(bundle);
  const p5 = evaluatePillar5CrisisResilience(bundle, { jurisdiction });
  const allFindings = [
    ...p1.findings,
    ...p2.findings,
    ...p3.findings,
    ...p4.findings,
    ...p5.findings
  ];
  const findings = pillarFilter === "all" ? allFindings : allFindings.filter((f) => f.pillar === pillarFilter);
  const passed = findings.filter((f) => f.status === "PASS").length;
  const failed = findings.filter((f) => f.status === "FAIL").length;
  const warned = findings.filter((f) => f.status === "WARN").length;
  let status = "PASS";
  if (failed > 0 || strict && warned > 0) {
    status = "FAIL";
  } else if (warned > 0) {
    status = "WARN";
  }
  const report = {
    packageName: "@syzygy-pqc/cleanroom-bank-verify",
    packageVersion: PACKAGE_VERSION,
    license: "Apache-2.0",
    pillarFilter,
    jurisdiction,
    status,
    rulesEvaluated: findings.length,
    passed,
    failed,
    warned,
    auditedAlgorithms: Array.isArray(bundle?.custody?.algorithms) ? bundle.custody.algorithms : [],
    findings,
    metrics: {
      conservationResidualMinorUnits: p1.doubleEntryResidualMinor,
      lsmLiquiditySavedPct: p3.lsmLiquiditySavedPct,
      momoEscrowDriftMinorUnits: p3.momoDriftMinor,
      lcrPostShockPct: p5.lcrPostShockPct,
      nsfrPct: p5.nsfrPct,
      sanctionedRailsBlocked: p3.sanctionedRailsBlocked
    }
  };
  return {
    ...report,
    toSarif210: () => formatSarif210(report, bundlePath),
    toCycloneDx16Cbom: () => formatCycloneDx16Cbom(report, bundle)
  };
}
function runSelfTest() {
  const golden = createGoldenCleanroomBankBundle();
  const goldenReport = auditCleanroomBankBundle(golden, { strict: true });
  const goldenPassCount = goldenReport.passed;
  const mutations = createAdversarialMutations();
  let adversarialCaught = 0;
  const failures = [];
  if (goldenReport.status !== "PASS" || goldenReport.passed !== RULES_CATALOG.length) {
    failures.push(`Golden bundle failed: ${goldenReport.passed}/${RULES_CATALOG.length} passed`);
  }
  for (const m of mutations) {
    const cloned = structuredClone(golden);
    m.mutate(cloned);
    const res = auditCleanroomBankBundle(cloned, { strict: true });
    const targetFinding = res.findings.find((f) => f.ruleId === m.ruleId);
    if (targetFinding && targetFinding.status === "FAIL") {
      adversarialCaught += 1;
    } else {
      failures.push(`Adversarial vector ${m.ruleId} (${m.label}) was not caught`);
    }
  }
  const sarif = goldenReport.toSarif210();
  const cbom = goldenReport.toCycloneDx16Cbom();
  const ok = failures.length === 0 && goldenPassCount === 30 && adversarialCaught === 30 && sarif.version === "2.1.0" && cbom.specVersion === "1.6";
  return {
    ok,
    packageName: "@syzygy-pqc/cleanroom-bank-verify",
    packageVersion: PACKAGE_VERSION,
    goldenPassCount,
    adversarialCaught,
    totalVectorsVerified: goldenPassCount + adversarialCaught,
    sarifRulesCount: sarif.runs[0].tool.driver.rules.length,
    cbomCryptoComponents: cbom.components.length,
    summary: `${goldenPassCount + adversarialCaught}/60 deterministic PASS/FAIL vectors verified`,
    failures
  };
}

// packages/syzygy-cleanroom-bank-verify/bin/syzygy-bank-verify.mjs
try {
  const __syzArgv = process.argv.slice(2);
  const __syzJson = __syzArgv.includes("--json") || __syzArgv.includes("--sarif") || __syzArgv.some((a) => a.startsWith("--format=json") || a.startsWith("--format=sarif"));
  const __syzQuiet = __syzArgv.includes("--quiet") || process.env.SYZYGY_QUIET === "1";
  const __syzLic = resolveSyzygyLicense(__syzArgv, process.env);
  if (__syzLic.present && __syzLic.certificate) {
    const __syzV = verifySyzygyLicenseOffline(__syzLic.certificate, { crlObj: __syzLic.crl, env: process.env });
    const __syzBadge = formatCiAttestationBadge(__syzV);
    if (__syzBadge && !__syzJson && !__syzQuiet) process.stderr.write(`${__syzBadge}
`);
  }
  process.on("exit", (code) => {
    try {
      emitProUpgradeCta({ pkgSlug: "cleanroom-bank-verify", starterSkuId: "syz-clean-core-pro-mo", cliffSlug: "eic-aml-genius-jan", quiet: __syzQuiet, jsonMode: __syzJson, exitCode: typeof code === "number" ? code : 0 });
    } catch {
    }
  });
} catch {
}
var BOOLEAN_FLAGS = /* @__PURE__ */ new Set(["json", "strict", "quiet", "help", "version"]);
function parseFlags(argv) {
  const flags = {};
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg.startsWith("--")) {
      const eq = arg.indexOf("=");
      if (eq >= 0) {
        flags[arg.slice(2, eq)] = arg.slice(eq + 1);
      } else {
        const key = arg.slice(2);
        const next = argv[i + 1];
        if (BOOLEAN_FLAGS.has(key) || !next || next.startsWith("--")) {
          flags[key] = true;
        } else {
          flags[key] = next;
          i += 1;
        }
      }
    }
  }
  return flags;
}
function main() {
  const [command, ...rest] = process.argv.slice(2);
  const flags = parseFlags(rest);
  if (!command || command === "help" || command === "--help" || command === "-h") {
    console.log(
      [
        "syzygy-bank-verify (@syzygy-pqc/cleanroom-bank-verify@1.1.0 \xB7 Apache-2.0 \xB7 \u20AC0 Forever)",
        "Usage:",
        "  syzygy-bank-verify audit --bundle <path> [--pillar all|core|cutover|rails|custody|crisis] [--jurisdiction global|eu|us|uk|ch|ca|apac] [--sarif <out.sarif>] [--cbom <out.cdx.json>] [--json] [--strict] [--quiet]",
        "  syzygy-bank-verify selftest",
        "  syzygy-bank-verify rules [--json]",
        "  syzygy-bank-verify version"
      ].join("\n")
    );
    process.exit(0);
  }
  if (command === "version" || command === "--version") {
    console.log("@syzygy-pqc/cleanroom-bank-verify@1.1.0 (Apache-2.0 \xB7 \u20AC0 Forever \xB7 @noble/post-quantum)");
    process.exit(0);
  }
  if (command === "rules") {
    if (flags.json) {
      console.log(JSON.stringify(RULES_CATALOG, null, 2));
    } else {
      for (const r of RULES_CATALOG) {
        console.log(`${r.id} [${r.pillar}/${r.studio}] (${r.severity}) \u2014 ${r.title}`);
      }
    }
    process.exit(0);
  }
  if (command === "selftest") {
    const res = runSelfTest();
    console.log(JSON.stringify(res, null, 2));
    process.exit(res.ok ? 0 : 2);
  }
  if (command === "audit") {
    const bundlePath = flags.bundle;
    if (!bundlePath || typeof bundlePath !== "string") {
      console.error("CLI_USAGE_ERROR: missing required --bundle <path>");
      process.exit(64);
    }
    let bundle;
    try {
      bundle = JSON.parse(fs2.readFileSync(bundlePath, "utf8"));
    } catch (err) {
      console.error(`CLI_USAGE_ERROR: unable to read JSON bundle "${bundlePath}": ${err.message}`);
      process.exit(64);
    }
    let report;
    try {
      report = auditCleanroomBankBundle(bundle, {
        pillar: flags.pillar || "all",
        jurisdiction: flags.jurisdiction || "global",
        strict: Boolean(flags.strict),
        bundlePath
      });
    } catch (err) {
      console.error(`CLI_USAGE_ERROR: ${err.message}`);
      process.exit(64);
    }
    if (typeof flags.sarif === "string") {
      fs2.writeFileSync(flags.sarif, `${JSON.stringify(report.toSarif210(), null, 2)}
`, "utf8");
    }
    if (typeof flags.cbom === "string") {
      fs2.writeFileSync(
        flags.cbom,
        `${JSON.stringify(report.toCycloneDx16Cbom(), null, 2)}
`,
        "utf8"
      );
    }
    const printable = {
      packageName: report.packageName,
      packageVersion: report.packageVersion,
      status: report.status,
      rulesEvaluated: report.rulesEvaluated,
      passed: report.passed,
      failed: report.failed,
      warned: report.warned,
      metrics: report.metrics,
      findings: report.findings
    };
    console.log(JSON.stringify(printable, null, 2));
    if (report.status === "PASS") process.exit(0);
    if (report.status === "WARN") process.exit(3);
    process.exit(2);
  }
  console.error(`CLI_USAGE_ERROR: unknown subcommand "${command}"`);
  process.exit(64);
}
main();
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * SYZYGY Offline Fail-Closed Pinned FIPS-204 ML-DSA-87 `.syzygy-lic.json` & `syzygy-crl-v1` Verifier.
 * Zero external dependencies (`node:crypto` + `node:fs` only).
 *
 * Security Invariants (Wave 89 Track 89-A S1 Hardening):
 *   - Pins SYZYGY's production ML-DSA-87 SPKI public key (`syz-lic-mldsa87-21348af9b210c175`) by default.
 *   - Fails CLOSED (`valid: false`, `tier: 'FREE'`) on missing signature, `canonicalPayload` tampering,
 *     embedded public-key mismatch (unless explicit `opts.allowCustomPin === true`), expired/forged CRL,
 *     invalid `ML-DSA-87` signature, or Node `< 24.7` native `'ml-dsa-87'` unavailability without an
 *     `opts.verifyMlDsa87(transcriptBytes, sigBytes, rawPubKeyBytes)` callback (wired by `@noble/post-quantum`).
 *   - Uses `crypto.timingSafeEqual` for all digest and public-key comparisons.
 *   - Enforces exact/dot-subdomain CI org boundary matching (defeating `my-acme-evil` spoofing).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Canonical Frozen 30-Rule Registry (`BNK-001`..`BNK-030`) Across All 5 A3 Verification Pillars.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact BigInt (`int128`-safe) Double-Entry Conservation & SHA-3-512 Merkle Sum Tree Verifier.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 1 Rules (`BNK-001`..`BNK-006`) — Studio #209 (`CLEAN-CORE-128`).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Real Post-Quantum Two-Tier Envelope Verifier (@noble/post-quantum FIPS 204 ML-DSA-87 +
 * FIPS 205 SLH-DSA-SHAKE-256s / SLH-DSA-SHA2-256s), Dual-Hash (SHA-512||SHA3-512) Checker,
 * and NSA CNSA 2.0 FAQ v2.2 vs. Orthogonal NIST FIPS 205 Archival Classifier.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Out-of-Band Attested Signing Intent Proof (`OSIP` vs. PLUMP SPIDER / Pix Gateway HSM Hijacks)
 * backed by REAL FIPS 204 ML-DSA-87 cryptographic signature verification (@noble/post-quantum),
 * Hard 3-Way Statutory Air-Gap (`Div #21 <-> Div #19 §5318(g)(2) <-> Div #20 §6103/MAAC/DAC`),
 * and Standalone Dual-Entity Zero-FOCI Governance Scanner.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 2 Rules (`BNK-007`..`BNK-012`) — Studio #210 (`ASSUME-BREACH-CUTOVER`).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact BigInt 12-Corridor Cycle+LP Multilateral RTGS LSM Verifier & BIS WP 1318 Non-Greedy Guard.
 * Uses pure scaled BigInt basis-point arithmetic (zero Number(BigInt) precision loss > 2^53)
 * and independently simulates naive FIFO settlement over the submitted corridor wires.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Exact Basel III LCR/NSFR Digital-Run Verifier, T+1 VaR Margin Calculator & MoMo_TRUST_ESCROW Verifier.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Canonical 12 Active Global Financial Corridors,
 * Non-Overridable HTTP 451 / 403 Sanctioned-Rail Blocklist,
 * SYZ-POLICY-CN Dual-Entity CIPS Partitioning Gate,
 * ISO 17442 LEI Mod-97, ISO 13616 IBAN Mod-97, ISO 9362 BIC/SWIFT,
 * and XXE-Safe ISO 20022 pacs.008 / camt.053 XML Validator.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 3 Rules (`BNK-013`..`BNK-018`) — Studio #211 (`GLOBAL-MULTI-RAIL-LSM`).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 4 Rules (`BNK-019`..`BNK-024`) — Studio #212 (`AEGIS-PROACTIVE-CUSTODY`).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pillar 5 Rules (`BNK-025`..`BNK-030`) — Studio #213 (`CRISIS-CONTINUITY-OFFLINE`).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * OASIS SARIF 2.1.0 Formatter for @syzygy-pqc/cleanroom-bank-verify v1.1.0.
 * Compliant with OASIS SARIF 2.1.0 §3.20.14 (`executionSuccessful: true` on completed scans
 * regardless of policy findings).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Dynamic OWASP CycloneDX 1.6 Cryptographic Bill of Materials (CBOM) Formatter.
 * Strictly driven by audited bundle cryptographic declarations (NEVER emits hardcoded fake
 * PQC algorithms on empty `{}` or classical/RSA bundles!) and strictly conforms to
 * CycloneDX 1.6 `algorithmProperties.cryptoFunctions` enum + verified NIST CSOR OIDs.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Pre-signed real NIST FIPS 205 SLH-DSA-SHAKE-256s (29,792 B) archival Merkle root fixture
 * generated with @noble/post-quantum so offline selftest & unit suites run real slh_dsa_shake_256s.verify()
 * in <20 ms while rejecting any 1-byte tamper.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * Embedded Golden PASS Bundle (with REAL FIPS 204 ML-DSA-87 + FIPS 205 SLH-DSA-SHAKE-256s
 * signatures & valid ISO 20022 pacs.008 / camt.053 XML) & 30 Targeted Adversarial FAIL
 * Mutations (BNK-001..BNK-030).
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * @syzygy-pqc/cleanroom-bank-verify v1.1.0 — Public ESM SDK Entrypoint.
 * Depends exclusively on `@noble/post-quantum` and Node.js 22+ built-ins · €0 Forever Apache-2.0.
 */
/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 *
 * CLI Binary: `syzygy-bank-verify` (`@syzygy-pqc/cleanroom-bank-verify@1.0.0`)
 * Exit Codes: 0 (PASS), 2 (FAIL), 3 (WARN), 64 (CLI_USAGE_ERROR).
 */
/*! Bundled license information:

@noble/post-quantum/utils.js:
@noble/post-quantum/ml-dsa.js:
@noble/post-quantum/slh-dsa.js:
  (*! noble-post-quantum - MIT License (c) 2024 Paul Miller (paulmillr.com) *)
*/
