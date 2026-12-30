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

export const GLOBAL_CORRIDOR_MATRIX = Object.freeze([
  { id: 'COR-01-EU', region: 'Eurozone', rails: ['TARGET2', 'TIPS', 'T2S'], csdCycle: 'T+1_2027-10-11', resilience: 'EU_DORA' },
  { id: 'COR-02-US', region: 'United States', rails: ['FEDWIRE_ISO20022', 'FEDNOW_10M', 'CHIPS'], csdCycle: 'T+1_LIVE_2024', resilience: 'FS_ISAC_RESILIENCE_CONGRESS_NYDFS_500' },
  { id: 'COR-03-UK', region: 'United Kingdom', rails: ['BOE_RT2', 'CHAPS', 'FASTER_PAYMENTS', 'RPIB'], csdCycle: 'T+1_2027-10-11', resilience: 'UK_PS21_3_CTP' },
  { id: 'COR-04-CH', region: 'Switzerland', rails: ['SNB_SIC5_RTGS', 'SNB_SIC5_IP', 'SIX_SIS'], csdCycle: 'T+1_2027-10-11', resilience: 'CH_FINMA_2023_1' },
  { id: 'COR-05-NORDIC', region: 'Nordics', rails: ['TIPS_CROSS_CURRENCY', 'RIX_INST', 'TIPS_DKK', 'SWISH', 'VIPPS', 'NICS'], csdCycle: 'T+1_2027-10-11', resilience: 'EU_DORA_EEA' },
  { id: 'COR-06-CA', region: 'Canada', rails: ['LYNX', 'RTR_PHASED_ROLLOUT', 'INTERAC', 'CDS'], csdCycle: 'T+1_LIVE_2024', resilience: 'CA_OSFI_E21' },
  { id: 'COR-07-JP-KR', region: 'Japan & South Korea', rails: ['BOJ_NET', 'ZENGIN', 'JASDEC', 'BOK_WIRE_PLUS', 'KFTC', 'PROJECT_HANGANG'], csdCycle: 'T+2_EQUITIES_T+1_BONDS', resilience: 'JFSA_BOK_FSC' },
  { id: 'COR-08-SG-IN', region: 'Singapore, ASEAN & India', rails: ['MEPS_PLUS', 'FAST', 'PAYNOW_GEN2', 'BIS_NEXUS_NGP', 'RBI_RTGS', 'NPCI_UPI', 'NSDL_CDSL_CCIL'], csdCycle: 'T+1_AND_OPTIONAL_T+0', resilience: 'SG_MAS_TRM_RBI' },
  { id: 'COR-09-AU-NZ', region: 'Australia & New Zealand', rails: ['RBA_RITS', 'NPP_PAYID_PAYTO', 'ASX_CHESS_REL2', 'RBNZ_ESAS'], csdCycle: 'T+2', resilience: 'AU_APRA_CPS_230' },
  { id: 'COR-10-HK-CN', region: 'Hong Kong & Partitioned China', rails: ['HKMA_CHATS_4CCY', 'HK_FPS', 'ENSEMBLE_TX_24_7', 'CIPS_POLICY_GATED'], csdCycle: 'T+2_HK_T+0_T+1_CN', resilience: 'HK_OR_2_SYZ_POLICY_CN' },
  { id: 'COR-11-LATAM', region: 'Latin America', rails: ['BCB_STR', 'PIX_SPI', 'PIX_AUTOMATICO', 'DREX', 'BANXICO_SPEI_DIMO', 'COLOMBIA_BRE_B', 'LBTR', 'TRANSFERENCIAS_3_0'], csdCycle: 'T+1_MX_T+2_BR', resilience: 'BCB_4893_BANXICO_HSM' },
  { id: 'COR-12-MENA-AF', region: 'MENA, GCC & Africa', rails: ['UAEFTS', 'AANI', 'DIGITAL_DIRHAM', 'SARIE', 'MADA', 'BUNA', 'AFAQ', 'ZAHAV', 'TR_FAST_300K', 'INSTAPAY', 'PAPSS_24_CBS', 'SAMOS', 'SADC_RTGS', 'PAYSHAP', 'NIBSS_NIP', 'KEPSS', 'MPESA_MOMO', 'PESALINK', 'STAR_UEMOA', 'SYGMA', 'SRBM'], csdCycle: 'T+2_TO_T+3', resilience: 'SAMA_CBUAE_SARB_PEM' },
]);

export const SANCTIONED_RAIL_BLOCKLIST = Object.freeze({
  SPFS: {
    httpStatus: 451,
    code: 'SANCTIONS_RAIL_HARD_BLOCKED',
    authority: 'EU Council Reg (EU) No 833/2014 Art. 5ac & Annex XLIV (14th package onwards) + US OFAC EO 14024/14114',
  },
  MIR_NSPK: {
    httpStatus: 451,
    code: 'SANCTIONS_RAIL_HARD_BLOCKED',
    authority: 'US OFAC SDN (23 Feb 2024) + EU/UK Russia Sanctions + Mir-Shetab bridge prohibition',
  },
  IRAN_SEPAM: {
    httpStatus: 451,
    code: 'SANCTIONS_RAIL_HARD_BLOCKED',
    authority: 'US OFAC ITSR (31 CFR Part 560) + EU Iran Restrictive Measures + UNSC',
  },
  IRAN_SHETAB: {
    httpStatus: 451,
    code: 'SANCTIONS_RAIL_HARD_BLOCKED',
    authority: 'US OFAC ITSR (31 CFR Part 560) + EU Iran Restrictive Measures + Mir-Shetab link',
  },
  DPRK_CENTRAL: {
    httpStatus: 451,
    code: 'SANCTIONS_RAIL_HARD_BLOCKED',
    authority: 'UNSC Resolutions 1718 / 2375 / 2397 + EU Reg (EU) 2017/1509 + US OFAC 31 CFR Part 510',
  },
});

const PARTITIONED_PRC_RAILS = new Set(['CIPS', 'CNAPS2', 'MBRIDGE', 'ECNY_CBETS']);

export function evaluateRailPolicyGate(request) {
  const railId = String(request?.railId || '').toUpperCase().trim();
  if (Object.prototype.hasOwnProperty.call(SANCTIONED_RAIL_BLOCKLIST, railId)) {
    return {
      allowed: false,
      ...SANCTIONED_RAIL_BLOCKLIST[railId],
      railId,
    };
  }
  if (request?.annexXlivSpfsLinked === true) {
    return {
      allowed: false,
      httpStatus: 451,
      code: 'SANCTIONS_RAIL_HARD_BLOCKED',
      authority: 'EU Reg (EU) No 833/2014 Art. 5ac Annex XLIV third-country SPFS relay prohibition',
      railId,
    };
  }
  if (PARTITIONED_PRC_RAILS.has(railId)) {
    const entity = String(request?.contractingEntity || '');
    const tier = String(request?.enclaveTier || '');
    if (entity === 'Syzygy Defense, Inc.' || tier === 'US_FEDERAL_DOD_IC') {
      return {
        allowed: false,
        httpStatus: 403,
        code: 'US_ENCLAVE_CIPS_EXCLUDED_ZERO_FOCI',
        authority: 'Independent Standalone Syzygy Defense, Inc. US Federal/DoD/IC Zero-FOCI Policy Gate',
        railId,
      };
    }
    if (
      entity !== 'Syzygy Holdings B.V.' ||
      request?.counterpartySanctioned === true ||
      request?.prcDataLocalized !== true
    ) {
      return {
        allowed: false,
        httpStatus: 403,
        code: 'SYZ_POLICY_CN_PARTITION_FAILED',
        authority: 'SYZ-POLICY-CN requires Syzygy Holdings B.V., non-sanctioned counterparty & PRC data localization',
        railId,
      };
    }
    return {
      allowed: true,
      httpStatus: 200,
      code: 'SYZ_POLICY_CN_COMMERCIAL_ALLOWED',
      railId,
    };
  }

  return {
    allowed: request?.counterpartySanctioned !== true,
    httpStatus: request?.counterpartySanctioned === true ? 451 : 200,
    code: request?.counterpartySanctioned === true ? 'SANCTIONED_COUNTERPARTY_BLOCKED' : 'CORRIDOR_ALLOWED',
    railId,
  };
}

/**
 * Exact ISO 17442 LEI Mod-97-10 check (20 alphanumeric chars -> numeric expansion % 97 === 1).
 */
export function verifyLeiMod97(lei) {
  const s = String(lei || '').toUpperCase().trim();
  if (!/^[0-9A-Z]{18}[0-9]{2}$/.test(s)) {
    return false;
  }
  let expanded = '';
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

/**
 * Exact ISO 13616 IBAN Mod-97-10 validator.
 */
export function verifyIbanMod97(iban) {
  const clean = String(iban || '').replace(/\s+/g, '').toUpperCase();
  if (clean.length < 15 || clean.length > 34) return false;
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(clean)) return false;
  const rearranged = clean.slice(4) + clean.slice(0, 4);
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

/**
 * ISO 9362 BIC / SWIFT code validator (8 or 11 characters).
 */
export function verifyBicSwift(bic) {
  const clean = String(bic || '').trim().toUpperCase();
  return /^[A-Z]{4}[A-Z]{2}[A-Z0-9]{2}([A-Z0-9]{3})?$/.test(clean);
}

export const UUID_V4_RE =
  /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

function extractXmlTag(xml, tagName) {
  const re = new RegExp(`<(?:[A-Za-z0-9_-]+:)?${tagName}(?:\\s[^>]*)?>([^<]+)</(?:[A-Za-z0-9_-]+:)?${tagName}>`, 'i');
  const m = re.exec(xml);
  return m ? m[1].trim() : null;
}

/**
 * XXE-safe zero-dependency ISO 20022 XML validator supporting `pacs.008` and `camt.053`.
 * Rejects `<!DOCTYPE` / `<!ENTITY` payloads fail-closed, verifies structured postal address
 * (`<StrtNm>` + `<TwnNm>` + `<Ctry>`, rejecting unstructured `<AdrLine>`), and validates
 * embedded `<UETR>` (UUIDv4), `<IBAN>` (ISO 13616 Mod-97), `<BICFI>` (ISO 9362), and `<LEI>` (ISO 17442).
 */
export function parseAndValidateIso20022Xml(xmlText) {
  const raw = String(xmlText || '').trim();
  if (!raw) {
    return { valid: false, messageFamily: 'UNKNOWN', errors: ['EMPTY_XML'] };
  }
  if (/<!(?:DOCTYPE|ENTITY)/i.test(raw)) {
    return { valid: false, messageFamily: 'REJECTED_XXE', errors: ['XXE_DOCTYPE_OR_ENTITY_FORBIDDEN'] };
  }
  const errors = [];
  const isPacs008 = /<(?:[A-Za-z0-9_-]+:)?FIToFICstmrCdtTrf\b/i.test(raw);
  const isCamt053 = /<(?:[A-Za-z0-9_-]+:)?BkToCstmrStmt\b/i.test(raw);
  if (!isPacs008 && !isCamt053) {
    return { valid: false, messageFamily: 'UNKNOWN', errors: ['MISSING_ISO20022_ROOT_PACS008_OR_CAMT053'] };
  }

  const iban = extractXmlTag(raw, 'IBAN');
  const bic = extractXmlTag(raw, 'BICFI');
  const lei = extractXmlTag(raw, 'LEI');
  const uetr = extractXmlTag(raw, 'UETR');

  if (isPacs008) {
    if (!/<(?:[A-Za-z0-9_-]+:)?CdtTrfTxInf\b/i.test(raw)) errors.push('MISSING_CDT_TRF_TX_INF');
    if (!uetr || !UUID_V4_RE.test(uetr)) errors.push('INVALID_OR_MISSING_XML_UETR');
    if (!/<(?:[A-Za-z0-9_-]+:)?IntrBkSttlmAmt\b[^>]*Ccy="[A-Z]{3}"/i.test(raw)) {
      errors.push('MISSING_INTERBANK_SETTLEMENT_AMT_CCY');
    }
    const hasStructured =
      /<(?:[A-Za-z0-9_-]+:)?StrtNm\b/i.test(raw) &&
      /<(?:[A-Za-z0-9_-]+:)?TwnNm\b/i.test(raw) &&
      /<(?:[A-Za-z0-9_-]+:)?Ctry\b/i.test(raw);
    const hasUnstructuredAdrLine = /<(?:[A-Za-z0-9_-]+:)?AdrLine\b/i.test(raw);
    if (!hasStructured || hasUnstructuredAdrLine) {
      errors.push('UNSTRUCTURED_ADDRESS_OR_MISSING_STRUCTURED_PSTLADR');
    }
    if (!iban || !verifyIbanMod97(iban)) errors.push('INVALID_OR_MISSING_XML_IBAN_MOD97');
    if (!bic || !verifyBicSwift(bic)) errors.push('INVALID_OR_MISSING_XML_BICFI');
    if (!lei || !verifyLeiMod97(lei)) errors.push('INVALID_OR_MISSING_XML_LEI_MOD97');
    return {
      valid: errors.length === 0,
      messageFamily: 'pacs.008',
      uetr,
      iban,
      bic,
      lei,
      errors,
    };
  }

  // camt.053 Bank-to-Customer Statement validation
  if (!/<(?:[A-Za-z0-9_-]+:)?Stmt\b/i.test(raw)) errors.push('MISSING_CAMT053_STMT');
  if (!/<(?:[A-Za-z0-9_-]+:)?Bal\b/i.test(raw)) errors.push('MISSING_CAMT053_BAL');
  if (!iban || !verifyIbanMod97(iban)) errors.push('INVALID_OR_MISSING_CAMT053_IBAN_MOD97');
  return {
    valid: errors.length === 0,
    messageFamily: 'camt.053',
    iban,
    bic,
    errors,
  };
}
