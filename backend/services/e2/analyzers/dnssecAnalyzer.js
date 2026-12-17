
/**
 * Engine E2: Modular Protocol Analyzer - DNSSEC
 * Module 3: Protocol-Specific Analysis
 *
 * Extracts actual DNSSEC attributes from available packet/log data.
 * Does not generate cryptographic values or assume validation success.
 */

function getValue(...values) {
  return values.find(value =>
    value !== undefined &&
    value !== null &&
    value !== '' &&
    value !== '-'
  );
}

function toNumber(value) {
  if (value === undefined || value === null || value === '') {
    return undefined;
  }

  const number = Number(value);
  return Number.isNaN(number) ? value : number;
}

function analyzeDnssec(packet = {}) {
  const details = packet.details || {};
  const raw = packet.rawLine || '';
  const baseName = (packet.fileName || '').toLowerCase();

  // Identify record type only when evidence is available.
  const recordType = getValue(
    packet.record_type,
    packet.qtype_name,
    packet.rrtype,
    details.record_type
  ) || (
    /\bDS\b/i.test(raw) ? 'DS' :
    /\bNSEC3\b/i.test(raw) ? 'NSEC3' :
    /\bNSEC\b/i.test(raw) ? 'NSEC' :
    /\bRRSIG\b/i.test(raw) ? 'RRSIG' :
    /\bDNSKEY\b/i.test(raw) ? 'DNSKEY' :
    baseName.includes('ds') ? 'DS' :
    baseName.includes('nsec3') ? 'NSEC3' :
    baseName.includes('nsec') ? 'NSEC' :
    baseName.includes('rrsig') ? 'RRSIG' :
    undefined
  );

  // Extract actual cryptographic attributes.
  const algorithm = toNumber(getValue(
    packet.algorithm,
    packet.alg,
    details.algorithm
  ));

  const keyTag = toNumber(getValue(
    packet.key_tag,
    packet.keytag,
    details.key_tag
  ));

  const digestType = getValue(
    packet.digest_type,
    packet.digestType,
    details.digest_type
  );

  const validationStatus = getValue(
    packet.validation_status,
    packet.validationStatus,
    details.validation_status
  );

  const sourcePort = getValue(
    packet.srcPort,
    packet['id.orig_p']
  );

  const destinationPort = getValue(
    packet.dstPort,
    packet['id.resp_p']
  );

  const isResponse =
    packet.is_response !== undefined
      ? packet.is_response
      : Number(sourcePort) === 53 &&
        Number(destinationPort) !== 53;

  const ttlValues = Array.isArray(packet.TTLs)
    ? packet.TTLs
    : Array.isArray(packet.ttls)
      ? packet.ttls
      : [];

  const ttl = getValue(packet.ttl, details.ttl);

  const allTtls = ttl !== undefined
    ? [Number(ttl)]
    : ttlValues.map(Number).filter(Number.isFinite);

  const status = String(validationStatus || '').toUpperCase();

  // Monitoring indicators based only on observed values.
  let indicator = null;

  const isBogus =
    status === 'BOGUS' ||
    status === 'INVALID' ||
    /\bBOGUS\b/i.test(raw) ||
    baseName.includes('bogus');

  const deprecatedAlgorithms = [1, 3, 5, 6, 7];

  if (isBogus) {
    indicator = 'DNSSEC_VALIDATION_FAILURE';
  } else if (
    algorithm !== undefined &&
    deprecatedAlgorithms.includes(Number(algorithm))
  ) {
    indicator = 'DNSSEC_DEPRECATED_ALGORITHM';
  } else if (Number(digestType) === 1) {
    indicator = 'DNSSEC_WEAK_DS_DIGEST';
  } else if (allTtls.some(value => value > 0 && value < 60)) {
    indicator = 'DNSSEC_LOW_TTL';
  }

  return {
    record_type: recordType,
    algorithm,
    key_tag: keyTag,
    digest_type: digestType,
    validation_status: validationStatus,

    frame_length: getValue(
      packet.frameLen,
      packet.frame_length
    ),

    udp_length: getValue(
      packet.udp_length,
      packet.udp?.udpLen
    ),

    is_response: isResponse,

    indicator,
    is_failed: isBogus
  };
}

module.exports = { analyzeDnssec };
