
/**
 * Engine E2: Modular Protocol Analyzer - DNS
 * Module 3: Protocol-Specific Analysis
 *
 * Supports Zeek DNS fields and the existing packet format.
 * Does not invent values missing from the input.
 * Does not assign fault severity.
 */

function getValue(...values) {
  return values.find(value =>
    value !== undefined &&
    value !== null &&
    value !== '' &&
    value !== '-'
  );
}

function analyzeDns(packet = {}) {
  const details = packet.details || {};
  const connection = packet.connection_data || packet.connectionData || {};

  // Support both Zeek field names and existing packet properties.
  const sourcePort = getValue(
    packet.srcPort,
    packet['id.orig_p'],
    connection.source_port
  );

  const destinationPort = getValue(
    packet.dstPort,
    packet['id.resp_p'],
    connection.destination_port
  );

  const responseCode = getValue(
    packet.rcode_name,
    packet.response_code,
    details.response_code
  );

  const queryName = getValue(
    packet.query,
    packet.query_name,
    details.query_name
  );

  const queryType = getValue(
    packet.qtype_name,
    packet.query_type,
    details.query_type
  );

  const transactionId = getValue(
    packet.trans_id,
    packet.transaction_id,
    details.transaction_id
  );

  const answers = Array.isArray(packet.answers)
    ? packet.answers
    : Array.isArray(details.answers)
      ? details.answers
      : [];

  const isDnsResp =
    responseCode !== undefined ||
    (Number(sourcePort) === 53 && Number(destinationPort) !== 53);

  const isDnsQuery =
    Number(destinationPort) === 53;

  const isFailed = [
    'NXDOMAIN',
    'SERVFAIL',
    'REFUSED'
  ].includes(String(responseCode || '').toUpperCase());

  let indicator = null;

  if (isFailed) {
    indicator = `DNS_QUERY_FAILURE_${String(responseCode).toUpperCase()}`;
  }

  return {
    transaction_id: transactionId !== undefined
      ? String(transactionId)
      : undefined,

    query_name: queryName,
    query_type: queryType,
    response_code: responseCode,

    answer_count: Array.isArray(packet.answers) ||
      Array.isArray(details.answers)
      ? answers.length
      : undefined,

    is_response: isDnsResp,
    recursion_requested: getValue(packet.RD, packet.recursion_requested,
      details.recursion_requested),

    frame_length: getValue(packet.frameLen, packet.frame_length),
    udp_length: getValue(packet.udp_length, packet.udp?.udpLen),

    indicator,
    is_failed: isFailed
  };
}

module.exports = { analyzeDns };
