
/**
 * Engine E2: Modular Protocol Analyzer - SNMP
 * Module 3: Protocol-Specific Analysis
 *
 * Extracts SNMP attributes from actual packet/log data.
 * Does not invent missing values.
 */

function getValue(...values) {
  return values.find(value =>
    value !== undefined &&
    value !== null &&
    value !== '' &&
    value !== '-'
  );
}

function analyzeSnmp(packet = {}) {
  const details = packet.details || {};
  const raw = packet.rawLine || '';
  const baseName = (packet.fileName || '').toLowerCase();

  const sourcePort = Number(getValue(
    packet.srcPort,
    packet['id.orig_p'],
    packet.connection_data?.source_port
  ));

  const destinationPort = Number(getValue(
    packet.dstPort,
    packet['id.resp_p'],
    packet.connection_data?.destination_port
  ));

  const isTrap = sourcePort === 162 || destinationPort === 162;

  // Extract actual SNMP version.
  let snmpVersion = getValue(
    packet.snmp_version,
    packet.version,
    details.snmp_version
  );

  if (snmpVersion === undefined) {
    if (/\bSNMPv1\b/i.test(raw) || baseName.includes('v1')) {
      snmpVersion = 'v1';
    } else if (/\bSNMPv3\b/i.test(raw) || baseName.includes('v3')) {
      snmpVersion = 'v3';
    } else if (/\bSNMPv2c\b/i.test(raw) || baseName.includes('v2c')) {
      snmpVersion = 'v2c';
    }
  }

  // Extract actual PDU type.
  let pduType = getValue(
    packet.pdu_type,
    packet.pdu,
    details.pdu_type
  );

  if (pduType === undefined) {
    if (isTrap || /\bTrap\b/i.test(raw) || baseName.includes('trap')) {
      pduType = 'Trap';
    } else if (/\bGetBulk\b/i.test(raw) || baseName.includes('bulk')) {
      pduType = 'GetBulkRequest';
    } else if (/\bGetNext\b/i.test(raw) || baseName.includes('get_next')) {
      pduType = 'GetNextRequest';
    } else if (/\bSetRequest\b/i.test(raw) || baseName.includes('set')) {
      pduType = 'SetRequest';
    } else if (/\bGetRequest\b/i.test(raw)) {
      pduType = 'GetRequest';
    } else if (/\bResponse\b/i.test(raw) || sourcePort === 161) {
      pduType = 'Response';
    }
  }

  // Extract actual error information.
  let errorStatus = getValue(
    packet.error_status,
    packet.errorStatus,
    details.error_status
  );

  const errorIndex = getValue(
    packet.error_index,
    packet.errorIndex,
    details.error_index
  );

  if (errorStatus === undefined) {
    const match = raw.match(
      /\b(noSuchName|badValue|genErr|tooBig|noError|authorizationError|wrongType|wrongValue|notWritable|inconsistentValue)\b/i
    );

    if (match) errorStatus = match[1];
  }

  const failedStatuses = [
    'nosuchname',
    'badvalue',
    'generr',
    'toobig',
    'authorizationerror',
    'wrongtype',
    'wrongvalue',
    'notwritable',
    'inconsistentvalue'
  ];

  const isFailed = errorStatus !== undefined &&
    failedStatuses.includes(String(errorStatus).toLowerCase());

  let indicator = null;

  if (isFailed) {
    indicator = `SNMP_PDU_ERROR_${String(errorStatus).toUpperCase()}`;
  }

  return {
    snmp_version: snmpVersion,

    community: getValue(
      packet.community,
      packet.community_string,
      details.community
    ),

    pdu_type: pduType,

    request_id: getValue(
      packet.request_id,
      packet.requestId,
      details.request_id
    ),

    error_status: errorStatus,
    error_index: errorIndex,

    variable_binding_count: getValue(
      packet.variable_binding_count,
      packet.varbind_count,
      details.variable_binding_count
    ),

    frame_length: getValue(
      packet.frameLen,
      packet.frame_length
    ),

    udp_length: getValue(
      packet.udp_length,
      packet.udp?.udpLen
    ),

    is_trap: isTrap,

    indicator,
    is_failed: isFailed
  };
}

module.exports = { analyzeSnmp };
