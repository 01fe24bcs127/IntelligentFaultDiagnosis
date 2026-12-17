
/**
 * Engine E2: Modular Protocol Analyzer - DHCP
 * Module 3: Protocol-Specific Analysis
 *
 * Extracts DHCP attributes from available packet/log data.
 * Does not invent missing transaction IDs, addresses or lease values.
 */

function getValue(...values) {
  return values.find(value =>
    value !== undefined &&
    value !== null &&
    value !== '' &&
    value !== '-'
  );
}

function analyzeDhcp(packet = {}) {
  const details = packet.details || {};
  const raw = packet.rawLine || '';
  const baseName = (packet.fileName || '').toLowerCase();

  const sourcePort = getValue(
    packet.srcPort,
    packet['id.orig_p'],
    packet.connection_data?.source_port
  );

  const destinationPort = getValue(
    packet.dstPort,
    packet['id.resp_p'],
    packet.connection_data?.destination_port
  );

  // Use actual DHCP message type when available.
  const messageType = getValue(
    packet.message_type,
    packet.dhcp_msg_type,
    packet.msg_type,
    details.message_type
  ) || (
    /\bDISCOVER\b/i.test(raw) || baseName.includes('discover') ? 'DISCOVER' :
    /\bOFFER\b/i.test(raw) || baseName.includes('offer') ? 'OFFER' :
    /\bREQUEST\b/i.test(raw) || baseName.includes('request') ? 'REQUEST' :
    /\bACK\b/i.test(raw) || baseName.includes('ack') ? 'ACK' :
    /\bNAK\b/i.test(raw) || baseName.includes('nak') ? 'NAK' :
    /\bDECLINE\b/i.test(raw) || baseName.includes('decline') ? 'DECLINE' :
    /\bRELEASE\b/i.test(raw) || baseName.includes('release') ? 'RELEASE' :
    undefined
  );

  const normalizedType = messageType
    ? String(messageType).toUpperCase()
    : undefined;

  const isFailed = ['NAK', 'DECLINE'].includes(normalizedType);

  let indicator = null;

  if (normalizedType === 'NAK') {
    indicator = 'DHCP_NAK_REFUSAL';
  } else if (normalizedType === 'DECLINE') {
    indicator = 'DHCP_IP_CONFLICT_DECLINE';
  }

  const transactionId = getValue(
    packet.transaction_id,
    packet.xid,
    packet.trans_id,
    details.transaction_id
  );

  const clientMac = getValue(
    packet.client_mac,
    packet.srcMac,
    packet.chaddr,
    details.client_mac
  );

  const serverMac = getValue(
    packet.server_mac,
    packet.dstMac,
    details.server_mac
  );

  const clientAddress = getValue(
    packet.client_address,
    packet.srcIp,
    packet['id.orig_h'],
    details.client_address
  );

  const serverAddress = getValue(
    packet.server_addr,
    packet.server_address,
    packet.dstIp,
    packet['id.resp_h'],
    details.server_addr
  );

  const requestedIp = getValue(
    packet.requested_ip,
    packet.requested_addr,
    details.requested_ip
  );

  const assignedIp = getValue(
    packet.assigned_ip,
    packet.yiaddr,
    details.assigned_ip
  );

  const leaseTime = getValue(
    packet.lease_time,
    packet.lease,
    details.lease_time
  );

  return {
    transaction_id: transactionId !== undefined
      ? String(transactionId)
      : undefined,

    message_type: normalizedType,

    client_mac: clientMac,
    server_mac: serverMac,

    client_address: clientAddress,
    server_addr: serverAddress,

    requested_ip: requestedIp,
    assigned_ip: assignedIp,

    lease_time: leaseTime,

    frame_length: getValue(
      packet.frameLen,
      packet.frame_length
    ),

    udp_length: getValue(
      packet.udp_length,
      packet.udp?.udpLen
    ),

    is_response: Number(sourcePort) === 67 &&
      Number(destinationPort) === 68,

    indicator,
    is_failed: isFailed
  };
}

module.exports = { analyzeDhcp };
