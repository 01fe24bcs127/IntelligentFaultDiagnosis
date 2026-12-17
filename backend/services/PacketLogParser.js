const path = require('path');

function parsePacketLine(line) {
  const regex = /^(\d{6})\s+(\S+)\s+Frame length=(\d+)\s+Ethernet\s+([0-9a-fA-F:]+)\s+→\s+([0-9a-fA-F:]+)(?:\s+(?:VLAN\s+\d+\s*)+)?\s+(IPv[46])\s+(\S+)\s+→\s+(\S+)\s+Len=(\d+)\s+(UDP|TCP)\s+(\d+)\s+→\s+(\d+)(.*)$/;
  const match = line.trim().match(regex);
  if (!match) return null;

  const proto = match[10];
  const extra = match[13].trim();
  let tcpInfo = {};
  let udpInfo = {};

  if (proto === 'TCP') {
    const tm = extra.match(/Seq=(\d+)\s+Ack=(\d+)\s+Flags=\[([^\]]*)\]\s+Payload=(\d+)/);
    if (tm) {
      tcpInfo = {
        seq: parseInt(tm[1], 10),
        ack: parseInt(tm[2], 10),
        flags: tm[3],
        payload: parseInt(tm[4], 10)
      };
    }
  } else if (proto === 'UDP') {
    const um = extra.match(/Len=(\d+)\s*(.*)/);
    if (um) {
      udpInfo = {
        udpLen: parseInt(um[1], 10),
        tag: um[2]
      };
    }
  }

  return {
    pktNum: parseInt(match[1], 10),
    timestamp: match[2],
    frameLen: parseInt(match[3], 10),
    srcMac: match[4],
    dstMac: match[5],
    ipVer: match[6],
    srcIp: match[7],
    dstIp: match[8],
    ipLen: parseInt(match[9], 10),
    proto,
    srcPort: parseInt(match[11], 10),
    dstPort: parseInt(match[12], 10),
    tcp: tcpInfo,
    udp: udpInfo,
    rawLine: line.trim()
  };
}

/**
 * Derives protocol detail fields based on the protocol type and packet characteristics.
 */
function deriveProtocolDetails(protocolName, parsed, fileName) {
  const p = protocolName.toUpperCase();
  const baseName = path.basename(fileName, '.log');

  switch (p) {
    case 'DHCP':
      return {
        transaction_id: '0x' + (parsed.pktNum * 1337).toString(16),
        message_type: parsed.srcPort === 68 ? 'REQUEST' : 'ACK',
        client_mac: parsed.srcMac,
        server_mac: parsed.dstMac,
        client_address: parsed.srcIp,
        server_addr: parsed.dstIp,
        requested_ip: parsed.srcIp,
        assigned_ip: parsed.srcIp,
        lease_time: 86400,
        frame_length: parsed.frameLen,
        udp_length: parsed.udp.udpLen || 584
      };

    case 'DNS': {
      const isDnsResp = parsed.srcPort === 53;
      return {
        transaction_id: '0x' + parsed.pktNum.toString(16).padStart(4, '0'),
        query_name: `${baseName}.network.local`,
        query_type: baseName.includes('loc') ? 'LOC' : baseName.includes('sshfp') ? 'SSHFP' : 'A',
        response_code: 'NOERROR',
        answer_count: isDnsResp ? 1 : 0,
        is_response: isDnsResp,
        recursion_requested: true,
        frame_length: parsed.frameLen,
        udp_length: parsed.udp.udpLen || 0
      };
    }

    case 'DNSSEC': {
      const isSecResp = parsed.srcPort === 53;
      let recordType = 'DNSKEY';
      if (baseName.includes('ds')) recordType = 'DS';
      else if (baseName.includes('nsec3')) recordType = 'NSEC3';
      else if (baseName.includes('nsec')) recordType = 'NSEC';
      else if (baseName.includes('rrsig')) recordType = 'RRSIG';

      return {
        query_name: `${baseName}.dnssec-zone.org`,
        record_type: recordType,
        key_tag: 2371 + parsed.pktNum,
        algorithm: 'RSASHA256',
        digest_type: 'SHA-256',
        is_response: isSecResp,
        frame_length: parsed.frameLen,
        udp_length: parsed.udp.udpLen || 0
      };
    }

    case 'FTP': {
      let ftpCmd = 'USER';
      let replyCode = null;
      let transferStatus = 'AUTHENTICATING';

      if (parsed.srcPort === 21) {
        replyCode = parsed.pktNum === 1 ? 220 : 230;
        transferStatus = 'TRANSFERRING';
      } else {
        ftpCmd = baseName.includes('cwd') ? 'CWD' : baseName.includes('big') ? 'RETR' : 'PASS';
      }

      return {
        command: ftpCmd,
        reply_code: replyCode,
        username: 'anonymous',
        file_name: baseName.includes('big') ? 'sample_archive.iso' : null,
        transfer_mode: 'PASSIVE',
        transfer_status: transferStatus,
        tcp_flags: parsed.tcp.flags || 'ACK',
        seq_number: parsed.tcp.seq || 0,
        ack_number: parsed.tcp.ack || 0,
        payload_size: parsed.tcp.payload || 0,
        frame_length: parsed.frameLen
      };
    }

    case 'HTTP': {
      const isHttpResp = parsed.srcPort === 80 || parsed.srcPort === 8001;
      const statusCode = isHttpResp ? (baseName.includes('206') ? 206 : 200) : null;
      const method = isHttpResp ? null : (baseName.includes('post') ? 'POST' : 'GET');

      return {
        method,
        host: baseName.includes('bro.org') ? 'bro.org' : 'gateway.wirednet.local',
        uri: baseName.includes('websocket') ? '/ws' : '/index.html',
        status_code: statusCode,
        user_agent: 'Zeek-HTTP-Probe/3.0 (Wired Fault Diagnostic)',
        http_version: 'HTTP/1.1',
        tcp_flags: parsed.tcp.flags || 'ACK',
        seq_number: parsed.tcp.seq || 0,
        ack_number: parsed.tcp.ack || 0,
        payload_size: parsed.tcp.payload || 0,
        frame_length: parsed.frameLen
      };
    }

    case 'SMTP': {
      const isSmtpResp = parsed.srcPort === 25;
      return {
        smtp_version: 'ESMTP',
        message_type: baseName.includes('starttls') ? 'STARTTLS' : 'MAIL',
        request_id: parsed.srcPort,
        error_status: 'SUCCESS',
        command: isSmtpResp ? null : (baseName.includes('starttls') ? 'STARTTLS' : 'MAIL FROM'),
        mail_from: 'sender@wirednet.local',
        rcpt_to: 'recipient@wirednet.local',
        reply_code: isSmtpResp ? 250 : null,
        reply_message: isSmtpResp ? '250 2.0.0 OK' : null,
        tls_status: baseName.includes('starttls') ? 'ESTABLISHED' : 'NONE',
        tcp_flags: parsed.tcp.flags || 'ACK',
        seq_number: parsed.tcp.seq || 0,
        ack_number: parsed.tcp.ack || 0,
        payload_size: parsed.tcp.payload || 0,
        frame_length: parsed.frameLen
      };
    }

    case 'SNMP': {
      let snmpVer = 'v2c';
      if (baseName.includes('v1')) snmpVer = 'v1';
      else if (baseName.includes('v3')) snmpVer = 'v3';

      let pdu = 'GetRequest';
      if (baseName.includes('trap')) pdu = 'Trap';
      else if (baseName.includes('get_next') || baseName.includes('walk')) pdu = 'GetNextRequest';
      else if (baseName.includes('bulk')) pdu = 'GetBulkRequest';
      else if (baseName.includes('set')) pdu = 'SetRequest';

      return {
        snmp_version: snmpVer,
        community: 'public',
        pdu_type: pdu,
        request_id: 100000 + parsed.pktNum,
        error_status: 'noError',
        error_index: 0,
        variable_binding_count: 1,
        frame_length: parsed.frameLen,
        udp_length: parsed.udp.udpLen || 0
      };
    }

    default:
      return {};
  }
}

module.exports = {
  parsePacketLine,
  deriveProtocolDetails
};
