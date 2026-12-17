/**
 * Engine E4 - Module 3: Rule-Based Fault Detection Engine (Algorithm B)
 *
 * Purpose:
 * - Evaluates normalized protocol records against modular, deterministic fault rules
 *   derived from backend/data/faultCatalogue.csv across all 7 protocols.
 * - Produces raw rule hit events without using Machine Learning.
 * - Handles missing or incomplete protocol attributes safely.
 */

function getDetail(record, ...keys) {
  const d = (record && record.details) || {};
  for (const k of keys) {
    if (d[k] !== undefined && d[k] !== null && d[k] !== '' && d[k] !== '-') {
      return d[k];
    }
  }
  return undefined;
}

function getNumericList(val) {
  if (Array.isArray(val)) {
    return val.map(Number).filter(Number.isFinite);
  }
  if (typeof val === 'number' && Number.isFinite(val)) {
    return [val];
  }
  return [];
}

function getDhcpMsgTypes(record) {
  const d = (record && record.details) || {};
  const raw = d.msg_types !== undefined ? d.msg_types : d.message_type;
  if (Array.isArray(raw)) {
    return raw.filter(Boolean).map((m) => String(m).trim().toUpperCase());
  }
  if (typeof raw === 'string' && raw.trim()) {
    return raw.split(',').map((m) => m.trim().toUpperCase()).filter(Boolean);
  }
  return [];
}

function getSmtpReplyCode(record) {
  const direct = getDetail(record, 'reply_code');
  if (direct !== undefined && Number.isFinite(Number(direct))) {
    return Number(direct);
  }
  const lastReply = getDetail(record, 'last_reply', 'reply_message');
  if (typeof lastReply === 'string') {
    const m = lastReply.match(/\b(\d{3})\b/);
    if (m) return Number(m[1]);
  }
  return null;
}

/**
 * Modular catalog of approved rules (matches faultCatalogue.csv).
 * `kind`:
 *   - 'ABNORMAL'     : single record itself indicates an abnormality
 *   - 'TRACKED_FLOW' : normal-looking single event tracked across a time window (e.g., bursts/floods)
 */
const FAULT_RULES = [
  // ======================== DNS ========================
  {
    catalogue_fault_id: 'DNS-01',
    protocol: 'DNS',
    fault_name: 'NXDOMAIN response (non-existent domain)',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    escalation_threshold: 5,
    escalated_severity: 'HIGH',
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Check domain spelling, stale DNS zone records, or potential DGA queries.',
    evaluate(record) {
      const rcode = String(getDetail(record, 'rcode_name', 'response_code') || '').toUpperCase();
      if (rcode === 'NXDOMAIN') {
        const q = getDetail(record, 'query', 'query_name') || 'unknown';
        return { matched: true, reason: `NXDOMAIN returned for query '${q}'` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DNS-02',
    protocol: 'DNS',
    fault_name: 'Unanswered DNS query (no response)',
    base_severity: 'HIGH',
    window_seconds: 60,
    escalation_threshold: 5,
    escalated_severity: 'HIGH',
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Check DNS resolver availability and UDP/TCP port 53 firewall rules.',
    evaluate(record) {
      const connState = String(getDetail(record, 'conn_state') || '').toUpperCase();
      if (connState === 'S0') {
        return { matched: true, reason: 'DNS flow ended in conn_state=S0 (no reply seen)' };
      }
      const rcode = getDetail(record, 'rcode_name', 'response_code');
      const rtt = getDetail(record, 'rtt');
      const isResp = getDetail(record, 'is_response');
      const hasQuery = getDetail(record, 'query', 'query_name') !== undefined;
      if (hasQuery && rcode === undefined && rtt === undefined && isResp !== true) {
        return { matched: true, reason: `No response or RTT recorded for DNS query '${getDetail(record, 'query', 'query_name')}'` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DNS-03',
    protocol: 'DNS',
    fault_name: 'Abnormal record TTL',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Inspect authoritative DNS zone TTL settings for misconfiguration or tampering.',
    evaluate(record) {
      const ttls = getNumericList(getDetail(record, 'TTLs', 'ttls'));
      const huge = ttls.find((t) => t > 86400);
      if (huge !== undefined) {
        return { matched: true, reason: `Abnormal DNS TTL=${huge}s (> 86400s)` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DNS-04',
    protocol: 'DNS',
    fault_name: 'Malformed DNS packet',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Inspect packet trace for corrupted UDP frames or malformed DNS queries.',
    evaluate(record) {
      const weirdName = String(getDetail(record, 'name') || '');
      if (weirdName.startsWith('DNS_') || weirdName === 'truncated_IP_len') {
        return { matched: true, reason: `DNS weird anomaly '${weirdName}' observed` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DNS-05',
    protocol: 'DNS',
    fault_name: 'Recursion requested but not available',
    base_severity: 'LOW',
    window_seconds: 300,
    escalation_threshold: 10,
    escalated_severity: 'MEDIUM',
    correlation_key: 'SERVER',
    kind: 'ABNORMAL',
    remediation: 'Configure client to use a recursive resolver or enable recursion for authorized subnets.',
    evaluate(record) {
      const rd = getDetail(record, 'RD', 'recursion_requested');
      const ra = getDetail(record, 'RA', 'recursion_available');
      if (rd === true && ra === false) {
        return { matched: true, reason: 'Recursion requested (RD=T) but server returned RA=F' };
      }
      return null;
    }
  },

  // ======================== DNSSEC ========================
  {
    catalogue_fault_id: 'DNSSEC-01',
    protocol: 'DNSSEC',
    fault_name: 'Deprecated DNSSEC signing algorithm',
    base_severity: 'HIGH',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Upgrade DNSSEC signing algorithm to 8 (RSA/SHA-256), 13 (ECDSA P-256), or 15 (Ed25519).',
    evaluate(record) {
      const deprecated = new Set([1, 3, 5, 6, 7]);
      const directAlgo = Number(getDetail(record, 'algorithm'));
      if (Number.isFinite(directAlgo) && deprecated.has(directAlgo)) {
        return { matched: true, reason: `Deprecated DNSSEC algorithm ${directAlgo} observed` };
      }
      const answers = getDetail(record, 'answers');
      if (Array.isArray(answers)) {
        for (const ans of answers) {
          const m = String(ans).match(/\b(?:DNSKEY|DS)\s+(\d+)/i);
          if (m && deprecated.has(Number(m[1]))) {
            return { matched: true, reason: `Deprecated DNSSEC algorithm ${m[1]} in answer` };
          }
        }
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DNSSEC-02',
    protocol: 'DNSSEC',
    fault_name: 'Weak DS digest type (SHA-1)',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Replace SHA-1 DS records (digest type 1) with SHA-256 (type 2).',
    evaluate(record) {
      const digest = Number(getDetail(record, 'digest_type'));
      if (digest === 1) {
        return { matched: true, reason: 'DS record uses weak SHA-1 digest (type 1)' };
      }
      const answers = getDetail(record, 'answers');
      if (Array.isArray(answers)) {
        for (const ans of answers) {
          const m = String(ans).match(/\bDS\s+\d+\s+(\d+)/i);
          if (m && Number(m[1]) === 1) {
            return { matched: true, reason: 'DS answer uses weak SHA-1 digest (type 1)' };
          }
        }
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DNSSEC-03',
    protocol: 'DNSSEC',
    fault_name: 'Very short TTL on DNSSEC records',
    base_severity: 'LOW',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Increase DNSSEC record TTLs to avoid frequent re-validation and cache churn.',
    evaluate(record) {
      const ttls = getNumericList(getDetail(record, 'TTLs', 'ttls', 'ttl'));
      const shortTtl = ttls.find((t) => t > 0 && t < 60);
      if (shortTtl !== undefined) {
        return { matched: true, reason: `Very short DNSSEC TTL=${shortTtl}s (< 60s)` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DNSSEC-04',
    protocol: 'DNSSEC',
    fault_name: 'Unanswered DNSSEC query',
    base_severity: 'HIGH',
    window_seconds: 60,
    escalation_threshold: 3,
    escalated_severity: 'HIGH',
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Verify upstream resolver EDNS0/UDP fragmentation and firewall rules.',
    evaluate(record) {
      const connState = String(getDetail(record, 'conn_state') || '').toUpperCase();
      if (connState === 'S0') {
        return { matched: true, reason: 'DNSSEC query timed out (conn_state=S0)' };
      }
      const rcode = getDetail(record, 'rcode_name', 'response_code');
      const rtt = getDetail(record, 'rtt');
      const isResp = getDetail(record, 'is_response');
      const hasQuery = getDetail(record, 'query', 'query_name') !== undefined;
      if (hasQuery && rcode === undefined && rtt === undefined && isResp !== true) {
        return { matched: true, reason: 'No DNSSEC response or RTT received' };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DNSSEC-05',
    protocol: 'DNSSEC',
    fault_name: 'NXDOMAIN without denial-of-existence proof',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Verify NSEC/NSEC3 chain signing on authoritative DNSSEC zone.',
    evaluate(record) {
      const rcode = String(getDetail(record, 'rcode_name', 'response_code') || '').toUpperCase();
      const answers = getDetail(record, 'answers');
      const ansCount = Array.isArray(answers) ? answers.length : Number(getDetail(record, 'answer_count') || 0);
      if (rcode === 'NXDOMAIN' && ansCount === 0) {
        return { matched: true, reason: 'NXDOMAIN returned with no NSEC/NSEC3 proof records observed' };
      }
      return null;
    }
  },

  // ======================== DHCP ========================
  {
    catalogue_fault_id: 'DHCP-01',
    protocol: 'DHCP',
    fault_name: 'Incomplete DHCP exchange (no OFFER/ACK)',
    base_severity: 'HIGH',
    window_seconds: 60,
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Check DHCP server reachability, relay agents, and address pool.',
    evaluate(record) {
      const msgs = getDhcpMsgTypes(record);
      const hasReq = msgs.includes('DISCOVER') || msgs.includes('REQUEST');
      const hasReply = msgs.includes('OFFER') || msgs.includes('ACK');
      const serverAddr = getDetail(record, 'server_addr');
      const assignedAddr = getDetail(record, 'assigned_addr', 'assigned_ip');
      if (hasReq && !hasReply && !serverAddr && !assignedAddr) {
        return { matched: true, reason: `DHCP ${msgs.join(',')} sent with no OFFER/ACK or assigned IP` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DHCP-02',
    protocol: 'DHCP',
    fault_name: 'No response from DHCP server (transport level)',
    base_severity: 'HIGH',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Verify DHCP server UDP port 67/68 connectivity and relay paths.',
    evaluate(record) {
      const connState = String(getDetail(record, 'conn_state') || '').toUpperCase();
      const respPkts = Number(getDetail(record, 'resp_pkts') ?? 0);
      if (connState === 'S0' && respPkts === 0) {
        return { matched: true, reason: 'No packets returned from DHCP server (conn_state=S0, resp_pkts=0)' };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DHCP-03',
    protocol: 'DHCP',
    fault_name: 'DHCP NAK received',
    base_severity: 'HIGH',
    window_seconds: 300,
    escalation_threshold: 5,
    escalated_severity: 'CRITICAL',
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Check DHCP scope subnet assignment, expired leases, or pool mismatch.',
    evaluate(record) {
      const msgs = getDhcpMsgTypes(record);
      if (msgs.includes('NAK')) {
        return { matched: true, reason: 'DHCP server refused client lease request (NAK)' };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DHCP-04',
    protocol: 'DHCP',
    fault_name: 'Rogue / multiple DHCP servers',
    base_severity: 'HIGH',
    window_seconds: 300,
    escalation_threshold: 2, // requires > 1 distinct server_addr in 300s
    correlation_key: 'SUBNET',
    kind: 'TRACKED_FLOW',
    remediation: 'Enable DHCP snooping on switch ports and isolate unauthorized DHCP servers.',
    evaluate(record) {
      const msgs = getDhcpMsgTypes(record);
      const serverAddr = getDetail(record, 'server_addr');
      if ((msgs.includes('OFFER') || msgs.includes('ACK')) && serverAddr) {
        return { matched: true, reason: `DHCP ${msgs.join(',')} issued by server ${serverAddr}`, distinctValue: serverAddr };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'DHCP-05',
    protocol: 'DHCP',
    fault_name: 'Address conflict (DECLINE)',
    base_severity: 'MEDIUM',
    window_seconds: 600,
    escalation_threshold: 3,
    escalated_severity: 'HIGH',
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Resolve duplicate IP allocation or conflicting static host address.',
    evaluate(record) {
      const msgs = getDhcpMsgTypes(record);
      if (msgs.includes('DECLINE')) {
        return { matched: true, reason: 'DHCP client sent DECLINE indicating IP conflict' };
      }
      return null;
    }
  },

  // ======================== HTTP ========================
  {
    catalogue_fault_id: 'HTTP-01',
    protocol: 'HTTP',
    fault_name: 'HTTP error status (4xx/5xx)',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    escalation_threshold: 5,
    escalated_severity: 'HIGH',
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Inspect web server error logs, request URIs, and upstream application services.',
    evaluate(record) {
      const sc = Number(getDetail(record, 'status_code'));
      if (Number.isFinite(sc) && sc >= 400) {
        return {
          matched: true,
          severity_override: sc >= 500 ? 'HIGH' : undefined,
          reason: `HTTP error status ${sc} returned for ${getDetail(record, 'host') || ''}${getDetail(record, 'uri') || '/'}`
        };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'HTTP-02',
    protocol: 'HTTP',
    fault_name: 'Malformed HTTP message',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Validate client HTTP syntax and inspect reverse proxy / WAF anomalies.',
    evaluate(record) {
      const weirdName = String(getDetail(record, 'name') || '');
      const known = new Set([
        'missing_HTTP_uri',
        'illegal_%_at_end_of_URI',
        'partial_escape_at_end_of_URI',
        'HTTP_range_not_matching_len'
      ]);
      if (known.has(weirdName) || weirdName.startsWith('HTTP_')) {
        return { matched: true, reason: `HTTP anomaly '${weirdName}' detected` };
      }
      const analyzer = String(getDetail(record, 'analyzer_name') || '').toUpperCase();
      const failure = getDetail(record, 'failure_reason');
      if (analyzer === 'HTTP' && failure) {
        return { matched: true, reason: `HTTP analyzer error: ${failure}` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'HTTP-03',
    protocol: 'HTTP',
    fault_name: 'Missing or invalid HTTP response',
    base_severity: 'HIGH',
    window_seconds: 60,
    escalation_threshold: 3,
    escalated_severity: 'HIGH',
    correlation_key: 'SERVER',
    kind: 'ABNORMAL',
    remediation: 'Check backend HTTP daemon health, TCP resets, and server timeouts.',
    evaluate(record) {
      const rawSc = getDetail(record, 'status_code');
      const hasMethodOrUri = getDetail(record, 'method', 'uri') !== undefined;
      const isZeekHttpTx = getDetail(record, 'trans_depth', 'request_body_len', 'status_msg') !== undefined;
      if (rawSc === 0 || rawSc === '0' || (isZeekHttpTx && hasMethodOrUri && rawSc === undefined)) {
        return { matched: true, reason: `Missing or invalid HTTP status code for ${getDetail(record, 'method') || 'REQUEST'} ${getDetail(record, 'uri') || '/'}` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'HTTP-04',
    protocol: 'HTTP',
    fault_name: 'Incomplete HTTP transfer',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Investigate packet loss, abrupt connection resets, or server transfer timeouts.',
    evaluate(record) {
      const missing = Number(getDetail(record, 'missing_bytes', 'missed_bytes') || 0);
      const timedout = getDetail(record, 'timedout') === true;
      if (missing > 0 || timedout) {
        return { matched: true, reason: `Incomplete HTTP transfer (missing_bytes=${missing}${timedout ? ', timedout=true' : ''})` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'HTTP-05',
    protocol: 'HTTP',
    fault_name: 'Long-lived / slow HTTP connection',
    base_severity: 'LOW',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Check backend server processing latency and stalled client connections.',
    evaluate(record) {
      const dur = Number(getDetail(record, 'duration'));
      if (Number.isFinite(dur) && dur > 60) {
        return {
          matched: true,
          severity_override: dur > 300 ? 'MEDIUM' : undefined,
          reason: `HTTP connection open for ${dur.toFixed(1)}s (> 60s)`
        };
      }
      return null;
    }
  },

  // ======================== FTP ========================
  {
    catalogue_fault_id: 'FTP-01',
    protocol: 'FTP',
    fault_name: 'FTP brute-force / connection flood',
    base_severity: 'HIGH',
    window_seconds: 60,
    escalation_threshold: 10,
    critical_threshold: 30,
    escalated_severity: 'CRITICAL',
    correlation_key: 'FLOW',
    kind: 'TRACKED_FLOW',
    remediation: 'Rate-limit FTP port 21 connections and block brute-forcing source IPs.',
    evaluate(record) {
      const replyCode = Number(getDetail(record, 'reply_code'));
      if (replyCode === 530) {
        return { matched: true, immediate: true, reason: 'FTP authentication failure (530)' };
      }
      if (record.destination_port === 21 || getDetail(record, 'conn_state') !== undefined) {
        return { matched: true, reason: 'FTP control connection on port 21' };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'FTP-02',
    protocol: 'FTP',
    fault_name: 'Excessive file retrieval rate',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    escalation_threshold: 101, // > 100 RETR in 60s
    correlation_key: 'CLIENT',
    kind: 'TRACKED_FLOW',
    remediation: 'Apply FTP transfer rate throttling and verify bulk retrieval authorization.',
    evaluate(record) {
      const cmd = String(getDetail(record, 'command') || '').toUpperCase();
      if (cmd === 'RETR') {
        return { matched: true, reason: 'FTP RETR file retrieval command' };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'FTP-03',
    protocol: 'FTP',
    fault_name: 'Anonymous FTP login',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Disable anonymous FTP access unless intentionally configured for public downloads.',
    evaluate(record) {
      const user = String(getDetail(record, 'username', 'user') || '').toLowerCase();
      if (user === 'anonymous' || user === 'ftp') {
        return { matched: true, reason: `Anonymous FTP login attempted with user '${user}'` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'FTP-04',
    protocol: 'FTP',
    fault_name: 'Incomplete / lost FTP data transfer',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Check passive FTP data ports, firewall rules, and network packet loss.',
    evaluate(record) {
      const missing = Number(getDetail(record, 'missing_bytes', 'missed_bytes') || 0);
      if (missing > 0) {
        return { matched: true, reason: `FTP data transfer missing ${missing} bytes` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'FTP-05',
    protocol: 'FTP',
    fault_name: 'Long-lived FTP control session',
    base_severity: 'LOW',
    window_seconds: 300,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Review stalled FTP sessions and configure idle session timeouts.',
    evaluate(record) {
      const dur = Number(getDetail(record, 'duration'));
      const connState = String(getDetail(record, 'conn_state') || '').toUpperCase();
      if ((Number.isFinite(dur) && dur > 300) || (connState && connState !== 'SF')) {
        return { matched: true, reason: `Long-lived or unclosed FTP session (duration=${Number.isFinite(dur) ? dur : 'n/a'}, state=${connState || 'n/a'})` };
      }
      return null;
    }
  },

  // ======================== SNMP ========================
  {
    catalogue_fault_id: 'SNMP-01',
    protocol: 'SNMP',
    fault_name: 'Default community string (public/private)',
    base_severity: 'HIGH',
    window_seconds: 60,
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Replace default community strings with SNMPv3 authenticated/encrypted credentials.',
    evaluate(record) {
      const comm = String(getDetail(record, 'community') || '').toLowerCase();
      if (comm === 'public' || comm === 'private') {
        return { matched: true, reason: `Default SNMP community string '${comm}' used` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'SNMP-02',
    protocol: 'SNMP',
    fault_name: 'Empty community string',
    base_severity: 'HIGH',
    window_seconds: 60,
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Enforce non-empty SNMP community string or SNMPv3 authentication.',
    evaluate(record) {
      const d = record.details || {};
      const hasSnmpFields = d.get_requests !== undefined || d.set_requests !== undefined || d.version !== undefined || d.snmp_version !== undefined;
      if (hasSnmpFields && (d.community === '' || d.community === null || d.community === '(empty)')) {
        return { matched: true, reason: 'SNMP request sent with empty community string' };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'SNMP-03',
    protocol: 'SNMP',
    fault_name: 'SNMP SET request (configuration change)',
    base_severity: 'HIGH',
    window_seconds: 60,
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Verify authorized device modification and restrict SNMP write access via ACLs.',
    evaluate(record) {
      const sets = Number(getDetail(record, 'set_requests') || 0);
      const pdu = String(getDetail(record, 'pdu_type') || '');
      if (sets > 0 || pdu === 'SetRequest') {
        return { matched: true, reason: `SNMP SET configuration change detected (set_requests=${sets || 1})` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'SNMP-04',
    protocol: 'SNMP',
    fault_name: 'Unanswered SNMP request',
    base_severity: 'MEDIUM',
    window_seconds: 60,
    escalation_threshold: 3,
    escalated_severity: 'HIGH',
    correlation_key: 'SERVER',
    kind: 'ABNORMAL',
    remediation: 'Check SNMP daemon status, community permissions, and UDP port 161 ACLs.',
    evaluate(record) {
      const gets = Number(getDetail(record, 'get_requests') || 0);
      const resps = Number(getDetail(record, 'get_responses') || 0);
      const connState = String(getDetail(record, 'conn_state') || '').toUpperCase();
      const errStatus = String(getDetail(record, 'error_status') || '').toLowerCase();
      const badErr = ['nosuchname', 'badvalue', 'generr', 'toobig', 'authorizationerror'].includes(errStatus);
      if (gets > resps || connState === 'S0' || badErr) {
        return { matched: true, reason: `Unanswered or errored SNMP request (gets=${gets}, resps=${resps}, state=${connState || 'n/a'})` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'SNMP-05',
    protocol: 'SNMP',
    fault_name: 'SNMP polling burst / bulk walk',
    base_severity: 'MEDIUM',
    window_seconds: 1,
    escalation_threshold: 10, // >= 10 transactions in 1s, OR >= 100 get_requests in one session
    correlation_key: 'CLIENT',
    kind: 'TRACKED_FLOW',
    remediation: 'Increase SNMP polling interval and restrict bulk MIB walks to authorized NMS hosts.',
    evaluate(record) {
      const gets = Number(getDetail(record, 'get_requests') || 0);
      if (gets >= 100) {
        return { matched: true, immediate: true, reason: `SNMP session sent ${gets} GET requests (>= 100)` };
      }
      if (gets > 0 || getDetail(record, 'get_bulk_requests') !== undefined) {
        return { matched: true, reason: 'SNMP polling transaction' };
      }
      return null;
    }
  },

  // ======================== SMTP ========================
  {
    catalogue_fault_id: 'SMTP-01',
    protocol: 'SMTP',
    fault_name: 'SMTP service unavailable / temporary failure',
    base_severity: 'MEDIUM',
    window_seconds: 300,
    escalation_threshold: 3,
    escalated_severity: 'HIGH',
    correlation_key: 'SERVER',
    kind: 'ABNORMAL',
    remediation: 'Check SMTP server queue load, greylisting policies, and disk space.',
    evaluate(record) {
      const code = getSmtpReplyCode(record);
      if ([421, 450, 451, 452].includes(code)) {
        return { matched: true, reason: `SMTP temporary failure reply code ${code}` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'SMTP-02',
    protocol: 'SMTP',
    fault_name: 'Message or recipient rejected',
    base_severity: 'MEDIUM',
    window_seconds: 300,
    escalation_threshold: 5,
    escalated_severity: 'HIGH',
    correlation_key: 'CLIENT',
    kind: 'ABNORMAL',
    remediation: 'Verify recipient address validity, SPF/DKIM/DMARC records, and blocklists.',
    evaluate(record) {
      const code = getSmtpReplyCode(record);
      if ([550, 551, 553, 554].includes(code)) {
        return { matched: true, reason: `SMTP permanent rejection reply code ${code}` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'SMTP-03',
    protocol: 'SMTP',
    fault_name: 'SMTP authentication failure',
    base_severity: 'HIGH',
    window_seconds: 60,
    escalation_threshold: 5,
    escalated_severity: 'HIGH',
    correlation_key: 'CLIENT',
    kind: 'TRACKED_FLOW',
    remediation: 'Investigate credential guessing and enforce rate-limiting on SMTP AUTH.',
    evaluate(record) {
      const code = getSmtpReplyCode(record);
      if ([535, 530, 534].includes(code)) {
        return { matched: true, immediate: true, reason: `SMTP authentication failure code ${code}` };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'SMTP-04',
    protocol: 'SMTP',
    fault_name: 'Mail burst / possible spam',
    base_severity: 'HIGH',
    window_seconds: 60,
    escalation_threshold: 51, // > 50 msgs in 60s
    correlation_key: 'CLIENT',
    kind: 'TRACKED_FLOW',
    remediation: 'Throttle outbound SMTP rate and check host for compromise or spam relay.',
    evaluate(record) {
      const rcpt = getDetail(record, 'rcptto', 'rcpt_to');
      if (Array.isArray(rcpt) && rcpt.length > 20) {
        return { matched: true, immediate: true, reason: `Single SMTP transaction addressed ${rcpt.length} recipients (> 20)` };
      }
      if (getDetail(record, 'mailfrom', 'mail_from', 'command') !== undefined) {
        return { matched: true, reason: 'SMTP message transaction' };
      }
      return null;
    }
  },
  {
    catalogue_fault_id: 'SMTP-05',
    protocol: 'SMTP',
    fault_name: 'Unencrypted SMTP session',
    base_severity: 'LOW',
    window_seconds: 60,
    correlation_key: 'FLOW',
    kind: 'ABNORMAL',
    remediation: 'Enable STARTTLS / TLS encryption on SMTP relays on ports 25 and 587.',
    evaluate(record) {
      const tls = getDetail(record, 'tls');
      const tlsStatus = String(getDetail(record, 'tls_status') || '').toUpperCase();
      const port = record.destination_port;
      const unencrypted = tls === false || tlsStatus === 'NONE';
      if (unencrypted && (port === 25 || port === 587 || port === null)) {
        return { matched: true, reason: 'SMTP session carried mail traffic without TLS encryption' };
      }
      return null;
    }
  }
];

/**
 * Evaluates a single normalized record against all rules matching its protocol.
 */
function evaluateRecord(record, rules = FAULT_RULES) {
  if (!record || !record.protocol_name) return [];

  const hits = [];
  for (let i = 0; i < rules.length; i++) {
    const rule = rules[i];
    if (rule.protocol !== record.protocol_name) continue;

    const outcome = rule.evaluate(record);
    if (outcome && outcome.matched) {
      hits.push({
        catalogue_fault_id: rule.catalogue_fault_id,
        protocol: rule.protocol,
        fault_name: rule.fault_name,
        base_severity: outcome.severity_override || rule.base_severity,
        window_seconds: rule.window_seconds || 60,
        escalation_threshold: rule.escalation_threshold || null,
        critical_threshold: rule.critical_threshold || null,
        escalated_severity: rule.escalated_severity || null,
        correlation_key: rule.correlation_key || 'FLOW',
        kind: outcome.immediate ? 'ABNORMAL' : (rule.kind || 'ABNORMAL'),
        remediation: rule.remediation,
        reason: outcome.reason,
        distinctValue: outcome.distinctValue || null,
        record
      });
    }
  }
  return hits;
}

/**
 * Evaluates an array of normalized records using the modular rule catalog.
 */
function evaluateAllRecords(records, rules = FAULT_RULES) {
  if (!Array.isArray(records) || records.length === 0) {
    return [];
  }

  const allHits = [];
  for (let i = 0; i < records.length; i++) {
    const hits = evaluateRecord(records[i], rules);
    for (let j = 0; j < hits.length; j++) {
      allHits.push(hits[j]);
    }
  }
  return allHits;
}

module.exports = {
  FAULT_RULES,
  evaluateRecord,
  evaluateAllRecords
};

// Standalone quick check: node services/e4/e4RuleEngine.js
if (require.main === module) {
  const { normalizeBatch } = require('./e4DataAdapter');
  const { linearSearchRecords } = require('./e4LinearSearch');

  const rawSample = [
    { log_id: 1, protocol_name: 'HTTP', timestamp: '2026-12-15T10:00:00Z', connection_detail: { source_ip: '10.0.0.5', destination_ip: '93.184.216.34', destination_port: 80 }, protocol_detail: { method: 'GET', uri: '/admin', status_code: 502 } },
    { log_id: 2, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:05Z', connection_detail: { source_ip: '10.0.0.5', destination_ip: '8.8.8.8', destination_port: 53 }, protocol_detail: { query_name: 'bad.local', response_code: 'NXDOMAIN' } },
    { log_id: 3, protocol_name: 'HTTP', timestamp: '2026-12-15T10:00:10Z', connection_detail: { source_ip: '10.0.0.5', destination_ip: '93.184.216.34', destination_port: 80 }, protocol_detail: { method: 'GET', uri: '/ok', status_code: 200 } }
  ];

  const { validRecords } = normalizeBatch(rawSample);
  const { matches } = linearSearchRecords(validRecords);
  const hits = evaluateAllRecords(matches);

  console.log('--- E4 Module 3 (e4RuleEngine) Self-Check ---');
  console.log('Total rules loaded:', FAULT_RULES.length);
  console.log('Rule hits:', hits.map((h) => ({
    log_id: h.record.log_id,
    id: h.catalogue_fault_id,
    fault: h.fault_name,
    severity: h.base_severity,
    reason: h.reason
  })));
}
