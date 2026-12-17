
function mapDnsRecord(dns, conn = null) {
  if (!dns || typeof dns !== 'object') {
    throw new Error('Invalid Zeek DNS record');
  }

  const sourceIP =
    dns['id.orig_h'] || conn?.['id.orig_h'];

  const sourcePort =
    dns['id.orig_p'] ?? conn?.['id.orig_p'];

  const destinationIP =
    dns['id.resp_h'] || conn?.['id.resp_h'];

  const destinationPort =
    dns['id.resp_p'] ?? conn?.['id.resp_p'];

  if (
    !sourceIP ||
    sourcePort == null ||
    !destinationIP ||
    destinationPort == null
  ) {
    throw new Error(
      'DNS record is missing connection details'
    );
  }

  const timestamp =
    dns.ts != null
      ? new Date(dns.ts * 1000)
      : null;

  const answers = Array.isArray(dns.answers)
    ? dns.answers
    : null;

  const ttls = Array.isArray(dns.TTLs)
    ? dns.TTLs
    : null;

  return {
    timestamp,

    protocol_name: 'DNS',

    connection_data: {
      source_ip: sourceIP,
      source_port: sourcePort,
      destination_ip: destinationIP,
      destination_port: destinationPort,
      transport_protocol: dns.proto || conn?.proto || 'udp'
    },

    log_data: JSON.stringify(dns),

    protocol_details: {
      transaction_id:
        dns.trans_id != null
          ? String(dns.trans_id)
          : undefined,

      query_name: dns.query ?? undefined,
      query_type: dns.qtype_name ?? undefined,
      response_code: dns.rcode_name ?? undefined,

      query_class: dns.qclass,
      query_class_name: dns.qclass_name,
      query_type_code: dns.qtype,

      rtt: dns.rtt,

      answer_count:
        answers !== null
          ? answers.length
          : undefined,

      answers: answers ?? undefined,
      ttls: ttls ?? undefined,

      is_response: dns.rcode_name != null,

      authoritative_answer: dns.AA,
      truncated: dns.TC,
      recursion_requested: dns.RD,
      recursion_available: dns.RA,

      z: dns.Z,
      rejected: dns.rejected
    },

    metrics: []
  };
}

module.exports = { mapDnsRecord };
