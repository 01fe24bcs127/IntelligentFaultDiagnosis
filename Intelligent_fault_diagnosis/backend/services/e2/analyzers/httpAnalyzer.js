
/**
 * Engine E2: Modular Protocol Analyzer - HTTP
 * Module 3: Protocol-Specific Analysis
 *
 * Extracts HTTP attributes from actual packet and Zeek log data.
 * Does not invent missing values.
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

function analyzeHttp(packet = {}) {
  const details = packet.details || {};
  const tcp = packet.tcp || {};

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

  const httpPorts = [80, 8080, 8001];

  const isResponse = httpPorts.includes(sourcePort);
  const isRequest = httpPorts.includes(destinationPort);

  const raw = packet.rawLine || '';
  
  // Extract actual HTTP request method.
  let method = getValue(
    packet.method,
    packet.http_method,
    details.method
  );

  if (method === undefined) {
    const match = raw.match(
      /\b(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH|CONNECT|TRACE)\b/i
    );
    if (match) method = match[1].toUpperCase();
  }

  // Extract actual HTTP response status.
  let statusCode = getValue(
    packet.status_code,
    packet.statusCode,
    details.status_code
  );

  if (statusCode === undefined && isResponse) {
    const match = raw.match(/\b([1-5]\d{2})\b/);
    if (match) statusCode = Number(match[1]);
  }

  if (statusCode !== undefined) {
    const parsedStatus = Number(statusCode);
    statusCode = Number.isNaN(parsedStatus)
      ? statusCode
      : parsedStatus;
  }

  // Extract actual host and URI.
  const host = getValue(
    packet.host,
    packet.hostname,
    details.host
  );

  const uri = getValue(
    packet.uri,
    packet.request_uri,
    details.uri
  );

  const userAgent = getValue(
    packet.user_agent,
    packet.useragent,
    details.user_agent
  );

  const httpVersion = getValue(
    packet.http_version,
    packet.version,
    details.http_version
  );

  const isFailed =
    typeof statusCode === 'number' && statusCode >= 400;

  let indicator = null;

  if (typeof statusCode === 'number' && statusCode >= 500) {
    indicator = `HTTP_SERVER_ERROR_${statusCode}`;
  } else if (typeof statusCode === 'number' && statusCode >= 400) {
    indicator = `HTTP_CLIENT_ERROR_${statusCode}`;
  }

  return {
    method,
    host,
    uri,
    status_code: statusCode,
    user_agent: userAgent,
    http_version: httpVersion,

    tcp_flags: getValue(
      tcp.flags,
      packet.tcp_flags
    ),

    seq_number: getValue(
      tcp.seq,
      packet.seq_number
    ),

    ack_number: getValue(
      tcp.ack,
      packet.ack_number
    ),

    payload_size: getValue(
      tcp.payload,
      packet.payload_size
    ),

    frame_length: getValue(
      packet.frameLen,
      packet.frame_length
    ),

    is_response: isResponse,
    is_request: isRequest,

    indicator,
    is_failed: isFailed
  };
}

module.exports = { analyzeHttp };
