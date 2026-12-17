
/**
 * Engine E2: Modular Protocol Analyzer - SMTP
 * Module 3: Protocol-Specific Analysis
 *
 * Extracts SMTP commands, reply codes, addresses and TLS indicators.
 * Does not invent missing values or assume TLS establishment.
 */

function getValue(...values) {
  return values.find(value =>
    value !== undefined &&
    value !== null &&
    value !== '' &&
    value !== '-'
  );
}

function analyzeSmtp(packet = {}) {
  const details = packet.details || {};
  const tcp = packet.tcp || {};
  const raw = packet.rawLine || '';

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

  const isResponse = [25, 587, 465].includes(sourcePort);
  const isRequest = [25, 587, 465].includes(destinationPort);

  // Extract actual SMTP command.
  let command = getValue(
    packet.command,
    packet.smtp_command,
    details.command
  );

  if (command === undefined) {
    const match = raw.match(
      /\b(STARTTLS|EHLO|HELO|MAIL FROM|RCPT TO|DATA|QUIT|AUTH|RSET|NOOP|VRFY|EXPN)\b/i
    );

    if (match) command = match[1].toUpperCase();
  }

  // Extract actual SMTP reply.
  let replyCode = getValue(
    packet.reply_code,
    packet.replyCode,
    details.reply_code
  );

  if (replyCode === undefined && isResponse) {
    const match = raw.match(/^\s*(\d{3})\b/);
    if (match) replyCode = Number(match[1]);
  }

  if (replyCode !== undefined) {
    const parsedCode = Number(replyCode);
    replyCode = Number.isNaN(parsedCode)
      ? replyCode
      : parsedCode;
  }

  const replyMessage = getValue(
    packet.reply_message,
    packet.reply,
    details.reply_message
  );

  const mailFrom = getValue(
    packet.mail_from,
    packet.mailfrom,
    details.mail_from
  );

  const recipient = getValue(
    packet.rcpt_to,
    packet.rcptto,
    details.rcpt_to
  );

  const isFailed =
    typeof replyCode === 'number' && replyCode >= 400;

  const isStartTls =
    String(command || '').toUpperCase() === 'STARTTLS' ||
    /\bSTARTTLS\b/i.test(raw);

  // STARTTLS command alone does not prove TLS was established.
  const tlsStatus = getValue(
    packet.tls_status,
    details.tls_status
  );

  let indicator = null;

  if (isFailed) {
    indicator = `SMTP_COMMAND_FAILURE_${replyCode}`;
  }

  return {
    smtp_version: getValue(
      packet.smtp_version,
      packet.version,
      details.smtp_version
    ),

    message_type: isStartTls
      ? 'STARTTLS'
      : getValue(packet.message_type, details.message_type),

    request_id: getValue(
      packet.request_id,
      packet.trans_id,
      details.request_id
    ),

    error_status: isFailed
      ? 'ERROR'
      : replyCode !== undefined
        ? 'SUCCESS'
        : undefined,

    command,
    mail_from: mailFrom,
    rcpt_to: recipient,

    reply_code: replyCode,
    reply_message: replyMessage,

    tls_status: tlsStatus,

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

module.exports = { analyzeSmtp };
