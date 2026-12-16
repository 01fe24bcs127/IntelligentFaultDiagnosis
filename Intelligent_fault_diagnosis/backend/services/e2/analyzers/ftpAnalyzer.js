
/**
 * Engine E2: Modular Protocol Analyzer - FTP
 * Module 3: Protocol-Specific Analysis
 *
 * Extracts FTP commands, reply codes and transfer information.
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

function analyzeFtp(packet = {}) {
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

  const isResponse = Number(sourcePort) === 21;

  let command = getValue(
    packet.command,
    packet.ftp_command,
    details.command
  );

  let replyCode = getValue(
    packet.reply_code,
    packet.replyCode,
    details.reply_code
  );

  // Extract command only when present in the record.
  if (command === undefined) {
    const match = raw.match(
      /\b(USER|PASS|CWD|RETR|STOR|PASV|PORT|LIST|NLST|QUIT|DELE|MKD|RMD|PWD|TYPE|SYST)\b/i
    );
    if (match) command = match[1].toUpperCase();
  }

  // Extract FTP response code from actual response text.
  if (replyCode === undefined && isResponse) {
    const match = raw.match(/^\s*(\d{3})\b/);
    if (match) replyCode = Number(match[1]);
  }

  if (replyCode !== undefined) {
    const parsedCode = Number(replyCode);
    replyCode = Number.isNaN(parsedCode) ? replyCode : parsedCode;
  }

  const isFailed =
    typeof replyCode === 'number' && replyCode >= 400;

  let transferStatus;

  if (isFailed) {
    transferStatus = 'FAILED';
  } else if (replyCode === 230) {
    transferStatus = 'COMPLETED';
  } else if (replyCode === 331 || replyCode === 332) {
    transferStatus = 'AUTHENTICATING';
  } else {
    transferStatus = getValue(
      packet.transfer_status,
      details.transfer_status
    );
  }

  let indicator = null;

  if (replyCode === 530) {
    indicator = 'FTP_AUTH_FAILURE_530';
  } else if (isFailed) {
    indicator = `FTP_COMMAND_FAILURE_${replyCode}`;
  }

  const tcp = packet.tcp || {};

  return {
    command,
    reply_code: replyCode,

    username: getValue(
      packet.username,
      packet.user,
      details.username
    ),

    file_name: getValue(
      packet.file_name,
      packet.transfer_file,
      details.file_name
    ),

    transfer_mode: getValue(
      packet.transfer_mode,
      details.transfer_mode
    ),

    transfer_status: transferStatus,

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

    indicator,
    is_failed: isFailed
  };
}

module.exports = { analyzeFtp };
