const fs = require('fs');
const path = require('path');
const { LogIngestionService } = require('../services');
const { parsePacketLine, deriveProtocolDetails } = require('../services/PacketLogParser');

const PRIMARY_LOGS_DIR = path.resolve(__dirname, '../data/logs/7protocols');
const FALLBACK_LOGS_DIR = path.resolve(
  'C:/Users/Aishwarya Vaidyamath/.gemini/antigravity/brain/3963cc70-9768-4074-9136-24894850028e/scratch/logs/7protocols'
);
const LOGS_BASE_DIR = fs.existsSync(PRIMARY_LOGS_DIR) ? PRIMARY_LOGS_DIR : FALLBACK_LOGS_DIR;

/**
 * Ingests converted logs from scratch/logs/7protocols into MongoDB Compass.
 */
async function ingestLogsFromConvertedFiles(fileId, maxPacketsPerFile = 10) {
  if (!fs.existsSync(LOGS_BASE_DIR)) {
    console.warn(`[Log Ingest] Directory not found: ${LOGS_BASE_DIR}. Skipping file ingestion.`);
    return 0;
  }

  const protocols = ['dhcp', 'dns', 'dnssec', 'ftp', 'http', 'smtp', 'snmp'];
  let totalIngested = 0;

  for (const proto of protocols) {
    const protoDir = path.join(LOGS_BASE_DIR, proto);
    if (!fs.existsSync(protoDir)) continue;

    const files = fs.readdirSync(protoDir).filter(f => f.endsWith('.log'));
    // Process top 2 files per protocol
    for (const file of files.slice(0, 2)) {
      const filePath = path.join(protoDir, file);
      const lines = fs.readFileSync(filePath, 'utf8').split('\n');
      const pktLines = lines.filter(l => /^\d{6}/.test(l.trim()));

      for (const pl of pktLines.slice(0, maxPacketsPerFile)) {
        const parsed = parsePacketLine(pl);
        if (!parsed) continue;

        const protoName = proto.toUpperCase();
        const details = deriveProtocolDetails(protoName, parsed, file);

        await LogIngestionService.ingestCompleteLogEntry({
          file_id: fileId,
          protocol_name: protoName,
          timestamp: new Date(parsed.timestamp),
          event_type: `${protoName}_${parsed.proto}`,
          log_data: parsed.rawLine,
          connection_data: {
            source_ip: parsed.srcIp,
            source_port: parsed.srcPort,
            destination_ip: parsed.dstIp,
            destination_port: parsed.dstPort,
            transport_protocol: parsed.proto
          },
          protocol_details: details,
          metrics: [
            {
              metric_name: 'frame_length',
              metric_value: parsed.frameLen,
              unit: 'bytes'
            },
            {
              metric_name: 'payload_bytes',
              metric_value: parsed.proto === 'TCP' ? (parsed.tcp.payload || 0) : (parsed.udp.udpLen || 0),
              unit: 'bytes'
            }
          ]
        });

        totalIngested++;
      }
    }
  }

  return totalIngested;
}

module.exports = {
  ingestLogsFromConvertedFiles,
  parsePacketLine,
  deriveProtocolDetails
};
