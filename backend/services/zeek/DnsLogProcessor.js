
const path = require('path');

const { parseZeekLogFile } = require('./ZeekLogParser');
const { mapDnsRecord } = require('./DnsLogMapper');

async function processDnsLogs(dnsFolderPath) {
  const dnsFilePath = path.join(dnsFolderPath, 'dns');
  const connFilePath = path.join(dnsFolderPath, 'conn');

  const dnsResult = await parseZeekLogFile(dnsFilePath);
  const connResult = await parseZeekLogFile(connFilePath);

  // Index connection records using Zeek UID.
  const connectionMap = new Map();

  for (const conn of connResult.records) {
    if (conn.uid) {
      connectionMap.set(conn.uid, conn);
    }
  }

  const records = [];
  const failedRecords = [];

  for (const dns of dnsResult.records) {
    try {
      const conn = connectionMap.get(dns.uid) || null;

      const mappedRecord = mapDnsRecord(dns, conn);

      records.push({
        uid: dns.uid || null,
        ...mappedRecord
      });
    } catch (error) {
      failedRecords.push({
        uid: dns.uid || null,
        reason: error.message
      });
    }
  }

  return {
    protocol: 'DNS',
    totalDnsRecords: dnsResult.records.length,
    totalConnectionRecords: connResult.records.length,
    processedRecords: records.length,
    failedRecords: failedRecords.length,
    matchedRecords: records.filter(
      record => record.connection_data.source_ip
    ).length,
    records,
    errors: failedRecords
  };
}

module.exports = { processDnsLogs };
