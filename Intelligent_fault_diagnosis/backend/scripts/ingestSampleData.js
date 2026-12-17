/**
 * Additive Sample Log Ingestion Script
 * Ingests sample packets across all 7 protocols without dropping any existing records.
 */
const { connectDatabase, closeConnection } = require('../config/database');
const { CaptureFile, getNextSequence } = require('../models');
const { ingestLogsFromConvertedFiles } = require('./parseAndIngestLogs');

async function ingestSampleData() {
  try {
    await connectDatabase();
    console.log('[Sample Ingest] Connected to MongoDB.');

    // Check if capture files already exist
    let cap = await CaptureFile.findOne();
    if (!cap) {
      const fileId = await getNextSequence('file_id');
      cap = await CaptureFile.create({
        file_id: fileId,
        user_id: 1,
        file_name: 'sample_wired_capture.pcap',
        file_type: 'pcap',
        file_size: 204800,
        processing_status: 'PROCESSED'
      });
      console.log(`[Sample Ingest] Created baseline capture file (ID: ${fileId}).`);
    }

    const count = await ingestLogsFromConvertedFiles(cap.file_id, 15);
    console.log(`[Sample Ingest] Successfully ingested ${count} real log records across 7 protocols.`);
  } catch (error) {
    console.error('[Sample Ingest] Error:', error);
  } finally {
    await closeConnection();
  }
}

if (require.main === module) {
  ingestSampleData();
}

module.exports = { ingestSampleData };
