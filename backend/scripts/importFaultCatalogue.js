
const fs = require('fs');
const path = require('path');

const {
  connectDatabase,
  closeConnection
} = require('../config/database');

const {
  FaultRule,
  Protocol,
  Counter,
  getNextSequence
} = require('../models');

// Read CSV while supporting quoted commas and line breaks.
function parseCSV(content) {
  const rows = [];
  let row = [];
  let value = '';
  let insideQuotes = false;

  for (let i = 0; i < content.length; i++) {
    const char = content[i];

    if (char === '"') {
      if (insideQuotes && content[i + 1] === '"') {
        value += '"';
        i++;
      } else {
        insideQuotes = !insideQuotes;
      }
    } else if (char === ',' && !insideQuotes) {
      row.push(value.trim());
      value = '';
    } else if ((char === '\n' || char === '\r') && !insideQuotes) {
      if (char === '\r' && content[i + 1] === '\n') i++;

      row.push(value.trim());
      if (row.some(cell => cell !== '')) rows.push(row);

      row = [];
      value = '';
    } else {
      value += char;
    }
  }

  row.push(value.trim());
  if (row.some(cell => cell !== '')) rows.push(row);

  return rows;
}

async function importFaultCatalogue() {
  try {
    await connectDatabase();

    console.log('Connected to MongoDB.');

    const csvPath = path.join(
      __dirname,
      '../data/faultCatalogue.csv'
    );

    if (!fs.existsSync(csvPath)) {
      throw new Error('faultCatalogue.csv was not found in backend/data.');
    }

    const content = fs.readFileSync(csvPath, 'utf8')
      .replace(/^\uFEFF/, '');

    const rows = parseCSV(content);

    if (rows.length < 2) {
      throw new Error('CSV file contains no fault rules.');
    }

    const headers = rows[0];

    const requiredColumns = [
      'Fault ID',
      'Protocol',
      'Fault Name',
      'Threshold / Trigger Condition',
      'Log Source & Fields',
      'Priority',
      'Alert',
      'Evidence in Uploaded Logs',
      'Present in Logs?'
    ];

    for (const column of requiredColumns) {
      if (!headers.includes(column)) {
        throw new Error(`Missing CSV column: ${column}`);
      }
    }

    const records = rows.slice(1).map(row => {
      const record = {};

      headers.forEach((header, index) => {
        record[header] = row[index] || '';
      });

      return record;
    });

    console.log(`Found ${records.length} catalogue rules.`);

    if (records.length !== 35) {
      throw new Error(
        `Expected 35 rules, but found ${records.length}.`
      );
    }

    // Keep the existing protocol IDs from MongoDB.
    const protocolMap = {};

    for (const name of [
      'DNS', 'DNSSEC', 'DHCP',
      'HTTP', 'FTP', 'SNMP', 'SMTP'
    ]) {
      const protocol = await Protocol.findOne({
        protocol_name: name
      });

      if (!protocol) {
        throw new Error(
          `Protocol ${name} is missing from the protocols collection.`
        );
      }

      protocolMap[name] = protocol.protocol_id;
    }

    // Ensure the rule counter starts above existing rule IDs.
    const highestRule = await FaultRule.findOne()
      .sort({ rule_id: -1 })
      .select('rule_id')
      .lean();

    const highestId = highestRule
      ? highestRule.rule_id
      : 0;

    await Counter.findByIdAndUpdate(
      'rule_id',
      { $max: { seq: highestId } },
      { upsert: true, new: true }
    );

    let inserted = 0;
    let skipped = 0;

    for (const item of records) {
      const catalogueId = item['Fault ID'];
      const protocolName = item['Protocol'].toUpperCase();

      if (!catalogueId || !protocolMap[protocolName]) {
        throw new Error(
          `Invalid fault ID or protocol: ${catalogueId}`
        );
      }

      // Do not import the same catalogue rule twice.
      const existing = await FaultRule.findOne({
        catalogue_fault_id: catalogueId
      });

      if (existing) {
        skipped++;
        continue;
      }

      const ruleId = await getNextSequence('rule_id');

      await FaultRule.create({
        rule_id: ruleId,
        catalogue_fault_id: catalogueId,
        protocol_id: protocolMap[protocolName],
        rule_name: item['Fault Name'],
        condition: item['Threshold / Trigger Condition'],
        threshold_condition: item['Threshold / Trigger Condition'],
        log_source_fields: item['Log Source & Fields'],
        description: item['Evidence in Uploaded Logs'],
        priority: item['Priority'].toUpperCase(),
        alert_template: item['Alert'],
        evidence_in_uploaded_logs: item['Evidence in Uploaded Logs'],
        present_in_logs: item['Present in Logs?']
      });

      inserted++;

      console.log(`Imported ${catalogueId}`);
    }

    console.log('\nFault catalogue import completed.');
    console.log(`Inserted: ${inserted}`);
    console.log(`Already existed: ${skipped}`);
    console.log(`Total catalogue rules: ${records.length}`);

    const total = await FaultRule.countDocuments({
      catalogue_fault_id: { $exists: true }
    });

    console.log(`Catalogue rules currently in MongoDB: ${total}`);

  } catch (error) {
    console.error('\nImport failed:', error.message);
    process.exitCode = 1;
  } finally {
    await closeConnection();
  }
}

importFaultCatalogue();
