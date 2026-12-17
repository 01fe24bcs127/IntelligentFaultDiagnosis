
const fs = require('fs').promises;

function convertValue(value, type = 'string') {
  if (
    value === '-' ||
    value === '(empty)' ||
    value === ''
  ) {
    return null;
  }

  if (type === 'bool') {
    return value === 'T';
  }

  if (
    type === 'count' ||
    type === 'port' ||
    type === 'int'
  ) {
    const number = Number(value);
    return Number.isNaN(number) ? null : number;
  }

  if (type === 'time' || type === 'interval') {
    const number = Number(value);
    return Number.isNaN(number) ? null : number;
  }

  if (
    type.startsWith('vector[') ||
    type.startsWith('set[')
  ) {
    const innerType = type.slice(
      type.indexOf('[') + 1,
      -1
    );

    return value.split(',').map(item =>
      convertValue(item, innerType)
    );
  }

  return value;
}

async function parseZeekLogFile(filePath) {
  const content = await fs.readFile(filePath, 'utf8');
  const lines = content.split(/\r?\n/);

  let fields = [];
  let types = [];
  let separator = '\t';

  const records = [];
  const malformedLines = [];

  for (let lineNumber = 1; lineNumber <= lines.length; lineNumber++) {
    const line = lines[lineNumber - 1];

    if (!line.trim()) continue;

    if (line.startsWith('#separator')) {
      const match = line.match(/^#separator\s+(.+)$/);

      if (match) {
        separator = match[1] === '\\x09'
          ? '\t'
          : match[1];
      }
      continue;
    }

    if (line.startsWith('#fields')) {
      fields = line.slice(8).split(separator);
      continue;
    }

    if (line.startsWith('#types')) {
      types = line.slice(7).split(separator);
      continue;
    }

    if (line.startsWith('#')) continue;

    if (!fields.length) {
      malformedLines.push({
        lineNumber,
        reason: 'Missing Zeek #fields header'
      });
      continue;
    }

    const values = line.split(separator);

    if (values.length !== fields.length) {
      malformedLines.push({
        lineNumber,
        reason: 'Field count does not match header',
        expected: fields.length,
        received: values.length
      });
      continue;
    }

    const record = {};

    fields.forEach((field, index) => {
      record[field] = convertValue(
        values[index],
        types[index] || 'string'
      );
    });

    records.push(record);
  }

  return {
    fields,
    types,
    totalRecords: records.length,
    malformedCount: malformedLines.length,
    malformedLines,
    records
  };
}

module.exports = {
  parseZeekLogFile,
  convertValue
};
