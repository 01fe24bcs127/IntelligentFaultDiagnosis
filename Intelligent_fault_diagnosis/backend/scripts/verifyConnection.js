const { validateConnection, closeConnection } = require('../config/database');

async function check() {
  console.log('Testing connection to MongoDB...');
  const result = await validateConnection();
  console.log('Result:', result);
  await closeConnection();
  process.exit(result.success ? 0 : 1);
}

check();
