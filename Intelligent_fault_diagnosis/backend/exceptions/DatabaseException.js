const BaseException = require('./BaseException');

class DatabaseException extends BaseException {
  constructor(message = 'Database operation failed', details = null) {
    super(message, 500, details);
  }
}

module.exports = DatabaseException;
