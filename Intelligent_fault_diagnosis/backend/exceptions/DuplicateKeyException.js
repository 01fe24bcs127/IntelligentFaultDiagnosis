const BaseException = require('./BaseException');

class DuplicateKeyException extends BaseException {
  constructor(message = 'Resource with this key already exists', details = null) {
    super(message, 409, details);
  }
}

module.exports = DuplicateKeyException;
