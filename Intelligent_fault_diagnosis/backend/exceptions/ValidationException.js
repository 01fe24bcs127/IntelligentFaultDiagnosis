const BaseException = require('./BaseException');

class ValidationException extends BaseException {
  constructor(message = 'Invalid request parameters or payload', details = null) {
    super(message, 400, details);
  }
}

module.exports = ValidationException;
