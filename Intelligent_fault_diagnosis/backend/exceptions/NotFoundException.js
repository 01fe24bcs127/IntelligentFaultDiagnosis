const BaseException = require('./BaseException');

class NotFoundException extends BaseException {
  constructor(message = 'Requested resource not found', details = null) {
    super(message, 404, details);
  }
}

module.exports = NotFoundException;
