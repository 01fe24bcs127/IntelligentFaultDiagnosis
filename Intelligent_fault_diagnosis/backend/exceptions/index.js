const BaseException = require('./BaseException');
const NotFoundException = require('./NotFoundException');
const ValidationException = require('./ValidationException');
const DuplicateKeyException = require('./DuplicateKeyException');
const DatabaseException = require('./DatabaseException');

module.exports = {
  BaseException,
  NotFoundException,
  ValidationException,
  DuplicateKeyException,
  DatabaseException
};
