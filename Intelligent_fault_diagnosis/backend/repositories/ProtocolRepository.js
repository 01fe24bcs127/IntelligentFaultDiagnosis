const BaseRepository = require('./BaseRepository');
const { Protocol, getNextSequence } = require('../models');

class ProtocolRepository extends BaseRepository {
  constructor() {
    super(Protocol);
  }

  async findByProtocolId(protocol_id) {
    return this.findOne({ protocol_id });
  }

  async findByName(protocol_name) {
    return this.findOne({ protocol_name: protocol_name.toUpperCase() });
  }

  async upsertProtocol(protocolData) {
    const existing = await this.findByName(protocolData.protocol_name);
    if (existing) {
      return existing;
    }
    const protocol_id = protocolData.protocol_id || (await getNextSequence('protocol_id'));
    const doc = new Protocol({
      protocol_id,
      protocol_name: protocolData.protocol_name.toUpperCase(),
      description: protocolData.description
    });
    await doc.save();
    return doc.toObject();
  }

  async listProtocols() {
    return this.find({}, { protocol_id: 1 }, 0, 100);
  }
}

module.exports = new ProtocolRepository();
