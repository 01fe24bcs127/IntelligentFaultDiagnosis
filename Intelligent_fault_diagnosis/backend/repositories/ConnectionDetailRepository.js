const BaseRepository = require('./BaseRepository');
const { ConnectionDetail, getNextSequence } = require('../models');

class ConnectionDetailRepository extends BaseRepository {
  constructor() {
    super(ConnectionDetail);
  }

  /**
   * Operation 5: Insert connection details.
   */
  async insertConnectionDetail(detailData) {
    const connection_id = await getNextSequence('connection_id');
    const doc = new ConnectionDetail({
      connection_id,
      detail_id: connection_id,
      log_id: detailData.log_id,
      source_ip: detailData.source_ip,
      source_port: detailData.source_port,
      destination_ip: detailData.destination_ip,
      destination_port: detailData.destination_port,
      transport_protocol: detailData.transport_protocol || 'TCP'
    });
    await doc.save();
    return doc.toObject();
  }

  async findByLogId(log_id) {
    return this.findOne({ log_id });
  }
}

module.exports = new ConnectionDetailRepository();
