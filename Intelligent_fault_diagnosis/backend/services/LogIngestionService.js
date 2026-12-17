const {
  LogRecordRepository,
  ConnectionDetailRepository,
  ProtocolDetailRepository,
  MetricRepository,
  ProtocolRepository
} = require('../repositories');

const { NotFoundException, ValidationException } = require('../exceptions');
const net = require('net');

class LogIngestionService {
  /**
   * E2 -> E1
   * Ingests protocol logs, connection details,
   * protocol-specific details and performance metrics.
   */
  async ingestCompleteLogEntry(entryData) {
    const {
      file_id,
      protocol_name,
      timestamp,
      event_type,
      log_data,
      raw_record,
      connection_data,
      protocol_details,
      metrics
    } = entryData;

    // Validate file ID and protocol
    if (
      !Number.isInteger(Number(file_id)) ||
      Number(file_id) <= 0 ||
      !protocol_name ||
      typeof protocol_name !== 'string'
    ) {
      throw new ValidationException(
        'A positive file_id and protocol_name are required.'
      );
    }

    // Validate timestamp
    if (
      timestamp &&
      (!(timestamp instanceof Date) ||
        Number.isNaN(timestamp.getTime()))
    ) {
      throw new ValidationException(
        'timestamp must be a valid date.'
      );
    }

    // Validate connection information
    if (
      !connection_data ||
      !net.isIP(String(connection_data.source_ip || '')) ||
      !net.isIP(String(connection_data.destination_ip || ''))
    ) {
      throw new ValidationException(
        'Valid source_ip and destination_ip addresses are required.'
      );
    }

    // Validate ports
    for (const field of ['source_port', 'destination_port']) {
      const port = connection_data[field];

      if (
        port === undefined ||
        port === null ||
        !Number.isInteger(Number(port)) ||
        Number(port) < 0 ||
        Number(port) > 65535
      ) {
        throw new ValidationException(
          `${field} must be an integer between 0 and 65535.`
        );
      }
    }

    // Validate transport protocol
    if (
      connection_data.transport_protocol &&
      typeof connection_data.transport_protocol !== 'string'
    ) {
      throw new ValidationException(
        'transport_protocol must be a string.'
      );
    }

    // Validate log data
    if (
      log_data !== undefined &&
      typeof log_data !== 'string'
    ) {
      throw new ValidationException(
        'log_data must be a string.'
      );
    }

    if (
      raw_record !== undefined &&
      typeof raw_record !== 'string'
    ) {
      throw new ValidationException(
        'raw_record must be a string.'
      );
    }

    // Validate protocol-specific details
    if (
      protocol_details !== undefined &&
      (
        typeof protocol_details !== 'object' ||
        protocol_details === null ||
        Array.isArray(protocol_details)
      )
    ) {
      throw new ValidationException(
        'protocol_details must be an object.'
      );
    }

    // Validate metrics
    if (metrics !== undefined && !Array.isArray(metrics)) {
      throw new ValidationException(
        'metrics must be an array.'
      );
    }

    for (const [index, metric] of (metrics || []).entries()) {
      if (!metric || typeof metric !== 'object') {
        throw new ValidationException(
          `Metric at index ${index} must be an object.`
        );
      }

      const name = metric.metric_name || metric.name;

      const value =
        metric.metric_value !== undefined
          ? metric.metric_value
          : metric.value;

      if (
        !name ||
        typeof name !== 'string' ||
        value === undefined ||
        value === null ||
        !Number.isFinite(Number(value))
      ) {
        throw new ValidationException(
          `Metric at index ${index} requires a name and numeric value.`
        );
      }

      const metricTime =
        metric.calculated_time || metric.calculated_at;

      if (
        metricTime &&
        Number.isNaN(new Date(metricTime).getTime())
      ) {
        throw new ValidationException(
          `Metric at index ${index} has an invalid calculated_time.`
        );
      }

      if (
        metric.unit !== undefined &&
        typeof metric.unit !== 'string'
      ) {
        throw new ValidationException(
          `Metric at index ${index} has an invalid unit.`
        );
      }
    }

    // Confirm protocol exists in database
    const normalizedProtocol = protocol_name.toUpperCase();

    const proto = await ProtocolRepository.findByName(
      normalizedProtocol
    );

    if (!proto) {
      throw new NotFoundException(
        `Protocol '${normalizedProtocol}' is not supported or registered.`
      );
    }

    // 1. Insert master log record
    const log = await LogRecordRepository.insertLogRecord({
      file_id: Number(file_id),
      protocol_id: proto.protocol_id,
      timestamp: timestamp || new Date(),
      event_type: event_type || 'PACKET_EVENT',
      log_data: log_data || raw_record || ''
    });

    // 2. Insert connection details
    let conn = null;

    conn = await ConnectionDetailRepository.insertConnectionDetail({
      log_id: log.log_id,
      source_ip: connection_data.source_ip,
      source_port: Number(connection_data.source_port),
      destination_ip: connection_data.destination_ip,
      destination_port: Number(connection_data.destination_port),
      transport_protocol:
        connection_data.transport_protocol || 'TCP'
    });

    // 3. Insert protocol-specific details
    let details = null;

    if (
      protocol_details &&
      Object.keys(protocol_details).length > 0
    ) {
      details = await ProtocolDetailRepository.insertProtocolDetail(
        normalizedProtocol,
        log.log_id,
        protocol_details
      );
    }

    // 4. Insert performance metrics
    const insertedMetrics = [];

    for (const metricData of metrics || []) {
      const metric = await MetricRepository.insertMetric({
        log_id: log.log_id,
        file_id: Number(file_id),
        metric_name:
          metricData.metric_name || metricData.name,
        metric_value:
          metricData.metric_value !== undefined
            ? Number(metricData.metric_value)
            : Number(metricData.value),
        unit:
          metricData.unit ||
          metricData.metric_unit ||
          '',
        calculated_time:
          metricData.calculated_time ||
          metricData.calculated_at ||
          new Date()
      });

      insertedMetrics.push(metric);
    }

    // Storage acknowledgement
    return {
      success: true,
      log_id: log.log_id,
      file_id: Number(file_id),
      protocol: normalizedProtocol,
      timestamp: log.timestamp,
      connection: conn,
      details,
      metrics_count: insertedMetrics.length
    };
  }
}

module.exports = new LogIngestionService();