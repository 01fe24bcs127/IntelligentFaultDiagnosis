const { DashboardRepository, LogRecordRepository } = require('../repositories');

class DashboardService {
  /**
   * Invoked by E5 (Fault Visualization & Alert Engine):
   * Retrieves summary statistics, protocol distribution, and recent alerts.
   */
  async getDashboardData() {
    return DashboardRepository.getDashboardSummary();
  }

  async getDashboardOverview(limit = 50) {
    return DashboardRepository.getDashboardOverview(limit);
  }

  /**
   * Invoked by E5 search view for querying filtered logs.
   */
  async searchLogs(filters = {}) {
    return LogRecordRepository.searchAndFilterLogs(filters);
  }
}

module.exports = new DashboardService();
