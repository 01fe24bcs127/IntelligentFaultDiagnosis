const express = require('express');
const router = express.Router();
const DashboardController = require('../controllers/DashboardController');

router.get('/summary', DashboardController.getSummary);
router.get('/overview', DashboardController.getOverview);
router.post('/upload', DashboardController.uploadLogs);

module.exports = router;
