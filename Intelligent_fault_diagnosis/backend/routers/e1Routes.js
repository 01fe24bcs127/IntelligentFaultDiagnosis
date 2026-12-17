/**
 * Engine E1 Routes
 * Mounts Data Ingestion and Query Processing endpoints
 */
const express = require('express');
const router = express.Router();
const E1IngestController = require('../controllers/E1IngestController');
const E1QueryController = require('../controllers/E1QueryController');

// Data Ingestion Endpoints (Called by E2 and E4)
router.post('/ingest/protocol-data', E1IngestController.ingestProtocolData);
router.post('/ingest/diagnosis', E1IngestController.ingestDiagnosis);

// Query Processing Endpoints (Called by E4 and E5)
router.get('/records', E1QueryController.getRecords);
router.get('/metrics', E1QueryController.getMetrics);
router.get('/rules', E1QueryController.getRules);
router.get('/diagnoses', E1QueryController.getDiagnoses);
router.get('/files', E1QueryController.getFiles);

module.exports = router;
