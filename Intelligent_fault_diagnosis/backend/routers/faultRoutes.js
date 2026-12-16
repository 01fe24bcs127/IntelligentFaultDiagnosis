const express = require('express');
const router = express.Router();
const FaultController = require('../controllers/FaultController');

router.get('/rules', FaultController.getRules);
router.post('/rules', FaultController.addRule);
router.post('/diagnoses', FaultController.submitDiagnosis);
router.get('/diagnoses', FaultController.listDiagnoses);
router.get('/diagnoses/:id', FaultController.getDiagnosisById);

module.exports = router;
