const express = require('express');
const router = express.Router();
const CaptureController = require('../controllers/CaptureController');

router.post('/', CaptureController.register);
router.get('/', CaptureController.list);
router.get('/:id', CaptureController.getById);
router.patch('/:id/status', CaptureController.updateStatus);

module.exports = router;
