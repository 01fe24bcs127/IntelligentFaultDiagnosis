const express = require('express');
const router = express.Router();
const LogController = require('../controllers/LogController');

router.post('/ingest', LogController.ingest);
router.get('/search', LogController.search);
router.get('/:id', LogController.getById);

module.exports = router;
