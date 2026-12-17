/**
 * Engine E3 Routes
 * Mounts task submission, polling, and concurrency status endpoints
 */
const express = require('express');
const router = express.Router();
const E3TaskController = require('../controllers/E3TaskController');

router.post('/tasks', E3TaskController.submitTask);
router.get('/tasks/status', E3TaskController.getPoolStatus);
router.get('/tasks/:taskId', E3TaskController.getTaskStatus);
router.get('/tasks', E3TaskController.listTasks);

module.exports = router;
