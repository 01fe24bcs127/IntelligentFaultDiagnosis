/**
 * Engine E4 Routes (Protocol Fault Analysis Engine Interface)
 */
const express = require('express');
const router = express.Router();
const E4Controller = require('../controllers/E4Controller');

router.post('/analyze', E4Controller.analyze);
router.get('/rules', E4Controller.listRules);

module.exports = router;
