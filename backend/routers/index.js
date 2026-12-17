const express = require('express');
const router = express.Router();

const captureRoutes = require('./captureRoutes');
const logRoutes = require('./logRoutes');
const faultRoutes = require('./faultRoutes');
const dashboardRoutes = require('./dashboardRoutes');
const authRoutes = require('./authRoutes');
const e1Routes = require('./e1Routes');
const e2Routes = require('./e2Routes');
const e3Routes = require('./e3Routes');
const e4Routes = require('./e4Routes');

router.use('/auth', authRoutes);
router.use('/e1', e1Routes);
router.use('/e2', e2Routes);
router.use('/e3', e3Routes);
router.use('/e4', e4Routes);
router.use('/capture', captureRoutes);
router.use('/logs', logRoutes);
router.use('/faults', faultRoutes);
router.use('/dashboard', dashboardRoutes);

module.exports = router;
