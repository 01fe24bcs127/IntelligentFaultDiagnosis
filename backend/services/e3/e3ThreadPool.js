/**
 * Engine E3: Fixed Thread Pool and Scheduler (Module 3)
 * Manages fixed-size pool of worker threads.
 * Schedules queued tasks according to First-Come-First-Served (FIFO) order.
 * Ensures no unlimited thread creation and safe concurrency execution.
 */
const { Worker } = require('worker_threads');
const path = require('path');
const { taskQueue } = require('./e3TaskQueue');
const { taskStatusManager, TASK_STATES } = require('./e3TaskStatus');
const Mutex = require('./e3Mutex');

const WORKER_SCRIPT = path.join(__dirname, 'e3WorkerThread.js');
const DEFAULT_POOL_SIZE = parseInt(process.env.E3_WORKER_POOL_SIZE || '4', 10);

class ThreadPool {
  constructor(poolSize = DEFAULT_POOL_SIZE, options = {}, statusManager = taskStatusManager, queue = taskQueue) {
    this._poolSize = poolSize;
    this._options = options;
    this._statusManager = statusManager;
    this._queue = queue;
    this._workers = []; // Array of { id, worker, isBusy, currentTask }
    this._schedulerMutex = new Mutex();
    this._isTerminating = false;
    this._initPool();
  }

  /**
   * Initializes the fixed worker thread pool.
   */
  _initPool() {
    for (let i = 0; i < this._poolSize; i++) {
      this._spawnWorker(i);
    }
  }

  /**
   * Spawns a worker thread with event listeners.
   */
  _spawnWorker(id) {
    const worker = new Worker(WORKER_SCRIPT, {
      workerData: { workerId: id }
    });

    const workerInfo = {
      id,
      worker,
      isBusy: false,
      currentTask: null
    };

    worker.on('message', async (message) => {
      await this._handleWorkerMessage(workerInfo, message);
    });

    worker.on('error', async (err) => {
      console.error(`[E3 Worker ${id}] Error:`, err);
      await this._handleWorkerCrash(workerInfo, err);
    });

    worker.on('exit', async (code) => {
      if (!this._isTerminating && code !== 0) {
        console.warn(`[E3 Worker ${id}] Terminated with exit code ${code}. Replacing worker...`);
        await this._handleWorkerCrash(workerInfo, new Error(`Worker exited with code ${code}`));
      }
    });

    this._workers[id] = workerInfo;
  }

  /**
   * Handles message received from worker thread.
   */
  async _handleWorkerMessage(workerInfo, message) {
    const task = workerInfo.currentTask;
    workerInfo.isBusy = false;
    workerInfo.currentTask = null;

    if (message.type === 'TASK_SUCCESS') {
      await this._statusManager.updateState(message.taskId, TASK_STATES.COMPLETED, {
        result: message.result,
        note: `Processed by Worker #${workerInfo.id}`
      });
    } else if (message.type === 'TASK_ERROR') {
      await this._statusManager.updateState(message.taskId, TASK_STATES.FAILED, {
        error: message.error,
        note: `Failed in Worker #${workerInfo.id}`
      });
    }

    // Trigger next available task in FIFO queue
    this.scheduleNext();
  }

  /**
   * Handles unexpected worker crash or termination.
   */
  async _handleWorkerCrash(workerInfo, error) {
    if (workerInfo.currentTask) {
      await this._statusManager.updateState(workerInfo.currentTask.taskId, TASK_STATES.FAILED, {
        error: { message: error.message, code: 'WORKER_CRASHED' },
        note: `Worker #${workerInfo.id} crashed during execution`
      });
      workerInfo.currentTask = null;
      workerInfo.isBusy = false;
    }

    // Re-spawn replacement worker if still active
    if (!this._isTerminating) {
      this._spawnWorker(workerInfo.id);
      this.scheduleNext();
    }
  }

  /**
   * Core scheduler method: assigns queued tasks in FIFO order to idle workers.
   */
  async scheduleNext() {
    if (this._isTerminating) return;

    await this._schedulerMutex.runExclusive(async () => {
      const availableWorker = this._workers.find((w) => !w.isBusy);
      if (!availableWorker) {
        return; // All workers are currently busy
      }

      const nextTask = await this._queue.dequeue();
      if (!nextTask) {
        return; // No tasks waiting in queue
      }

      availableWorker.isBusy = true;
      availableWorker.currentTask = nextTask;

      await this._statusManager.updateState(nextTask.taskId, TASK_STATES.RUNNING, {
        workerId: availableWorker.id,
        note: `Assigned to Worker #${availableWorker.id}`
      });

      // Dispatch task to the worker thread
      availableWorker.worker.postMessage({
        type: 'RUN_TASK',
        task: nextTask,
        options: this._options
      });
    });
  }

  /**
   * Graceful termination of all workers in pool.
   */
  async terminate() {
    this._isTerminating = true;
    const terminations = this._workers.map((w) => {
      if (w && w.worker) {
        return w.worker.terminate();
      }
      return Promise.resolve();
    });
    await Promise.all(terminations);
    this._workers = [];
  }

  get poolSize() {
    return this._poolSize;
  }

  get busyWorkersCount() {
    return this._workers.filter((w) => w.isBusy).length;
  }

  get idleWorkersCount() {
    return this._workers.filter((w) => !w.isBusy).length;
  }

  setOptions(options) {
    this._options = { ...this._options, ...options };
  }
}

const threadPool = new ThreadPool();

module.exports = {
  ThreadPool,
  threadPool
};
