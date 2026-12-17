/**
 * Engine E3: FIFO Ready Queue (Module 2)
 * Strictly preserves task arrival order (First-In-First-Out).
 * Protected by Mutex to prevent race conditions during concurrent enqueue/dequeue operations.
 * Enforces configurable queue capacity and returns queue-full status safely.
 */
const Mutex = require('./e3Mutex');

class TaskQueue {
  constructor(capacity = 50) {
    this._capacity = capacity;
    this._queue = [];
    this._mutex = new Mutex();
    this._sequenceCounter = 0;
  }

  /**
   * Enqueues a task onto the FIFO queue.
   * Throws an error if the queue is at capacity.
   */
  async enqueue(task) {
    return this._mutex.runExclusive(() => {
      if (this._queue.length >= this._capacity) {
        const err = new Error(`Queue capacity of ${this._capacity} reached. Server busy.`);
        err.code = 'QUEUE_FULL';
        throw err;
      }

      this._sequenceCounter++;
      const queueItem = {
        sequence: this._sequenceCounter,
        enqueuedAt: new Date(),
        task
      };

      this._queue.push(queueItem);
      return {
        sequence: queueItem.sequence,
        position: this._queue.length,
        capacity: this._capacity
      };
    });
  }

  /**
   * Dequeues the oldest task (FIFO) from the queue.
   * Returns null if queue is empty.
   */
  async dequeue() {
    return this._mutex.runExclusive(() => {
      if (this._queue.length === 0) {
        return null;
      }
      const item = this._queue.shift();
      return item.task;
    });
  }

  /**
   * Peeks at the next task without removing it.
   */
  async peek() {
    return this._mutex.runExclusive(() => {
      if (this._queue.length === 0) {
        return null;
      }
      return this._queue[0].task;
    });
  }

  /**
   * Returns current queue length.
   */
  async size() {
    return this._mutex.runExclusive(() => this._queue.length);
  }

  /**
   * Checks if queue is full.
   */
  async isFull() {
    return this._mutex.runExclusive(() => this._queue.length >= this._capacity);
  }

  /**
   * Checks if queue is empty.
   */
  async isEmpty() {
    return this._mutex.runExclusive(() => this._queue.length === 0);
  }

  /**
   * Clears all items (for testing/clean shutdown).
   */
  async clear() {
    return this._mutex.runExclusive(() => {
      this._queue = [];
      this._sequenceCounter = 0;
    });
  }

  get capacity() {
    return this._capacity;
  }

  set capacity(val) {
    this._capacity = val;
  }
}

const defaultQueueCapacity = parseInt(process.env.E3_QUEUE_CAPACITY || '50', 10);
const taskQueue = new TaskQueue(defaultQueueCapacity);

module.exports = {
  TaskQueue,
  taskQueue
};
