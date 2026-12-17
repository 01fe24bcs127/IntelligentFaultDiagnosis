/**
 * Engine E3: Mutex Synchronization Primitive
 * Ensures mutual exclusion for shared FIFO queue operations and critical state transitions.
 * Prevents race conditions and guarantees that no two workers or requests can fetch or mutate the same task.
 */
class Mutex {
  constructor() {
    this._locked = false;
    this._waitingQueue = [];
  }

  /**
   * Acquires the lock. Returns a promise that resolves when the lock is acquired.
   * If already locked, the caller is enqueued until released by the previous holder.
   */
  acquire() {
    return new Promise((resolve) => {
      if (!this._locked) {
        this._locked = true;
        resolve(this._unlock.bind(this));
      } else {
        this._waitingQueue.push(resolve);
      }
    });
  }

  /**
   * Internal unlock method called by the lock holder when done.
   */
  _unlock() {
    if (this._waitingQueue.length > 0) {
      const nextResolve = this._waitingQueue.shift();
      nextResolve(this._unlock.bind(this));
    } else {
      this._locked = false;
    }
  }

  /**
   * Helper that executes an asynchronous function inside a locked critical section.
   */
  async runExclusive(fn) {
    const release = await this.acquire();
    try {
      return await fn();
    } finally {
      release();
    }
  }

  get isLocked() {
    return this._locked;
  }

  get waitingCount() {
    return this._waitingQueue.length;
  }
}

module.exports = Mutex;
