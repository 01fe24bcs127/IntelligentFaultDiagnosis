/**
 * Engine E3: Task Status Module (Module 5)
 * Manages the task state machine: NEW -> READY -> RUNNING -> COMPLETED / FAILED.
 * Thread-safe updates with stage timestamps, duration tracking, and transition history.
 */
const Mutex = require('./e3Mutex');

const TASK_STATES = {
  NEW: 'NEW',
  READY: 'READY',
  RUNNING: 'RUNNING',
  COMPLETED: 'COMPLETED',
  FAILED: 'FAILED'
};

class TaskStatusManager {
  constructor() {
    this._tasks = new Map();
    this._mutex = new Mutex();
  }

  /**
   * Registers a new task into the status tracker.
   */
  async createTask(taskId, taskDetails = {}) {
    return this._mutex.runExclusive(() => {
      const now = new Date();
      const task = {
        taskId,
        fileName: taskDetails.fileName || 'unknown',
        filePath: taskDetails.filePath || '',
        fileSize: taskDetails.fileSize || 0,
        userId: taskDetails.userId || 1,
        captureFileId: taskDetails.captureFileId || taskDetails.fileId || null,
        fileId: taskDetails.fileId || taskDetails.captureFileId || null,
        state: TASK_STATES.NEW,
        workerId: null,
        createdAt: now,
        readyAt: null,
        startedAt: null,
        completedAt: null,
        failedAt: null,
        error: null,
        result: null,
        history: [{ state: TASK_STATES.NEW, timestamp: now, note: 'Task instantiated' }]
      };
      this._tasks.set(taskId, task);
      return { ...task };
    });
  }

  /**
   * Updates task state with validation and timestamp recording.
   */
  async updateState(taskId, newState, metadata = {}) {
    return this._mutex.runExclusive(() => {
      const task = this._tasks.get(taskId);
      if (!task) {
        throw new Error(`Task #${taskId} does not exist in status tracker.`);
      }

      if (!TASK_STATES[newState]) {
        throw new Error(`Invalid task state transition: '${newState}'. Valid states: ${Object.keys(TASK_STATES).join(', ')}`);
      }

      const now = new Date();
      task.state = newState;

      if (newState === TASK_STATES.READY) {
        task.readyAt = now;
      } else if (newState === TASK_STATES.RUNNING) {
        task.startedAt = now;
        if (metadata.workerId !== undefined) task.workerId = metadata.workerId;
      } else if (newState === TASK_STATES.COMPLETED) {
        task.completedAt = now;
        if (metadata.result) task.result = metadata.result;
      } else if (newState === TASK_STATES.FAILED) {
        task.failedAt = now;
        if (metadata.error) task.error = metadata.error;
      }

      task.history.push({
        state: newState,
        timestamp: now,
        note: metadata.note || `Transitioned to ${newState}`
      });

      return { ...task };
    });
  }

  /**
   * Retrieves current task status and metadata.
   */
  getTask(taskId) {
    const task = this._tasks.get(taskId);
    if (!task) return null;
    return { ...task };
  }

  /**
   * Returns all tracked tasks, sorted newest first.
   */
  getAllTasks(limit = 50) {
    const list = Array.from(this._tasks.values());
    list.sort((a, b) => b.createdAt.getTime() - a.createdAt.getTime());
    return list.slice(0, limit);
  }

  /**
   * Checks if an active task for a specific file is already queued or running.
   */
  hasActiveTaskForFile(filePath) {
    for (const task of this._tasks.values()) {
      if (
        task.filePath === filePath &&
        (task.state === TASK_STATES.NEW ||
         task.state === TASK_STATES.READY ||
         task.state === TASK_STATES.RUNNING)
      ) {
        return task.taskId;
      }
    }
    return null;
  }

  /**
   * Clear status memory (primarily for testing resets)
   */
  clear() {
    this._tasks.clear();
  }
}

const taskStatusManager = new TaskStatusManager();

module.exports = {
  TASK_STATES,
  TaskStatusManager,
  taskStatusManager
};
