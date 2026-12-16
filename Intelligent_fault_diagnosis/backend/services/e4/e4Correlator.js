/**
 * Engine E4 - Module 4: Event Correlator (Algorithms C, D, and E)
 *
 * Implements:
 * - Algorithm C: HashMap grouping of related events by correlation key
 * - Algorithm D: Merge Sort for chronological ordering (stable on identical timestamps)
 * - Algorithm E: Sliding Window + Deque for time-window burst & frequency analysis
 */

/**
 * Custom O(1) Double-Ended Queue (Deque) using head/tail indices.
 * Avoids Array.prototype.shift() which costs O(n) per removal.
 */
class Deque {
  constructor() {
    this._items = {};
    this._head = 0;
    this._tail = 0;
  }

  pushBack(item) {
    this._items[this._tail] = item;
    this._tail++;
  }

  popFront() {
    if (this.isEmpty()) return undefined;
    const item = this._items[this._head];
    delete this._items[this._head];
    this._head++;
    if (this._head === this._tail) {
      this._head = 0;
      this._tail = 0;
    }
    return item;
  }

  peekFront() {
    if (this.isEmpty()) return undefined;
    return this._items[this._head];
  }

  size() {
    return this._tail - this._head;
  }

  isEmpty() {
    return this.size() === 0;
  }

  toArray() {
    const out = [];
    for (let i = this._head; i < this._tail; i++) {
      out.push(this._items[i]);
    }
    return out;
  }
}

/**
 * Builds a deterministic HashMap key using actual attributes available in E1 records.
 * Never assumes Zeek-specific fields like `uid`.
 */
function buildCorrelationKey(hit) {
  const r = hit.record || {};
  const src = r.source_ip || 'UNKNOWN_SRC';
  const dst = r.destination_ip || 'UNKNOWN_DST';
  const ruleId = hit.catalogue_fault_id || hit.fault_name;
  const proto = hit.protocol || r.protocol_name || 'UNKNOWN';

  if (hit.correlation_key === 'CLIENT') {
    return `${ruleId}|${proto}|SRC:${src}`;
  }
  if (hit.correlation_key === 'SERVER') {
    return `${ruleId}|${proto}|DST:${dst}`;
  }
  if (hit.correlation_key === 'SUBNET') {
    const fileTag = r.file_id !== null && r.file_id !== undefined ? r.file_id : 'GLOBAL';
    return `${ruleId}|${proto}|FILE:${fileTag}`;
  }
  // Default: 'FLOW' (source -> destination pair)
  return `${ruleId}|${proto}|FLOW:${src}->${dst}`;
}

/**
 * Algorithm C: Group rule hits using a HashMap (JavaScript Map).
 * Average time complexity: O(n) across n hits (O(1) average insert/lookup per hit).
 */
function groupHitsByHashMap(hits) {
  const groupMap = new Map();
  if (!Array.isArray(hits)) return groupMap;

  for (let i = 0; i < hits.length; i++) {
    const hit = hits[i];
    if (!hit) continue;

    const key = buildCorrelationKey(hit);
    if (!groupMap.has(key)) {
      groupMap.set(key, {
        correlationKey: key,
        catalogue_fault_id: hit.catalogue_fault_id,
        protocol: hit.protocol,
        fault_name: hit.fault_name,
        window_seconds: hit.window_seconds || 60,
        hits: []
      });
    }
    groupMap.get(key).hits.push(hit);
  }

  return groupMap;
}

/**
 * Merges two chronologically sorted halves.
 * Uses <= comparison so identical timestamps preserve original relative order (stable sort).
 * Records with missing timestamps (null) are placed safely at the end.
 */
function mergeSortedHalves(left, right) {
  const merged = [];
  let i = 0;
  let j = 0;

  while (i < left.length && j < right.length) {
    const leftTs = left[i].record ? left[i].record.timestamp_ms : null;
    const rightTs = right[j].record ? right[j].record.timestamp_ms : null;

    let takeLeft = false;
    if (leftTs !== null && rightTs !== null) {
      // <= guarantees stability when leftTs === rightTs
      takeLeft = leftTs <= rightTs;
    } else if (leftTs !== null && rightTs === null) {
      takeLeft = true;
    } else if (leftTs === null && rightTs === null) {
      takeLeft = true;
    }

    if (takeLeft) {
      merged.push(left[i]);
      i++;
    } else {
      merged.push(right[j]);
      j++;
    }
  }

  while (i < left.length) {
    merged.push(left[i]);
    i++;
  }
  while (j < right.length) {
    merged.push(right[j]);
    j++;
  }

  return merged;
}

/**
 * Algorithm D: Merge Sort (recursive divide-and-conquer).
 * Time Complexity: O(m log m) worst-case, Space Complexity: O(m), Stable: Yes.
 */
function mergeSortHitsByTime(items) {
  if (!Array.isArray(items) || items.length <= 1) {
    return Array.isArray(items) ? items.slice() : [];
  }

  const mid = Math.floor(items.length / 2);
  const leftHalf = mergeSortHitsByTime(items.slice(0, mid));
  const rightHalf = mergeSortHitsByTime(items.slice(mid));

  return mergeSortedHalves(leftHalf, rightHalf);
}

/**
 * Algorithm E: Sliding Window using a Deque over chronologically sorted hits.
 * Removes expired events from the front when (currentTs - frontTs) > windowMs,
 * and pushes new events to the back. Runs in O(m) amortized time per group.
 */
function analyzeSlidingWindow(sortedHits, windowSeconds = 60) {
  const windowMs = Math.max(1, Number(windowSeconds) || 60) * 1000;
  const deque = new Deque();

  let peakInWindow = 0;
  let peakDistinctCount = 0;
  let peakWindowHits = [];
  let untimedCount = 0;

  for (let i = 0; i < sortedHits.length; i++) {
    const currentHit = sortedHits[i];
    const currentTs = currentHit.record ? currentHit.record.timestamp_ms : null;

    if (currentTs === null || currentTs === undefined) {
      untimedCount++;
      continue;
    }

    // 1. Add the newest event to the back of the Deque
    deque.pushBack(currentHit);

    // 2. Evict events from the front that have fallen outside [currentTs - windowMs, currentTs]
    while (!deque.isEmpty()) {
      const oldestHit = deque.peekFront();
      const oldestTs = oldestHit.record ? oldestHit.record.timestamp_ms : null;
      if (oldestTs !== null && currentTs - oldestTs > windowMs) {
        deque.popFront();
      } else {
        break;
      }
    }

    // 3. Measure current window size and distinct values (e.g., distinct DHCP servers)
    const currentCount = deque.size();
    const windowItems = deque.toArray();
    const distinctSet = new Set();
    for (let k = 0; k < windowItems.length; k++) {
      if (windowItems[k].distinctValue) {
        distinctSet.add(windowItems[k].distinctValue);
      }
    }

    if (currentCount > peakInWindow) {
      peakInWindow = currentCount;
      peakWindowHits = windowItems;
    }
    if (distinctSet.size > peakDistinctCount) {
      peakDistinctCount = distinctSet.size;
    }
  }

  // Fallback if all hits lacked timestamps
  if (peakInWindow === 0 && untimedCount > 0) {
    peakInWindow = untimedCount;
    peakWindowHits = sortedHits.slice();
  }

  return {
    totalHits: sortedHits.length,
    windowSeconds,
    peakInWindow,
    peakDistinctCount,
    peakWindowHits
  };
}

/**
 * Full correlation step combining Algorithms C (HashMap), D (Merge Sort), and E (Sliding Window + Deque).
 */
function correlateRuleHits(hits) {
  const groupMap = groupHitsByHashMap(hits);
  const correlatedGroups = [];

  for (const group of groupMap.values()) {
    const sortedHits = mergeSortHitsByTime(group.hits);
    const windowStats = analyzeSlidingWindow(sortedHits, group.window_seconds);

    correlatedGroups.push({
      correlationKey: group.correlationKey,
      catalogue_fault_id: group.catalogue_fault_id,
      protocol: group.protocol,
      fault_name: group.fault_name,
      sortedHits,
      windowStats
    });
  }

  return correlatedGroups;
}

module.exports = {
  Deque,
  buildCorrelationKey,
  groupHitsByHashMap,
  mergeSortedHalves,
  mergeSortHitsByTime,
  analyzeSlidingWindow,
  correlateRuleHits
};

// Standalone quick check: node services/e4/e4Correlator.js
if (require.main === module) {
  const { normalizeBatch } = require('./e4DataAdapter');
  const { evaluateAllRecords } = require('./e4RuleEngine');

  // Out-of-order DNS NXDOMAIN events (including identical timestamps & one older outside 60s window)
  const rawSample = [
    { log_id: 101, protocol_name: 'DNS', timestamp: '2026-12-15T10:02:10Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'd5.local', response_code: 'NXDOMAIN' } },
    { log_id: 102, protocol_name: 'DNS', timestamp: '2026-12-15T10:00:00Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'old.local', response_code: 'NXDOMAIN' } },
    { log_id: 103, protocol_name: 'DNS', timestamp: '2026-12-15T10:02:00Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'd1.local', response_code: 'NXDOMAIN' } },
    { log_id: 104, protocol_name: 'DNS', timestamp: '2026-12-15T10:02:00Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'd2.local', response_code: 'NXDOMAIN' } },
    { log_id: 105, protocol_name: 'DNS', timestamp: '2026-12-15T10:02:05Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'd3.local', response_code: 'NXDOMAIN' } },
    { log_id: 106, protocol_name: 'DNS', timestamp: '2026-12-15T10:02:08Z', connection_detail: { source_ip: '10.0.0.8', destination_ip: '8.8.8.8' }, protocol_detail: { query_name: 'd4.local', response_code: 'NXDOMAIN' } }
  ];

  const { validRecords } = normalizeBatch(rawSample);
  const hits = evaluateAllRecords(validRecords);
  const correlated = correlateRuleHits(hits);

  console.log('--- E4 Module 4 (e4Correlator) Self-Check ---');
  for (const g of correlated) {
    console.log('Group Key:', g.correlationKey);
    console.log('Chronological log_ids (Merge Sort):', g.sortedHits.map((h) => h.record.log_id));
    console.log('Window Stats (Sliding Window + Deque):', {
      totalHits: g.windowStats.totalHits,
      windowSeconds: g.windowStats.windowSeconds,
      peakInWindow: g.windowStats.peakInWindow,
      peakWindowLogIds: g.windowStats.peakWindowHits.map((h) => h.record.log_id)
    });
  }
}
