/**
 * Anti-Correlation Traffic Shaper & Statistical Privacy Scorer:
 * - RFC-8259 Uniform JSON-RPC Payload Bucketing (defeats packet-size fingerprinting)
 * - Poisson Inter-Arrival Jitter (defeats multi-wallet burst clustering)
 * - Decoy Cover-RPC Generation (eth_chainId / eth_blockNumber chaff)
 * - Kolmogorov-Smirnov Exponentiality Test & Shannon Entropy Scorer
 */

export const PADDING_BUCKETS = Object.freeze([256, 512, 1024, 2048, 4096]);

/**
 * Pad a valid JSON-RPC string with harmless RFC-8259 trailing whitespace so
 * every request matches a fixed size bucket (256B, 512B, 1024B, 2048B, 4096B).
 * Preserves 100% valid JSON syntax for every EVM JSON-RPC node.
 */
export function padJsonRpcPayload(payloadObjOrStr, minBucket = 512) {
  const raw = typeof payloadObjOrStr === 'string' ? payloadObjOrStr : JSON.stringify(payloadObjOrStr);
  const rawBytes = Buffer.byteLength(raw, 'utf8');
  let target = PADDING_BUCKETS.find((b) => b >= Math.max(minBucket, rawBytes));
  if (!target) {
    // Round up to next multiple of 1024 bytes for very large calldata
    target = Math.ceil(rawBytes / 1024) * 1024;
  }
  const padLen = target - rawBytes;
  const padded = padLen > 0 ? raw + ' '.repeat(padLen) : raw;
  return {
    padded,
    rawBytes,
    paddedBytes: target,
    paddingAdded: padLen,
    bucket: target,
  };
}

/**
 * Sample an exponential (Poisson inter-arrival) delay in milliseconds with mean `meanMs`.
 * Uses uniform random in (0, 1] with deterministic PRNG support for reproducible tests.
 */
export function samplePoissonDelayMs(meanMs = 350, rng = Math.random) {
  if (meanMs <= 0) return 0;
  const u = Math.max(1e-9, Math.min(1, 1 - rng()));
  const raw = -meanMs * Math.log(u);
  // Cap extreme tail at 4.5x mean for interactive usability while preserving exponential body
  return Math.round(Math.min(raw, meanMs * 4.5));
}

/** Generate a benign read-only cover JSON-RPC request to decorrelate real agent queries. */
export function makeDecoyRpcPayload(seq = 1) {
  const methods = ['eth_chainId', 'eth_blockNumber', 'net_version', 'eth_gasPrice'];
  const method = methods[Math.abs(seq) % methods.length];
  return {
    jsonrpc: '2.0',
    id: 900000 + (Math.abs(seq) % 99999),
    method,
    params: [],
  };
}

/**
 * Compute Shannon entropy (in bits) of a discrete observation array (e.g., exit IPs or bucket sizes).
 */
export function shannonEntropyBits(values) {
  if (!values || values.length === 0) return 0;
  const counts = new Map();
  for (const v of values) {
    const k = String(v);
    counts.set(k, (counts.get(k) || 0) + 1);
  }
  const n = values.length;
  let h = 0;
  for (const c of counts.values()) {
    const p = c / n;
    h -= p * Math.log2(p);
  }
  return +h.toFixed(4);
}

/**
 * One-sample Kolmogorov-Smirnov statistic D_n comparing observed inter-arrival
 * gaps (ms) against an Exponential(lambda = 1 / mean) Poisson reference CDF.
 * Lower D_n (closer to 0) means stronger match to memoryless Poisson timing!
 */
export function ksPoissonStatistic(gapsMs) {
  const xs = (gapsMs || []).filter((x) => Number.isFinite(x) && x > 0).sort((a, b) => a - b);
  const n = xs.length;
  if (n < 2) return { n, dStat: null, meanMs: xs[0] || 0, pass: n === 0 };
  const mean = xs.reduce((a, b) => a + b, 0) / n;
  const lambda = 1 / mean;
  let dMax = 0;
  for (let i = 0; i < n; i++) {
    const cdf = 1 - Math.exp(-lambda * xs[i]);
    const empHigh = (i + 1) / n;
    const empLow = i / n;
    dMax = Math.max(dMax, Math.abs(empHigh - cdf), Math.abs(cdf - empLow));
  }
  // Critical value at alpha=0.05 is ~1.36 / sqrt(n)
  const critical05 = 1.36 / Math.sqrt(n);
  return {
    n,
    meanMs: +mean.toFixed(1),
    dStat: +dMax.toFixed(4),
    critical05: +critical05.toFixed(4),
    pass: dMax <= critical05,
  };
}

/**
 * Payload uniformity score in [0, 100]: 100 when all shaped payloads share identical bucket size,
 * measuring protection against RPC method-length side-channel fingerprinting.
 */
export function payloadUniformityScore(paddedByteLengths) {
  if (!paddedByteLengths || paddedByteLengths.length === 0) return 100;
  const uniq = new Set(paddedByteLengths).size;
  if (uniq === 1) return 100;
  const h = shannonEntropyBits(paddedByteLengths);
  const maxH = Math.log2(paddedByteLengths.length);
  return Math.max(0, Math.round(100 * (1 - h / Math.max(1e-6, maxH))));
}

/**
 * Deterministic multi-address burst decorrelator: shuffles a batch of wallet queries,
 * injects optional cover RPCs, and spaces emissions by Poisson delays.
 */
export async function executeDecorrelatedBatch(tasks, { meanDelayMs = 250, coverRatio = 0.25, rng = Math.random, onDecoy = null } = {}) {
  const queue = tasks.map((fn, idx) => ({ kind: 'real', idx, fn }));
  const decoyCount = onDecoy ? Math.max(0, Math.round(tasks.length * coverRatio)) : 0;
  for (let i = 0; i < decoyCount; i++) {
    queue.push({ kind: 'decoy', idx: -1 - i, fn: () => onDecoy(i + 1) });
  }
  // Fisher-Yates shuffle so wallet address query order never reveals portfolio index
  for (let i = queue.length - 1; i > 0; i--) {
    const j = Math.floor(rng() * (i + 1));
    [queue[i], queue[j]] = [queue[j], queue[i]];
  }

  const realResults = new Array(tasks.length);
  const emitTimestamps = [];
  let decoysSent = 0;

  for (let step = 0; step < queue.length; step++) {
    if (step > 0 && meanDelayMs > 0) {
      const waitMs = samplePoissonDelayMs(meanDelayMs, rng);
      await new Promise((r) => setTimeout(r, waitMs));
    }
    emitTimestamps.push(Date.now());
    const item = queue[step];
    const res = await item.fn();
    if (item.kind === 'real') {
      realResults[item.idx] = res;
    } else {
      decoysSent += 1;
    }
  }

  const gapsMs = [];
  for (let i = 1; i < emitTimestamps.length; i++) {
    gapsMs.push(Math.max(1, emitTimestamps[i] - emitTimestamps[i - 1]));
  }

  return {
    results: realResults,
    decoysSent,
    totalEmitted: queue.length,
    gapsMs,
    timingKs: ksPoissonStatistic(gapsMs),
  };
}
