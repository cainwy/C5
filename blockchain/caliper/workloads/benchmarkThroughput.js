'use strict';

const fs = require('fs');
const path = require('path');
const { WorkloadModuleBase } = require('@hyperledger/caliper-core');

const DEFAULT_CONTRACT_ID = 'c5bc';

const SPECS = {
  c5: {
    contractFunction: 'BenchmarkContract:BenchmarkVerifyC5',
    defaultFixture: 'fixtures/c5_payload.real.json',
    payloadKey: 'delivery_payload_hex'
  },
  schemea: {
    contractFunction: 'BenchmarkContract:BenchmarkVerifySchemeA',
    defaultFixture: 'fixtures/schemea_payload.real.json',
    payloadKey: 'submission_json'
  }
};

function specFor(scheme) {
  const s = SPECS[String(scheme || '').toLowerCase()];
  if (!s) {
    throw new Error(`[benchmarkThroughput] unknown arguments.scheme: ${scheme} (expected 'c5' | 'schemea')`);
  }
  return s;
}

function resolveFixture(p) {
  if (path.isAbsolute(p)) { return p; }
  const fromModule = path.resolve(__dirname, '..', p);
  return fs.existsSync(fromModule) ? fromModule : path.resolve(process.cwd(), p);
}

function loadFixture(p) {
  const file = resolveFixture(p);
  const fx = JSON.parse(fs.readFileSync(file, 'utf8'));
  if (fx._note) {
    console.warn(`[benchmarkThroughput] fixture ${file} is a PLACEHOLDER: ${fx._note}`);
  }
  return fx;
}

class ThroughputWorkload extends WorkloadModuleBase {
  constructor() {
    super();
    this.seq = 0;
  }

  async initializeWorkloadModule(workerIndex, totalWorkers, roundIndex, roundArguments, sutAdapter, sutContext) {
    await super.initializeWorkloadModule(workerIndex, totalWorkers, roundIndex, roundArguments, sutAdapter, sutContext);
    this.seq = 0;
    this.spec = specFor(this.roundArguments.scheme);
    this.fixture = loadFixture(this.roundArguments.payloadFile || this.spec.defaultFixture);
  }

  buildRequestId() {
    this.seq += 1;
    const round = this.roundArguments.roundTag || String(this.roundIndex);
    return `bcbench-${round}-${this.workerIndex}-${this.seq}`;
  }

  async submitTransaction() {
    const a = this.roundArguments || {};

    const taskId = a.taskId || this.fixture.task_id;
    const payload = a.payload || a.deliveryPayloadHex || a.submissionJson || this.fixture[this.spec.payloadKey];

    if (!taskId || !payload) {
      throw new Error(
        `[benchmarkThroughput] fixture is still a placeholder (task_id / ${this.spec.payloadKey} empty). ` +
        'Generate local payloads with onchain -suite caliper first.'
      );
    }

    const requestId = this.buildRequestId();
    const request = {
      contractId: a.contractId || DEFAULT_CONTRACT_ID,
      contractFunction: this.spec.contractFunction,
      contractArguments: [taskId, payload, requestId],
      readOnly: false,
      invokerIdentity: a.invokerIdentity || 'User1'
    };

    const result = await this.sutAdapter.sendRequests(request);
    return { status: 'submitted', requestId: requestId, result: result };
  }
}

module.exports = { createWorkloadModule: () => new ThroughputWorkload() };
