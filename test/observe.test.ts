import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, generateKeyPairSync, randomUUID, verify } from 'node:crypto';
import { createServer } from 'node:http';
import { test } from 'node:test';
import { EnforceBlockedError, EnforceClient, EnforceOutcomeUnknownError, ObserveClient } from '../src/index.js';
import type { ExecutionContext, ExecutionOptions, GuardEvidence, GuardHandler, JSONObject, ObserveOperation } from '../src/index.js';
import { encodeInput, goJSON } from '../src/observe/protocol.js';
import type { ObservedCall } from '../src/observe/protocol.js';

type RequestBody = {
  requestId: string;
  phase: 'tool_call' | 'tool_result';
  arguments: JSONObject;
  attribution: Record<string, unknown>;
  identityProof: { issuedAt: number; expiresAt: number; signature: string };
  reviewSummary?: { title: string; fields: Array<{ label: string; value: string }> };
};

function requestBody(init: RequestInit | undefined): RequestBody {
  return JSON.parse(String(init?.body)) as RequestBody;
}

const organisationId = '00000000-0000-4000-8000-000000000001';
const deploymentId = '00000000-0000-4000-8000-000000000002';
const operationVersionId = '00000000-0000-4000-8000-000000000003';
const adapterToken = 'abcdefghijklmnopqrstuvwxyz012345';
const keys = generateKeyPairSync('ed25519');
const actionId = '00000000-0000-4000-8000-000000000004';

test('bounded arguments and result share a larger evaluation envelope over loopback HTTP', async () => {
  const padding = { value: 'x'.repeat(64 * 1024 - Buffer.byteLength('{"value":""}')) };
  let requests = 0;
  const server = createServer(async (request, response) => {
    if (new URL(request.url ?? '/', 'http://127.0.0.1').pathname === '/contextual-requirements') {
      response.writeHead(404).end();
      return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(Buffer.from(chunk));
    const raw = Buffer.concat(chunks);
    assert.ok(raw.byteLength > 128 * 1024);
    assert.ok(raw.byteLength <= 512 * 1024);
    const body = JSON.parse(raw.toString()) as RequestBody & { result: JSONObject };
    assert.deepEqual(body.arguments, padding);
    assert.deepEqual(body.result, padding);
    requests++;
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({ requestId: body.requestId, mode: 'observe', enforced: false,
      coverage: 'uncovered', outcome: 'additional_context_required' }));
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  try {
    const address = server.address();
    assert.ok(address && typeof address === 'object');
    const sdk = new ObserveClient({ sidecarUrl: `http://127.0.0.1:${address.port}`,
      adapterToken, organisationId, deploymentId, executorPrivateKey: keys.privateKey });
    const result = await sdk.evaluate(sdk.prepare(operation(), padding), 'tool_result', 'observe', padding);
    assert.equal(result.coverage, 'uncovered');
    assert.equal(requests, 1);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  }
});

function receiptResponse(init: RequestInit | undefined, events?: string[]): Response {
  const body = JSON.parse(String(init?.body)) as { actionId: string; attemptId: string;
    permitId: string | null; event: string; inputSha256: string;
    providerIdempotencyKey: string; providerReference: string | null;
    keySha256: string; proof: { issuedAt: number; expiresAt: number; signature: string } };
  assert.equal(body.actionId, actionId);
  assert.equal(body.providerIdempotencyKey, `ar-${actionId}`);
  const statement = JSON.stringify({ type: 'authrail.execution.receipt.v1',
    organisationId, deploymentId, actionId: body.actionId,
    attemptId: body.attemptId, permitId: body.permitId, event: body.event,
    inputSha256: body.inputSha256,
    providerIdempotencyKey: body.providerIdempotencyKey,
    providerReference: body.providerReference, keySha256: body.keySha256,
    issuedAt: body.proof.issuedAt, expiresAt: body.proof.expiresAt }).replace(/[<>&\u2028\u2029]/g, character => `\\u${character.charCodeAt(0).toString(16).padStart(4, '0')}`);
  assert.equal(verify(null, Buffer.from(statement), keys.publicKey,
    Buffer.from(body.proof.signature, 'base64url')), true);
  events?.push(body.event);
  return new Response(JSON.stringify({ receiptId: randomUUID(),
    state: body.event === 'started' ? 'executing' :
      body.event === 'unknown' ? 'outcome_unknown' : 'succeeded', replayed: false }),
  { status: 201 });
}

function operation(): ObserveOperation {
  return {
    operationVersionId,
    actionKey: 'invoice-123',
    principalId: 'staff_123',
    sessionId: 'task_123',
    resourceId: 'invoice_123',
    principalSource: 'application_session',
    resourceSource: 'application_lookup',
  };
}

function legacySidecar(fetchImpl: typeof fetch): typeof fetch {
  return async (url, init) => {
    if (new URL(String(url)).pathname === '/contextual-requirements') {
      assert.ok(init?.method === 'GET' || init?.method === 'POST');
      assert.equal(new Headers(init?.headers).get('Authorization'), `Bearer ${adapterToken}`);
      return new Response(null, { status: 404 });
    }
    return fetchImpl(url, init);
  };
}

function client(fetchImpl: typeof fetch) {
  return new ObserveClient({
    sidecarUrl: 'http://127.0.0.1:7078',
    adapterToken,
    organisationId,
    deploymentId,
    executorPrivateKey: keys.privateKey,
    fetch: legacySidecar(fetchImpl),
  });
}

function defaultGuardSidecar(fetchImpl: typeof fetch): typeof fetch {
  return async (url, init) => {
    const endpoint = new URL(String(url));
    if (endpoint.pathname === '/guard-requirements') {
      const phase = endpoint.searchParams.get('phase') as 'tool_call' | 'tool_result';
      return new Response(JSON.stringify(guardPlan(phase, [])));
    }
    const response = await fetchImpl(url, init);
    if (endpoint.pathname !== '/evaluate' || !response.ok) return response;
    const body = await response.json() as Record<string, unknown>;
    return new Response(JSON.stringify({ bundleId: guardBundleId, sequence: 1, ...body }),
      { status: response.status, headers: response.headers });
  };
}

function enforceClient(fetchImpl: typeof fetch) {
  return new EnforceClient({ sidecarUrl: 'http://127.0.0.1:7078', adapterToken,
    organisationId, deploymentId, executorPrivateKey: keys.privateKey, fetch: defaultGuardSidecar(legacySidecar(fetchImpl)) });
}

test('shared decision conformance fixtures gate protected effects', async () => {
  const corpus = JSON.parse(readFileSync('conformance/v1/decision-cases.json', 'utf8')) as {
    formatVersion: number;
    cases: Array<{ name: string; mode: string; coverage: string; outcome: string;
      recordingStatus: string; reportReplayed?: boolean; effectRuns: boolean }> };
  assert.equal(corpus.formatVersion, 1);
  for (const fixture of corpus.cases) {
    let effects = 0;
    const adapter = enforceClient(async (url, init) => {
      if (new URL(String(url)).pathname === '/execution-receipts') return receiptResponse(init);
      const body = requestBody(init);
      return new Response(JSON.stringify({ requestId: body.requestId, mode: fixture.mode,
        enforced: false, coverage: fixture.coverage, outcome: fixture.outcome,
        recordingStatus: fixture.recordingStatus,
        ...(fixture.reportReplayed !== undefined ? { reportReplayed: fixture.reportReplayed } : {}),
        actionId }), { status: 200 });
    });
    try { await adapter.enforce(operation(), {}, () => { effects++; return {}; }); }
    catch { /* blocked cases must not run the protected callback */ }
    assert.equal(effects === 1, fixture.effectRuns, fixture.name);
  }
});

test('shared canonical input vectors match the signed Node bytes', () => {
  const corpus = JSON.parse(readFileSync('conformance/v1/canonical-input.json', 'utf8')) as {
    formatVersion: number;
    cases: Array<{ name: string; phase: 'tool_call' | 'tool_result';
      arguments: Record<string, string | number>; result?: Record<string, string>;
      factResolutions?: ObservedCall['factResolutions'];
      trajectory?: ObservedCall['trajectory']; guardEvidence?: GuardEvidence[]; canonicalInput: string }> };
  assert.equal(corpus.formatVersion, 1);
  for (const fixture of corpus.cases) {
    const call = { ...operation(), requestId: randomUUID(), arguments: fixture.arguments,
      factResolutions: fixture.factResolutions, trajectory: fixture.trajectory,
      guardEvidence: fixture.guardEvidence } as ObservedCall;
    assert.equal(encodeInput(call, fixture.phase, fixture.result),
      fixture.canonicalInput, fixture.name);
  }
});

test('shared failure fixtures keep effects and result exposure distinct', async () => {
  const corpus = JSON.parse(readFileSync('conformance/v1/failure-cases.json', 'utf8')) as {
    formatVersion: number;
    cases: Array<{ name: string; stage: string; effectRuns: boolean;
      error: 'blocked_call' | 'outcome_unknown' | 'blocked_result' }> };
  assert.equal(corpus.formatVersion, 1);
  for (const fixture of corpus.cases) {
    let effects = 0;
    const adapter = enforceClient(async (url, init) => {
      const path = new URL(String(url)).pathname;
      if (path === '/evaluate') {
        if (fixture.stage === 'decision_unavailable') throw new Error('offline');
        const body = requestBody(init);
        if (fixture.stage === 'decision_malformed') return new Response('{}');
        if (body.phase === 'tool_result' && fixture.stage === 'result_unavailable')
          return new Response('', { status: 503 });
        return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
          enforced: false, coverage: 'evaluated',
          outcome: body.phase === 'tool_result' && fixture.stage === 'result_denied'
            ? 'deny' : 'allow', recordingStatus: 'retained',
          reportReplayed: false, actionId }), { status: 200 });
      }
      const receipt = JSON.parse(String(init?.body)) as { event: string };
      if (receipt.event === 'started' && fixture.stage === 'start_unavailable')
        return new Response('', { status: 503 });
      if (receipt.event === 'succeeded' && fixture.stage === 'completion_unavailable')
        return new Response('', { status: 503 });
      if (receipt.event === 'started' && fixture.stage === 'start_replayed')
        return new Response(JSON.stringify({ receiptId: randomUUID(), state: 'executing',
          replayed: true }), { status: 201 });
      return receiptResponse(init);
    });
    let caught: unknown;
    try {
      await adapter.enforce(operation(), {}, () => {
        effects++;
        if (fixture.stage === 'provider_unknown') throw new Error('provider timeout');
        return { ok: true };
      });
    } catch (error) { caught = error; }
    assert.equal(effects === 1, fixture.effectRuns, fixture.name);
    if (fixture.error === 'outcome_unknown') {
      assert.ok(caught instanceof EnforceOutcomeUnknownError, fixture.name);
    } else {
      assert.ok(caught instanceof EnforceBlockedError, fixture.name);
      assert.equal(caught.phase, fixture.error === 'blocked_call' ? 'tool_call' : 'tool_result',
        fixture.name);
      assert.equal(caught.effectMayHaveOccurred, fixture.error === 'blocked_result', fixture.name);
    }
  }
});

// The callback may mutate its own working values without rewriting retained call identity.
test('Enforce runs only after a retained allow and checks the result before exposure', async () => {
  const traceparent = '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01';
  const phases: string[] = [];
  let callRequestId: string | undefined;
  const adapter = enforceClient(async (_url, init) => {
    assert.equal(new Headers(init?.headers).get('traceparent'), traceparent);
    if (new URL(String(_url)).pathname === '/execution-receipts') {
      const receipt = JSON.parse(String(init?.body)) as { attemptId: string };
      assert.equal(receipt.attemptId, callRequestId);
      return receiptResponse(init, phases);
    }
    const body = requestBody(init);
    assert.deepEqual(body.arguments, { invoiceId: 'invoice_123' });
    if (body.phase === 'tool_call') callRequestId = body.requestId;
    phases.push(body.phase);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'allow',
      recordingStatus: 'retained', reportReplayed: false, actionId }),
      { status: 200 });
  });
  let effects = 0;
  const completed = await adapter.enforce({ ...operation(), traceparent }, { invoiceId: 'invoice_123' }, (args, execution) => {
    effects++;
    args.invoiceId = 'local-working-copy';
    execution.actionId = 'local-working-copy';
    return { status: 'paid' };
  }, { executionCheckpoint: async (context) => {
    assert.equal(context.actionId, actionId);
    assert.equal(context.attemptId, callRequestId);
    assert.equal(context.permitId, null);
    assert.equal(context.inputSha256, createHash('sha256').update('{"arguments":{"invoiceId":"invoice_123"}}').digest('hex'));
    assert.equal(context.providerIdempotencyKey, `ar-${actionId}`);
    assert.equal(context.traceparent, traceparent);
    assert.equal(Reflect.set(context, 'actionId', 'changed-by-checkpoint'), false);
    phases.push('checkpoint');
  }, releasedResultCheckpoint: async (context, result) => {
    assert.equal(context.actionId, actionId);
    assert.equal(context.attemptId, callRequestId);
    assert.deepEqual(result, { status: 'paid' });
    phases.push('released');
  } });
  assert.equal(effects, 1);
  assert.deepEqual(phases, ['tool_call', 'checkpoint', 'started', 'succeeded', 'tool_result', 'released']);
  assert.deepEqual(completed.result, { status: 'paid' });
});

// A slow retained decision must finish before, and never duplicate, the business callback.
test('Enforce waits through a transient recording delay before executing once', async () => {
  let effects = 0;
  let retained = false;
  const adapter = enforceClient(async (url, init) => {
    if (new URL(String(url)).pathname === '/execution-receipts') return receiptResponse(init);
    const body = requestBody(init);
    if (body.phase === 'tool_call') {
      await new Promise<void>((resolve, reject) => {
        const signal = init?.signal;
        const abort = () => { clearTimeout(timer); reject(signal?.reason); };
        const timer = setTimeout(() => { signal?.removeEventListener('abort', abort); resolve(); }, 4500);
        signal?.addEventListener('abort', abort, { once: true });
      });
      assert.equal(effects, 0);
      retained = true;
    }
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'allow',
      recordingStatus: 'retained', reportReplayed: false, actionId }), { status: 200 });
  });
  await adapter.enforce(operation(), {}, () => { assert.equal(retained, true); effects++; return {}; });
  assert.equal(effects, 1);
});

test('Enforce signs the bounded human summary only on the call', async () => {
  let checked = 0;
  const adapter = enforceClient(async (_url, init) => {
    if (new URL(String(_url)).pathname === '/execution-receipts') return receiptResponse(init);
    const body = requestBody(init);
    if (body.phase === 'tool_call') {
      assert.equal(body.reviewSummary?.title, 'Pay invoice');
      const digest = createHash('sha256').update(JSON.stringify({ title: body.reviewSummary?.title,
        fields: body.reviewSummary?.fields.map(({ label, value }) => ({ label, value })) })).digest('hex');
      const statement = JSON.stringify({ type: 'authrail.observe.executor.v1',
        organisationId, deploymentId, requestId: body.requestId,
        actionKey: 'invoice-123', operationVersionId, phase: 'tool_call',
        inputSha256: createHash('sha256').update('{"arguments":{"amount":400}}').digest('hex'),
        attribution: body.attribution, reviewSummarySha256: digest,
        issuedAt: body.identityProof.issuedAt, expiresAt: body.identityProof.expiresAt });
      assert.equal(verify(null, Buffer.from(statement), keys.publicKey,
        Buffer.from(body.identityProof.signature, 'base64url')), true);
    } else assert.equal(body.reviewSummary, undefined);
    checked++;
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'allow',
      recordingStatus: 'retained', reportReplayed: false, actionId }), { status: 200 });
  });
  await adapter.enforce({ ...operation(), reviewSummary: { title: 'Pay invoice',
    fields: [{ label: 'Amount', value: '400' }] } }, { amount: 400 }, () => ({ paid: true }));
  assert.equal(checked, 2);
});

test('Enforce stops denied or unrecorded calls and withholds denied results', async () => {
  let outcome = 'deny';
  let recordingStatus = 'retained';
  const adapter = enforceClient(async (_url, init) => {
    const body = requestBody(init);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome, recordingStatus,
      reportReplayed: false }), { status: 200 });
  });
  let effects = 0;
  const effect = () => { effects++; return { secret: 'private' }; };
  await assert.rejects(adapter.enforce(operation(), {}, effect), (error) =>
    error instanceof EnforceBlockedError && error.phase === 'tool_call' &&
    !error.effectMayHaveOccurred);
  assert.equal(effects, 0);
  outcome = 'allow';
  recordingStatus = 'queued';
  await assert.rejects(adapter.enforce(operation(), {}, effect), EnforceBlockedError);
  assert.equal(effects, 0);
  recordingStatus = 'retained';
  const replayed = enforceClient(async (_url, init) => {
    const body = requestBody(init);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'allow',
      recordingStatus: 'retained', reportReplayed: true }), { status: 200 });
  });
  await assert.rejects(replayed.enforce(operation(), {}, effect), EnforceBlockedError);
  assert.equal(effects, 0);
  let checks = 0;
  const resultAdapter = enforceClient(async (_url, init) => {
    if (new URL(String(_url)).pathname === '/execution-receipts') return receiptResponse(init);
    const body = requestBody(init);
    checks++;
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated',
      outcome: checks === 1 ? 'allow' : 'deny', recordingStatus: 'retained',
      reportReplayed: false, actionId }), { status: 200 });
  });
  await assert.rejects(resultAdapter.enforce(operation(), {}, effect), (error) =>
    error instanceof EnforceBlockedError && error.phase === 'tool_result' &&
    error.effectMayHaveOccurred);
  assert.equal(effects, 1);
});

test('Enforce does not run the protected call while the sidecar is offline', async () => {
  const adapter = enforceClient(async () => { throw new Error('sidecar offline'); });
  let effects = 0;
  await assert.rejects(adapter.enforce(operation(), {}, () => {
    effects++;
    return { paid: true };
  }), (error) => error instanceof EnforceBlockedError &&
    error.phase === 'tool_call' && !error.effectMayHaveOccurred);
  assert.equal(effects, 0);
});

test('Enforce preserves an uncertain tool outcome for reconciliation', async () => {
  const events: string[] = [];
  const adapter = enforceClient(async (_url, init) => {
    if (new URL(String(_url)).pathname === '/execution-receipts') return receiptResponse(init, events);
    const body = requestBody(init);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'allow',
      recordingStatus: 'retained', reportReplayed: false, actionId }), { status: 200 });
  });
  await assert.rejects(adapter.enforce(operation(), {}, () => {
    throw new Error('provider timed out');
  }), (error) => error instanceof EnforceOutcomeUnknownError &&
    error.callDecision?.outcome === 'allow' && error.callDecision.recordingStatus === 'retained' &&
    error.recovery?.actionId === actionId &&
    error.recovery.providerIdempotencyKey === `ar-${actionId}`);
  assert.deepEqual(events, ['started', 'unknown']);
});

test('Enforce preserves recovery for lost, invalid and replayed starts without calling the provider', async () => {
  for (const failure of ['lost', 'invalid', 'replayed']) {
    let effects = 0;
    let checkpoint: Readonly<ExecutionContext> | undefined;
    const adapter = enforceClient(async (url, init) => {
      if (new URL(String(url)).pathname === '/execution-receipts') {
        assert.ok(checkpoint);
        const body = JSON.parse(String(init?.body)) as Record<string, unknown>;
        assert.equal(body.actionId, checkpoint.actionId);
        assert.equal(body.attemptId, checkpoint.attemptId);
        assert.equal(body.inputSha256, checkpoint.inputSha256);
        assert.equal(body.executionCheckpoint, undefined);
        if (failure === 'lost') throw new Error('receipt response lost');
        return new Response(JSON.stringify(failure === 'invalid' ? {} :
          { receiptId: randomUUID(), state: 'executing', replayed: true }), { status: 201 });
      }
      const body = requestBody(init);
      return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
        enforced: false, coverage: 'evaluated', outcome: 'allow',
        recordingStatus: 'retained', reportReplayed: false, actionId }), { status: 200 });
    });
    await assert.rejects(adapter.enforce(operation(), {}, () => {
      effects++; return { paid: true };
    }, { executionCheckpoint: async (context) => { checkpoint = context; } }), (error) => {
      assert.ok(error instanceof EnforceOutcomeUnknownError, failure);
      assert.deepEqual(error.recovery, checkpoint);
      assert.equal(error.recovery?.actionId, actionId);
      assert.equal(error.recovery.providerIdempotencyKey, `ar-${actionId}`);
      return true;
    });
    assert.equal(effects, 0, failure);
  }
});

test('request-scoped checkpoint is awaited and failure blocks start without affecting another request', { timeout: 5000 }, async () => {
  const events: string[] = [];
  const adapter = enforceClient(async (url, init) => {
    if (new URL(String(url)).pathname === '/execution-receipts') return receiptResponse(init, events);
    const body = requestBody(init);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'allow',
      recordingStatus: 'retained', reportReplayed: false, actionId }), { status: 200 });
  });
  let enterCheckpoint: () => void = () => {};
  const entered = new Promise<void>((resolve) => { enterCheckpoint = resolve; });
  let releaseCheckpoint: () => void = () => {};
  const release = new Promise<void>((resolve) => { releaseCheckpoint = resolve; });
  const unavailable = new Error('durable save unavailable');
  const options: ExecutionOptions = { executionCheckpoint: async () => {
    enterCheckpoint();
    await release;
    throw unavailable;
  } };
  let effects = 0;
  const pending = adapter.enforce(operation(), {}, () => { effects++; return {}; }, options);
  const rejected = assert.rejects(pending, (error) => error instanceof EnforceBlockedError &&
    error.phase === 'tool_call' && !error.effectMayHaveOccurred && error.cause === unavailable);
  try {
    await entered;
    assert.deepEqual(events, []);
    assert.equal(effects, 0);
    await adapter.enforce({ ...operation(), actionKey: 'independent-request' }, {}, () => { effects++; return {}; });
  } finally {
    releaseCheckpoint();
    await rejected;
  }
  assert.deepEqual(events, ['started', 'succeeded']);
  assert.equal(effects, 1);
});

test('reconciliation signs the caller-reported provider outcome without rerunning the function', async () => {
  const events: string[] = [];
  const adapter = enforceClient(async (url, init) => {
    assert.equal(new URL(String(url)).pathname, '/execution-receipts');
    assert.equal(new Headers(init?.headers).get('Idempotency-Key')?.endsWith(
      ':reconciled_succeeded'), true);
    return receiptResponse(init, events);
  });
  const result = await adapter.reconcile({ actionId, attemptId: randomUUID(),
    permitId: null, inputSha256: 'a'.repeat(64),
    providerIdempotencyKey: `ar-${actionId}`,
    providerReference: 'provider-payment-123', outcome: 'succeeded' });
  assert.equal(result.state, 'succeeded');
  assert.deepEqual(events, ['reconciled_succeeded']);
});

test('approval resumes the original call only after a one-use claim', async () => {
  const approvalRequestId = randomUUID();
  const permitId = randomUUID();
  let checkpoint: Readonly<ExecutionContext> | undefined;
  const requests: string[] = [];
  const adapter = enforceClient(async (url, init) => {
    const path = new URL(String(url)).pathname;
    requests.push(path);
    if (path === '/execution-receipts') {
      const receipt = JSON.parse(String(init?.body)) as { permitId: string; attemptId: string };
      assert.equal(checkpoint?.permitId, receipt.permitId);
      assert.equal(checkpoint?.attemptId, receipt.attemptId);
      return receiptResponse(init);
    }
    if (path === '/approval-permits/claim') {
      const claim = JSON.parse(String(init?.body)) as { actionId: string;
        approvalRequestId: string; proof: { signature: string; issuedAt: number;
          expiresAt: number }; inputSha256: string; keySha256: string };
      assert.equal(claim.actionId, actionId);
      assert.equal(claim.approvalRequestId, approvalRequestId);
      const statement = JSON.stringify({ type: 'authrail.approval.claim.v1',
        organisationId, deploymentId, approvalRequestId, actionId,
        inputSha256: claim.inputSha256, keySha256: claim.keySha256,
        issuedAt: claim.proof.issuedAt, expiresAt: claim.proof.expiresAt });
      assert.equal(verify(null, Buffer.from(statement), keys.publicKey,
        Buffer.from(claim.proof.signature, 'base64url')), true);
      return new Response(JSON.stringify({ permitId, actionId,
        expiresAt: new Date(Date.now() + 20_000).toISOString() }), { status: 201 });
    }
    const body = requestBody(init);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: body.phase === 'tool_call'
        ? 'approval_required' : 'allow', recordingStatus: 'retained', reportReplayed: false,
      actionId, ...(body.phase === 'tool_call' ? { approvalRequestId } : {}) }),
    { status: 200 });
  });
  let blocked: EnforceBlockedError | undefined;
  let effects = 0;
  try { await adapter.enforce(operation(), { amount: 400 }, () => {
    effects++;
    return { paid: true };
  }); } catch (error) {
    if (error instanceof EnforceBlockedError) blocked = error;
    else throw error;
  }
  assert.ok(blocked);
  assert.equal(effects, 0);
  const resumed = await adapter.resumeApproval(blocked, { executionCheckpoint: async (context) => { checkpoint = context; } });
  assert.equal(resumed.permitId, permitId);
  assert.equal(effects, 1);
  assert.deepEqual(requests, ['/evaluate', '/approval-permits/claim',
    '/execution-receipts', '/execution-receipts', '/evaluate']);
  await assert.rejects(adapter.resumeApproval(blocked), EnforceBlockedError);
  assert.equal(effects, 1);
});

test('approval continuation accepts a retained result for the same approved Action', async () => {
  const approvalRequestId = randomUUID();
  const permitId = randomUUID();
  let checkpoint: Readonly<ExecutionContext> | undefined;
  let claims = 0;
  let effects = 0;
  const provider = async (url: RequestInfo | URL, init?: RequestInit) => {
    const path = new URL(String(url)).pathname;
    if (path === '/approval-permits/claim') {
      claims++;
      return new Response(JSON.stringify({ permitId, actionId,
        expiresAt: new Date(Date.now() + 20_000).toISOString() }), { status: 201 });
    }
    if (path === '/execution-receipts') {
      const receipt = JSON.parse(String(init?.body)) as { permitId: string; attemptId: string };
      assert.equal(checkpoint?.permitId, receipt.permitId);
      assert.equal(checkpoint?.attemptId, receipt.attemptId);
      return receiptResponse(init);
    }
    const body = requestBody(init);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated',
      outcome: 'approval_required',
      recordingStatus: 'retained', reportReplayed: false,
      actionId, ...(body.phase === 'tool_call' ? { approvalRequestId } : {}) }),
    { status: 200 });
  };
  let continuation;
  try { await enforceClient(provider).enforce(operation(), { amount: 400 },
    () => { effects++; return { paid: true }; }); }
  catch (error) {
    if (!(error instanceof EnforceBlockedError)) throw error;
    continuation = error.approvalContinuation;
  }
  assert.ok(continuation);
  assert.equal(effects, 0);
  const stored = JSON.parse(JSON.stringify(continuation)) as typeof continuation;
  const resumed = await enforceClient(provider).resumeApprovalFrom(stored, () => {
    effects++;
    return { paid: true };
  }, { executionCheckpoint: async (context) => { checkpoint = context; } });
  assert.equal(resumed.permitId, permitId);
  assert.equal(claims, 1);
  assert.equal(effects, 1);
});

test('an uncertain approval claim never runs or retries the protected callback', async () => {
  let claims = 0;
  const adapter = enforceClient(async (url, init) => {
    if (new URL(String(url)).pathname === '/approval-permits/claim') {
      claims++;
      throw new Error('response lost');
    }
    const body = requestBody(init);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'approval_required',
      recordingStatus: 'retained', reportReplayed: false,
      actionId: randomUUID(), approvalRequestId: randomUUID() }), { status: 200 });
  });
  let blocked: EnforceBlockedError | undefined;
  let effects = 0;
  try { await adapter.enforce(operation(), {}, () => { effects++; return {}; }); }
  catch (error) { if (error instanceof EnforceBlockedError) blocked = error; else throw error; }
  assert.ok(blocked);
  await assert.rejects(adapter.resumeApproval(blocked), EnforceBlockedError);
  await assert.rejects(adapter.resumeApproval(blocked), EnforceBlockedError);
  assert.equal(claims, 1);
  assert.equal(effects, 0);
});

test('lost approval claim response resumes only through an exact existing permit read', async () => {
  const approvalRequestId = randomUUID();
  const permitId = randomUUID();
  let checkpoint: Readonly<ExecutionContext> | undefined;
  let claims = 0;
  let reads = 0;
  let effects = 0;
  const provider = async (url: RequestInfo | URL, init?: RequestInit) => {
    const path = new URL(String(url)).pathname;
    if (path === '/approval-permits/claim') {
      claims++;
      throw new Error('claim acknowledgement lost');
    }
    if (path === '/approval-permits/recover') {
      reads++;
      return new Response(JSON.stringify({ permitId, actionId,
        expiresAt: new Date(Date.now() + 20_000).toISOString() }), { status: 200 });
    }
    if (path === '/execution-receipts') {
      const receipt = JSON.parse(String(init?.body)) as { permitId: string; attemptId: string };
      assert.equal(checkpoint?.permitId, receipt.permitId);
      assert.equal(checkpoint?.attemptId, receipt.attemptId);
      return receiptResponse(init);
    }
    const body = requestBody(init);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated',
      outcome: body.phase === 'tool_call' ? 'approval_required' : 'allow',
      recordingStatus: 'retained', reportReplayed: false,
      actionId, ...(body.phase === 'tool_call' ? { approvalRequestId } : {}) }),
    { status: 200 });
  };
  let continuation;
  try { await enforceClient(provider).enforce(operation(), { amount: 400 },
    () => { effects++; return { paid: true }; }); }
  catch (error) {
    if (!(error instanceof EnforceBlockedError)) throw error;
    continuation = error.approvalContinuation;
  }
  assert.ok(continuation);
  await assert.rejects(enforceClient(provider).resumeApprovalFrom(continuation,
    () => { effects++; return { paid: true }; }), EnforceBlockedError);
  assert.equal(effects, 0);
  const resumed = await enforceClient(provider).recoverApprovalFrom(continuation,
    () => { effects++; return { paid: true }; },
    { executionCheckpoint: async (context) => { checkpoint = context; } });
  assert.equal(resumed.permitId, permitId);
  assert.equal(claims, 1);
  assert.equal(reads, 1);
  assert.equal(effects, 1);
});

function expectedStatement(body: RequestBody, inputSha256: string) {
  return JSON.stringify({
    type: 'authrail.observe.executor.v1',
    organisationId,
    deploymentId,
    requestId: body.requestId,
    actionKey: 'invoice-123',
    operationVersionId,
    phase: body.phase,
    inputSha256,
    attribution: body.attribution,
    issuedAt: body.identityProof.issuedAt,
    expiresAt: body.identityProof.expiresAt,
  });
}

test('Observe signs both phases without delaying the protected function', async () => {
  let releaseCall: () => void = () => {};
  const callGate = new Promise<void>((resolve) => {
    releaseCall = resolve;
  });
  let markCallStarted:()=>void=()=>{};
  const callStarted=new Promise<void>(resolve=>{markCallStarted=resolve;});
  const phases: string[] = [];
  const requests: RequestBody[] = [];
  const adapter = client(async (_url, init) => {
    const body = requestBody(init);
    phases.push(body.phase);
    if(body.phase==='tool_call')markCallStarted();
    requests.push(body);
    assert.equal(new Headers(init?.headers).get('Idempotency-Key'), 'invoice-123');
    assert.equal(init?.redirect, 'manual');
    const input =
      body.phase === 'tool_call'
        ? '{"arguments":{"amount":50,"invoiceId":"invoice_123"}}'
        : '{"arguments":{"amount":50,"invoiceId":"invoice_123"},"result":{"status":"paid"}}';
    const digest = createHash('sha256').update(input).digest('hex');
    assert.equal(
      verify(
        null,
        Buffer.from(expectedStatement(body, digest)),
        keys.publicKey,
        Buffer.from(body.identityProof.signature, 'base64url'),
      ),
      true,
    );
    if (body.phase === 'tool_call') await callGate;
    return new Response(
      JSON.stringify({
        requestId: body.requestId,
        mode: 'observe',
        enforced: false,
        coverage: 'evaluated',
        outcome: 'allow',
        recordingStatus: 'retained',
      }),
      { status: 200 },
    );
  });
  let executions = 0;
  const observed = adapter.observe(operation(), { invoiceId: 'invoice_123', amount: 50 }, () => {
    executions++;
    return { status: 'paid' };
  });
  assert.deepEqual(await observed.result, { status: 'paid' });
  assert.equal(executions, 1);
  await callStarted;
  assert.deepEqual(phases, ['tool_call']);
  releaseCall();
  const checks = await observed.observation;
  assert.deepEqual(phases, ['tool_call', 'tool_result']);
  assert.ok(requests[0] && requests[1]);
  assert.equal(requests[0].requestId, requests[1].requestId);
  assert.equal(checks.callDecision?.outcome, 'allow');
  assert.equal(checks.resultDecision?.outcome, 'allow');
  assert.equal(checks.callError, null);
});

test('invalid context and sidecar failure remain advisory', async () => {
  const adapter = client(async () => {
    throw new Error('sidecar offline');
  });
  const invalid = adapter.observe({ ...operation(), principalId: 'invalid id' }, {}, () => 'ran');
  assert.equal(await invalid.result, 'ran');
  const invalidChecks = await invalid.observation;
  assert.match(String(invalidChecks.callError), /invalid/);
  assert.equal(invalidChecks.resultError, invalidChecks.callError);
  const unavailable = adapter.observe(operation(), { invoiceId: 'invoice_123' }, () => ({
    ok: true,
  }));
  assert.deepEqual(await unavailable.result, { ok: true });
  const checks = await unavailable.observation;
  assert.match(String(checks.callError), /offline/);
  assert.match(String(checks.resultError), /offline/);
});

test('tool failure keeps the tool error and does not invent a result hook', async () => {
  const phases: string[] = [];
  const adapter = client(async (_url, init) => {
    const body = requestBody(init);
    phases.push(body.phase);
    return new Response(
      JSON.stringify({
        requestId: body.requestId,
        mode: 'observe',
        enforced: false,
        coverage: 'evaluated',
        outcome: 'deny',
      }),
      { status: 200 },
    );
  });
  const failure = new Error('provider failed');
  const observed = adapter.observe(operation(), { invoiceId: 'invoice_123' }, () => {
    throw failure;
  });
  await assert.rejects(observed.result, (error) => error === failure);
  const checks = await observed.observation;
  assert.deepEqual(phases, ['tool_call']);
  assert.equal(checks.callDecision?.outcome, 'deny');
  assert.match(String(checks.resultError), /tool error/i);
});

test('Observe refuses non-loopback sidecar endpoints', () => {
  assert.throws(
    () =>
      new ObserveClient({
        sidecarUrl: 'https://authrail.example.com',
        adapterToken,
        organisationId,
        deploymentId,
        executorPrivateKey: keys.privateKey,
      }),
    /invalid/,
  );
});

test('signed context covers reviewed facts and same-session trajectory', async () => {
  const sourceVersionId = '00000000-0000-4000-8000-000000000004';
  const observedAt = '2026-10-20T00:00:00Z';
  const seen: RequestBody[] = [];
  const adapter = client(async (_url, init) => {
    const body = requestBody(init);
    seen.push(body);
    const input = `{"arguments":{"invoiceId":"in_1234"},"factResolutions":[{"sourceVersionId":"${sourceVersionId}","providerAccountId":"acct_12345678","lookup":"invoice.retrieve","lookupKey":"in_1234","authenticatedExecutor":true,"status":"ok","observedAt":"${observedAt}","value":{"status":"paid"}}],"trajectory":{"sessionId":"task_123","start":true,"complete":true,"priorReadOperationVersionIds":[],"values":{"reviewed":true}}}`;
    const expected =
      body.phase === 'tool_call'
        ? input
        : input.replace(
            '"arguments":{"invoiceId":"in_1234"}',
            '"arguments":{"invoiceId":"in_1234"},"result":{"paid":true}',
          );
    const digest = createHash('sha256').update(expected).digest('hex');
    assert.equal(
      verify(
        null,
        Buffer.from(expectedStatement(body, digest)),
        keys.publicKey,
        Buffer.from(body.identityProof.signature, 'base64url'),
      ),
      true,
    );
    return new Response(
      JSON.stringify({
        requestId: body.requestId,
        mode: 'observe',
        enforced: false,
        coverage: 'evaluated',
        outcome: 'allow',
      }),
      { status: 200 },
    );
  });
  const observed = adapter.observe(
    {
      ...operation(),
      factResolutions: [
        {
          sourceVersionId,
          providerAccountId: 'acct_12345678',
          lookup: 'invoice.retrieve',
          lookupKey: 'in_1234',
          authenticatedExecutor: true,
          status: 'ok',
          observedAt,
          value: { status: 'paid' },
        },
      ],
      trajectory: {
        sessionId: 'task_123',
        start: true,
        complete: true,
        priorReadOperationVersionIds: [],
        values: { reviewed: true },
      },
    },
    { invoiceId: 'in_1234' },
    () => ({ paid: true }),
  );
  assert.deepEqual(await observed.result, { paid: true });
  assert.equal((await observed.observation).resultError, null);
  assert.deepEqual(
    seen.map((entry) => entry.phase),
    ['tool_call', 'tool_result'],
  );
});

test('invalid sidecar response is a coverage gap, not a tool denial', async () => {
  const adapter = client(
    async () =>
      new Response(
        JSON.stringify({
          requestId: randomUUID(),
          mode: 'enforce',
          enforced: true,
          coverage: 'evaluated',
          outcome: 'deny',
        }),
        { status: 200 },
      ),
  );
  const observed = adapter.observe(operation(), {}, () => ({ stillRan: true }));
  assert.deepEqual(await observed.result, { stillRan: true });
  const checks = await observed.observation;
  assert.match(String(checks.callError), /contract/);
  assert.match(String(checks.resultError), /contract/);
});

test('real loopback HTTP sends authenticated, signed call and result requests', async () => {
  const requests: RequestBody[] = [];
  const server = createServer(async (request, response) => {
    if (request.url?.startsWith('/contextual-requirements')) {
      response.writeHead(404); response.end(); return;
    }
    const chunks: Buffer[] = [];
    for await (const chunk of request) chunks.push(chunk);
    const body = JSON.parse(Buffer.concat(chunks).toString('utf8')) as RequestBody;
    requests.push(body);
    assert.equal(request.method, 'POST');
    assert.equal(request.url, '/evaluate');
    assert.equal(request.headers.authorization, `Bearer ${adapterToken}`);
    assert.equal(request.headers['idempotency-key'], 'invoice-123');
    const input =
      body.phase === 'tool_call'
        ? '{"arguments":{"invoiceId":"invoice_123"}}'
        : '{"arguments":{"invoiceId":"invoice_123"},"result":{"ok":true}}';
    const digest = createHash('sha256').update(input).digest('hex');
    assert.equal(
      verify(
        null,
        Buffer.from(expectedStatement(body, digest)),
        keys.publicKey,
        Buffer.from(body.identityProof.signature, 'base64url'),
      ),
      true,
    );
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(
      JSON.stringify({
        requestId: body.requestId,
        mode: 'observe',
        enforced: false,
        coverage: 'evaluated',
        outcome: 'allow',
      }),
    );
  });
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  try {
    const address = server.address();
    assert.ok(address && typeof address !== 'string');
    const adapter = new ObserveClient({
      sidecarUrl: `http://127.0.0.1:${address.port}`,
      adapterToken,
      organisationId,
      deploymentId,
      executorPrivateKey: keys.privateKey,
    });
    const observed = adapter.observe(operation(), { invoiceId: 'invoice_123' }, () => ({
      ok: true,
    }));
    assert.deepEqual(await observed.result, { ok: true });
    const checks = await observed.observation;
    assert.equal(checks.callError, null);
    assert.equal(checks.resultError, null);
    assert.deepEqual(
      requests.map((entry) => entry.phase),
      ['tool_call', 'tool_result'],
    );
    assert.ok(requests[0] && requests[1]);
    assert.equal(requests[0].requestId, requests[1].requestId);
  } finally {
    server.closeAllConnections();
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }
});


const guardBundleId = '00000000-0000-4000-8000-000000000099';
const guardVersion = 'a'.repeat(64);
function guardRequirement(phase: 'tool_call' | 'tool_result') {
  return { railVersionId: randomUUID(), ruleId: 'redact', kind: 'sanitize',
    handlerId: 'redact', handlerVersion: guardVersion,
    target: { root: phase === 'tool_call' ? 'arguments' : 'result', path: ['text'] } };
}
function guardPlan(phase: 'tool_call' | 'tool_result', requirements = [guardRequirement(phase)]) {
  return { formatVersion: 1, operationVersionId, phase, bundleId: guardBundleId,
    sequence: 1, coverage: 'evaluated', requirements };
}
function processingClient(fetchImpl: typeof fetch, handlers: GuardHandler[]) {
  return new EnforceClient({ sidecarUrl: 'http://127.0.0.1:7078', adapterToken,
    organisationId, deploymentId, executorPrivateKey: keys.privateKey,
    fetch: legacySidecar(fetchImpl), guardHandlers: handlers });
}
const hashString = (value: string) => createHash('sha256').update(goJSON(value)).digest('hex');

// Security risk: processing must be exact-version, signed, mutation-safe, and retained across both hooks.
test('Guard handlers process copies once and sign call and result evidence', async () => {
  const traceparent = '00-0123456789abcdef0123456789abcdef-0123456789abcdef-01';
  const evaluated: Array<{ phase: string; arguments: { text: string }; result?: { text: string };
    guardEvidence: GuardEvidence[] }> = [];
  const receipts: string[] = [];
  let processed = 0;
  const adapter = processingClient(async (url, init) => {
    assert.equal(new Headers(init?.headers).get('traceparent'), traceparent);
    const endpoint = new URL(String(url));
    if (endpoint.pathname === '/guard-requirements') {
      assert.equal(new Headers(init?.headers).get('Authorization'), `Bearer ${adapterToken}`);
      const phase = endpoint.searchParams.get('phase') as 'tool_call' | 'tool_result';
      const requirement = guardRequirement(phase);
      return new Response(JSON.stringify(guardPlan(phase, [requirement, { ...requirement, railVersionId: randomUUID() }])));
    }
    if (endpoint.pathname === '/execution-receipts') return receiptResponse(init, receipts);
    const body = requestBody(init) as RequestBody & (typeof evaluated)[number];
    evaluated.push(body);
    const canonical = encodeInput({ ...operation(), requestId: body.requestId,
      arguments: body.arguments, guardEvidence: body.guardEvidence }, body.phase, body.result);
    assert.equal(verify(null, Buffer.from(expectedStatement(body,
      createHash('sha256').update(canonical).digest('hex'))), keys.publicKey,
      Buffer.from(body.identityProof.signature, 'base64url')), true);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'allow', bundleId: guardBundleId, sequence: 1,
      recordingStatus: 'retained', reportReplayed: false, actionId }));
  }, [{ id: 'redact', version: guardVersion, kind: 'sanitize', process: (text) => {
    processed++; return text.replace('secret', '[redacted]');
  } }]);
  const original = { text: '<secret>' }, originalResult = { text: 'secret output' };
  const checked = await adapter.enforce({ ...operation(), traceparent }, original, (args) => {
    assert.deepEqual(args, { text: '<[redacted]>' }); return originalResult;
  });
  assert.deepEqual(original, { text: '<secret>' });
  assert.deepEqual(originalResult, { text: 'secret output' });
  assert.deepEqual(checked.result, { text: '[redacted] output' });
  assert.equal(processed, 2);
  assert.deepEqual(receipts, ['started', 'succeeded']);
  assert.equal(evaluated[0]!.guardEvidence.length, 1);
  assert.deepEqual(evaluated[1]!.guardEvidence[0], evaluated[0]!.guardEvidence[0]);
  assert.equal(evaluated[1]!.guardEvidence.length, 2);
  assert.equal(evaluated[0]!.guardEvidence[0]!.inputSha256, hashString('<secret>'));
  assert.equal(evaluated[0]!.guardEvidence[0]!.outputSha256, hashString('<[redacted]>'));
});

// Security risk: unavailable plans, unregistered versions, isolation, and conflicting targets must never run effects.
test('Guard processing blocks unavailable, mismatched, and conflicting plans before execution', async () => {
  for (const failure of ['unavailable', 'version', 'overlap', 'isolate', 'bundle', 'sequence', 'missing sequence', 'prototype']) {
    let effects = 0;
    const adapter = processingClient(async (url, init) => {
      const endpoint = new URL(String(url));
      if (endpoint.pathname === '/guard-requirements') {
        if (failure === 'unavailable') return new Response('', { status: 503 });
        const requirement = guardRequirement('tool_call');
        if (failure === 'version') requirement.handlerVersion = 'b'.repeat(64);
        if (failure === 'isolate') requirement.kind = 'isolate';
        if (failure === 'prototype') requirement.target.path = ['constructor'];
        const requirements = [requirement];
        if (failure === 'overlap') requirements.push({ ...requirement, handlerId: 'other' });
        return new Response(JSON.stringify(guardPlan('tool_call', requirements)));
      }
      if (endpoint.pathname === '/execution-receipts') return receiptResponse(init);
      const body = requestBody(init);
      return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
        enforced: false, coverage: 'evaluated', outcome: 'allow',
        bundleId: failure === 'bundle' ? randomUUID() : guardBundleId,
        ...(failure === 'missing sequence' ? {} : { sequence: failure === 'sequence' ? 2 : 1 }),
        recordingStatus: 'retained', reportReplayed: false, actionId }));
    }, [{ id: 'redact', version: guardVersion, kind: 'sanitize', process: (text) => text }]);
    await assert.rejects(adapter.enforce(operation(), { text: 'secret' }, () => {
      effects++; return { text: 'result' };
    }), (error) => error instanceof EnforceBlockedError && error.phase === 'tool_call', failure);
    assert.equal(effects, 0, failure);
  }
});

// Security risk: a result processor failure must not expose the already-executed tool's result.
test('Guard result handler failures withhold the result after the effect', async () => {
  let effects = 0;
  const phases: string[] = [];
  const adapter = processingClient(async (url, init) => {
    const endpoint = new URL(String(url));
    if (endpoint.pathname === '/guard-requirements') {
      const phase = endpoint.searchParams.get('phase') as 'tool_call' | 'tool_result';
      return new Response(JSON.stringify(guardPlan(phase, phase === 'tool_call' ? [] : [guardRequirement(phase)])));
    }
    if (endpoint.pathname === '/execution-receipts') return receiptResponse(init);
    const body = requestBody(init); phases.push(body.phase);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'allow', bundleId: guardBundleId, sequence: 1,
      recordingStatus: 'retained', reportReplayed: false, actionId }));
  }, [{ id: 'redact', version: guardVersion, kind: 'sanitize', process: () => { throw new Error('failed'); } }]);
  await assert.rejects(adapter.enforce(operation(), {}, () => { effects++; return { text: 'secret' }; }),
    (error) => error instanceof EnforceBlockedError && error.phase === 'tool_result' && error.effectMayHaveOccurred);
  assert.equal(effects, 1);
  assert.deepEqual(phases, ['tool_call']);
});

// Security risk: resuming approval must execute the already-approved processed bytes without rerunning handlers.
test('Guard approval continuations retain processed input without rerunning the call handler', async () => {
  let processed = 0, effects = 0;
  const approvalRequestId = randomUUID(), permitId = randomUUID();
  const provider: typeof fetch = async (url, init) => {
    const endpoint = new URL(String(url));
    if (endpoint.pathname === '/guard-requirements') {
      const phase = endpoint.searchParams.get('phase') as 'tool_call' | 'tool_result';
      return new Response(JSON.stringify(guardPlan(phase, phase === 'tool_call' ? [guardRequirement(phase)] : [])));
    }
    if (endpoint.pathname === '/approval-permits/claim') {
      return new Response(JSON.stringify({ permitId, actionId,
        expiresAt: new Date(Date.now() + 20_000).toISOString() }), { status: 201 });
    }
    if (endpoint.pathname === '/execution-receipts') return receiptResponse(init);
    const body = requestBody(init);
    return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
      enforced: false, coverage: 'evaluated', outcome: 'approval_required', bundleId: guardBundleId, sequence: 1,
      recordingStatus: 'retained', reportReplayed: false, actionId,
      ...(body.phase === 'tool_call' ? { approvalRequestId } : {}) }));
  };
  const handlers: GuardHandler[] = [{ id: 'redact', version: guardVersion, kind: 'sanitize',
    process: () => { processed++; return 'approved text'; } }];
  let continuation;
  try { await processingClient(provider, handlers).enforce(operation(), { text: 'secret' }, () => {
    effects++; return {};
  }); } catch (error) {
    if (!(error instanceof EnforceBlockedError)) throw error;
    continuation = error.approvalContinuation;
  }
  assert.ok(continuation);
  const stored = JSON.parse(JSON.stringify(continuation)) as typeof continuation;
  await processingClient(provider, handlers).resumeApprovalFrom(stored, (args) => {
    assert.deepEqual(args, { text: 'approved text' }); effects++; return {};
  });
  assert.equal(processed, 1); assert.equal(effects, 1);
});

test('observed execution evidence signs the original attempt and never requests a permit', async () => {
  let sends = 0;
  const sdk = client(async (url, init) => {
    sends++;
    assert.equal(new URL(String(url)).pathname, '/execution/observed-receipts');
    const body = JSON.parse(String(init?.body));
    assert.equal(body.attemptId, call.requestId);
    assert.equal(body.inputSha256, createHash('sha256').update(encodeInput(call, 'tool_call')).digest('hex'));
    assert.equal(body.permitId, undefined);
    assert.equal(body.arguments, undefined);
    const statement = JSON.stringify({ type: 'authrail.execution.receipt.observe.v1', organisationId, deploymentId,
      operationVersionId: body.operationVersionId, actionKey: body.actionKey, attemptId: body.attemptId,
      event: body.event, inputSha256: body.inputSha256, providerIdempotencyKey: body.providerIdempotencyKey,
      providerReference: body.providerReference, keySha256: body.keySha256,
      issuedAt: body.proof.issuedAt, expiresAt: body.proof.expiresAt });
    assert.equal(verify(null, Buffer.from(statement), keys.publicKey, Buffer.from(body.proof.signature, 'base64url')), true);
    assert.equal(verify(null, Buffer.from(statement.replace('succeeded', 'failed')), keys.publicKey, Buffer.from(body.proof.signature, 'base64url')), false);
    return new Response(JSON.stringify({ recordingStatus: 'queued' }), { status: 202 });
  });
  const call = sdk.prepare(operation(), { amount: 80, invoiceId: 'invoice_123' });
  assert.deepEqual(await sdk.reportObservedExecution(call, { event: 'succeeded', providerIdempotencyKey: 'business-effect', providerReference: 'record_123' }), { recordingStatus: 'queued' });
  await assert.rejects(() => sdk.reportObservedExecution(call, { event: 'reconciled_succeeded', providerIdempotencyKey: 'business-effect', providerReference: null }));
  assert.equal(sends, 1);
});

// Security risk: a normal Enforce client must apply built-ins without customer registration.
test('Enforce automatically applies built-in redaction before call and result checks', async () => {
  const raw = `key: ghp_${'a'.repeat(36)}`;
  const checked: Array<{ phase: string; arguments: JSONObject; result?: JSONObject; guardEvidence: GuardEvidence[] }> = [];
  const adapter = new EnforceClient({ sidecarUrl: 'http://127.0.0.1:7078', adapterToken,
    organisationId, deploymentId, executorPrivateKey: keys.privateKey,
    fetch: legacySidecar(async (url, init) => {
      const endpoint = new URL(String(url));
      if (endpoint.pathname === '/guard-requirements') {
        const phase = endpoint.searchParams.get('phase') as 'tool_call' | 'tool_result';
        const requirement = { ...guardRequirement(phase), handlerId: 'authrail_redact_credentials_v1',
          handlerVersion: 'cea4d8ac57cc39a33a9584742b56e412ff889026cb6b69b086bccbe4cc25d833' };
        return new Response(JSON.stringify(guardPlan(phase, [requirement])));
      }
      if (endpoint.pathname === '/execution-receipts') return receiptResponse(init);
      const body = JSON.parse(String(init?.body)) as typeof checked[number] & { requestId: string };
      checked.push(body);
      return new Response(JSON.stringify({ requestId: body.requestId, mode: 'enforce',
        enforced: false, coverage: 'evaluated', outcome: 'allow', bundleId: guardBundleId,
        sequence: 1, recordingStatus: 'retained', actionId, reportReplayed: false }));
    }) });
  const input = { text: raw };
  const result = await adapter.enforce(operation(), input, (args) => {
    assert.deepEqual(args, { text: '[REDACTED]' });
    return { text: raw };
  });
  assert.deepEqual(input, { text: raw });
  assert.deepEqual(result.result, { text: '[REDACTED]' });
  assert.deepEqual(checked.map((entry) => entry.phase), ['tool_call', 'tool_result']);
  assert.equal(checked[0]?.guardEvidence[0]?.outputSha256, hashString('[REDACTED]'));
  assert.equal(checked[1]?.guardEvidence.length, 2);
});

// Renewal can happen between preparation and evaluation, including after the effect.
// Only a typed pre-retention conflict may reprepare; the business callback stays single-use.
test('configuration renewal retries preparation once from original input and never repeats the effect', async () => {
  let bundleId = guardBundleId, sequence = 1, effects = 0;
  const attempts = { tool_call: 0, tool_result: 0 };
  const sdk = processingClient(async (url, init) => {
    const path = new URL(String(url));
    if (path.pathname === '/guard-requirements') {
      const phase = path.searchParams.get('phase') as 'tool_call' | 'tool_result';
      return Response.json({ ...guardPlan(phase), bundleId, sequence });
    }
    if (path.pathname === '/execution-receipts') return receiptResponse(init);
    const body = JSON.parse(String(init?.body)) as RequestBody & { expectedBundle: { bundleId: string; sequence: number }; guardEvidence: GuardEvidence[]; result?: JSONObject };
    assert.deepEqual(body.expectedBundle, { bundleId, sequence });
    assert.equal(body.arguments.text, 'input!');
    attempts[body.phase]++;
    if (attempts[body.phase] === 1) {
      bundleId = randomUUID(); sequence++;
      return Response.json({ code: 'configuration_changed' }, { status: 409 });
    }
    if (body.phase === 'tool_result') {
      assert.equal(body.result?.text, 'output!');
      assert.ok(body.guardEvidence.every(proof => proof.bundleId === bundleId));
    }
    return Response.json({ requestId: body.requestId, mode: 'enforce', enforced: false,
      coverage: 'evaluated', outcome: 'allow', recordingStatus: 'retained', reportReplayed: false,
      actionId, bundleId, sequence });
  }, [{ id: 'redact', version: guardVersion, kind: 'sanitize', process: value => value + '!' }]);
  const result = await sdk.enforce(operation(), { text: 'input' }, argumentsValue => {
    assert.equal(argumentsValue.text, 'input!'); effects++; return { text: 'output' };
  });
  assert.equal(result.result.text, 'output!');
  assert.deepEqual(attempts, { tool_call: 2, tool_result: 2 });
  assert.equal(effects, 1);
});

test('generic conflicts and repeated renewal never authorize another preparation loop', async () => {
  for (const code of ['unrelated_conflict', 'configuration_changed']) {
    let checks = 0, effects = 0;
    const sdk = enforceClient(async () => {
      checks++; return Response.json({ code }, { status: 409 });
    });
    await assert.rejects(sdk.enforce(operation(), { amount: 1 }, () => { effects++; return {}; }), EnforceBlockedError);
    assert.equal(checks, code === 'configuration_changed' ? 2 : 1);
    assert.equal(effects, 0);
  }
});

test('stale durable approvals refresh the original intent into a new exact review without executing', async () => {
  let initialRequest = '', refreshRequest = '', effects = 0;
  const approval = randomUUID();
  const sdk = enforceClient(async (url, init) => {
    const path = new URL(String(url)).pathname;
    const body = JSON.parse(String(init?.body)) as RequestBody & { approvalRequestId: string; actionId: string; inputSha256: string; keySha256: string; proof: { issuedAt: number; expiresAt: number; signature: string } };
    if (path === '/approval-permits/status') {
      const statement = JSON.stringify({ type: 'authrail.approval.status.v1', organisationId, deploymentId,
        approvalRequestId: body.approvalRequestId, actionId: body.actionId, inputSha256: body.inputSha256,
        keySha256: body.keySha256, issuedAt: body.proof.issuedAt, expiresAt: body.proof.expiresAt });
      assert.equal(verify(null, Buffer.from(statement), keys.publicKey, Buffer.from(body.proof.signature, 'base64url')), true);
      return Response.json({ actionId, approvalRequestId: approval, state: 'permit_issued',
        requiresRefresh: true, expiresAt: new Date(Date.now() - 60_000).toISOString() });
    }
    assert.equal(path, '/evaluate');
    if (!initialRequest) initialRequest = body.requestId; else refreshRequest = body.requestId;
    assert.deepEqual(body.arguments, { amount: 80 });
    return Response.json({ requestId: body.requestId, mode: 'enforce', enforced: false,
      coverage: 'evaluated', outcome: 'approval_required', actionId, approvalRequestId: initialRequest === body.requestId ? approval : randomUUID(), recordingStatus: 'retained', reportReplayed: false });
  });
  let waiting: EnforceBlockedError | undefined;
  try { await sdk.enforce(operation(), { amount: 80 }, () => { effects++; return {}; }); }
  catch (error) { assert.ok(error instanceof EnforceBlockedError); waiting = error; }
  assert.ok(waiting?.approvalContinuation);
  const status = await sdk.approvalStatus(waiting.approvalContinuation);
  assert.equal(status.state, 'permit_issued'); assert.equal(status.requiresRefresh, true);
  await assert.rejects(sdk.refreshApprovalFrom(waiting.approvalContinuation, () => { effects++; return {}; }), error => {
    assert.ok(error instanceof EnforceBlockedError && error.approvalContinuation);
    assert.equal(error.approvalContinuation.call.actionKey, operation().actionKey);
    assert.notEqual(error.approvalContinuation.decision.approvalRequestId, approval);
    return true;
  });
  assert.notEqual(refreshRequest, initialRequest); assert.equal(effects, 0);
});

test('reconciliation signs bounded opaque provider references while rejecting controls and oversized bytes', async () => {
  let delivered = 0;
  const sdk = client(async (_url, init) => { delivered++; return receiptResponse(init); });
  const context = { actionId, attemptId: randomUUID(), permitId: null, inputSha256: 'a'.repeat(64), providerIdempotencyKey: `ar-${actionId}`, event: 'reconciled_succeeded' as const };
  for (const providerReference of ['projects/acme/jobs/1?x=a&b=<value>', 'é'.repeat(2000)]) {
    await sdk.reportExecution({ ...context, providerReference });
  }
  for (const providerReference of [' bad', 'bad\nref', 'bad\u007fref', 'é'.repeat(2001)]) {
    await assert.rejects(sdk.reportExecution({ ...context, providerReference }));
  }
  assert.equal(delivered, 2);
});

test('trajectory lifecycle uses exact generations and never migrates legacy sessions implicitly', async () => {
  const paths: string[] = [];
  const sidecar = client(async (url, init) => {
    assert.equal(init?.method, 'POST');
    assert.equal(init?.redirect, 'manual');
    assert.ok(init?.signal);
    const path = new URL(String(url)).pathname;
    paths.push(path);
    const body = JSON.parse(String(init?.body));
    if (path === '/trajectory/sessions') {
      assert.deepEqual(body, { principalId: 'staff_123', sessionId: 'task_123' });
      return Response.json({ ...body, generation: 7, nextSequence: 3 });
    }
    if (path === '/trajectory/sessions/retire') {
      assert.deepEqual(body, { principalId: 'staff_123', sessionId: 'task_123', generation: 7 });
      return new Response(null, { status: 204 });
    }
    assert.equal(path, '/trajectory/sessions/migrate-legacy');
    assert.deepEqual(body, { disableLegacy: true });
    return Response.json({ legacyDisabled: true, retiredLegacySessions: 2 });
  });
  const session = await sidecar.admitTrajectorySession('staff_123', 'task_123');
  await sidecar.retireTrajectorySession(session);
  assert.deepEqual(paths, ['/trajectory/sessions', '/trajectory/sessions/retire']);
  assert.deepEqual(await sidecar.migrateLegacyTrajectorySessions(), { legacyDisabled: true, retiredLegacySessions: 2 });
  const operationCall = sidecar.prepare({ ...operation(), trajectory: { sessionId: session.sessionId, generation: session.generation, sequence: session.nextSequence, complete: true, priorReadOperationVersionIds: [] } }, { amount: 50 });
  assert.equal(encodeInput(operationCall, 'tool_call'), '{"arguments":{"amount":50},"trajectory":{"sessionId":"task_123","generation":7,"sequence":3,"complete":true,"priorReadOperationVersionIds":[]}}');
  assert.throws(() => encodeInput({ ...operationCall, trajectory: { ...operationCall.trajectory!, sequence: 0 } }, 'tool_call'));
});
