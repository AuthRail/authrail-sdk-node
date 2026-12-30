import assert from 'node:assert/strict';
import { createHash, generateKeyPairSync, verify } from 'node:crypto';
import { test } from 'node:test';
import { EnforceClient, ObserveClient } from '../src/index.js';
import { encodeAttribution, encodeInput, fields, goJSON } from '../src/observe/protocol.js';

const organisationId = '00000000-0000-4000-8000-000000000001';
const deploymentId = '00000000-0000-4000-8000-000000000002';
const bundleId = '00000000-0000-4000-8000-000000000003';
const keys = generateKeyPairSync('ed25519');
const config = { sidecarUrl: 'http://127.0.0.1:7078', adapterToken: 'a'.repeat(32),
  executorPrivateKey: keys.privateKey };
function identity() { return { formatVersion: 1, organisationId, deploymentId,
  bundleId, sequence: 2, mode: 'enforce', expiresAt: new Date(Date.now() + 60_000).toISOString() }; }

test('connect binds signed application checks to the identity returned by the authenticated sidecar', async () => {
  let observed = 0;
  const sdk = await ObserveClient.connect({ ...config, fetch: async (url, init) => {
    assert.equal(new Headers(init?.headers).get('Authorization'), `Bearer ${config.adapterToken}`);
    assert.equal(init?.redirect, 'manual');
    if (String(url).endsWith('/integration-operations')) return Response.json(identity());
    if (String(url).includes('/contextual-requirements')) return new Response(null, { status: 404 });
    assert.ok(String(url).endsWith('/evaluate'));
    const body = JSON.parse(String(init?.body));
    const statement = fields([
      ['type', goJSON('authrail.observe.executor.v1')],
      ['organisationId', goJSON(organisationId)], ['deploymentId', goJSON(deploymentId)],
      ['requestId', goJSON(call.requestId)], ['actionKey', goJSON(call.actionKey)],
      ['operationVersionId', goJSON(call.operationVersionId)], ['phase', goJSON('tool_call')],
      ['inputSha256', goJSON(createHash('sha256').update(encodeInput(call, 'tool_call')).digest('hex'))],
      ['attribution', encodeAttribution(call)], ['issuedAt', goJSON(body.identityProof.issuedAt)],
      ['expiresAt', goJSON(body.identityProof.expiresAt)],
    ]);
    assert.equal(verify(null, Buffer.from(statement), keys.publicKey,
      Buffer.from(body.identityProof.signature, 'base64url')), true);
    observed++;
    return Response.json({ requestId: call.requestId, mode: 'observe', enforced: false,
      coverage: 'uncovered', outcome: 'additional_context_required' });
  } });
  const call = sdk.prepare({ operationVersionId: bundleId, actionKey: 'invoice-123',
    principalId: 'staff-123', sessionId: 'session-123', principalSource: 'application_session',
    resourceSource: 'not_applicable' }, { amount: 101 });
  await sdk.evaluate(call, 'tool_call', 'observe');
  assert.equal(observed, 1);
  assert.ok(await EnforceClient.connect({ ...config, fetch: async () => Response.json(identity()) }) instanceof EnforceClient);
});

test('Sidecar connection rejects untrusted locations and identities', async () => {
  {
    // connect rejects redirects, malformed or expired identity and oversized responses.
    for (const response of [
      new Response(null, { status: 302, headers: { Location: 'https://example.com' } }),
      Response.json({ ...identity(), organisationId: 'not-a-uuid' }),
      Response.json({ ...identity(), expiresAt: '2000-01-01T00:00:00Z' }),
      new Response(JSON.stringify(identity()) + '{}'),
      new Response('x'.repeat(512 * 1024 + 1)),
    ]) await assert.rejects(ObserveClient.connect({ ...config, fetch: async () => response }));
  }

  {
    // connect does not send credentials to a non-loopback or path-bearing address.
    let requests = 0;
    for (const sidecarUrl of ['https://example.com', 'http://127.0.0.1:7078/other']) {
      await assert.rejects(ObserveClient.connect({ ...config, sidecarUrl,
        fetch: async () => { requests++; return Response.json(identity()); } }));
    }
    assert.equal(requests, 0);
  }
});
