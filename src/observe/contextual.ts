import { createHash, createPublicKey, sign, type KeyObject } from 'node:crypto';
import { MAX_EVALUATION_REQUEST_BYTES, ConfigurationChangedError, boundedJSON, encodeAttribution, encodeInput, fields, goJSON, jsonObject, type ObservedCall, type Phase, type ExpectedBundle } from './protocol.js';

export type ContextualFinding = { payload: string; keyId: string; algorithm: 'ECDSA_SHA_256'; signature: string };
export type ContextualConnection = { sidecarUrl: string; adapterToken: string;
  organisationId: string; deploymentId: string; executorPrivateKey: KeyObject; fetch: typeof globalThis.fetch };
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const name = /^[A-Za-z][A-Za-z0-9_]{0,79}$/;
const forbidden = new Set(['__proto__', 'prototype', 'constructor']);

/** Obtains AuthRail findings for signed Rail requirements; model operation stays inside AuthRail. */
export async function readContextual(connection: ContextualConnection, call: ObservedCall,
  phase: Phase, result: unknown, expectedBundle?: ExpectedBundle): Promise<ContextualFinding[]> {
  const planURL = new URL('/contextual-requirements', connection.sidecarUrl);
  planURL.searchParams.set('operationVersionId', call.operationVersionId);
  planURL.searchParams.set('phase', phase);
  const headers = { Authorization: `Bearer ${connection.adapterToken}`,
    ...(call.traceparent ? { traceparent: call.traceparent } : {}) };
  // Authenticate the exact deterministic evaluation before selecting any AI material.
  const issued = Math.floor(Date.now() / 1000);
  const inputDigest = createHash('sha256').update(encodeInput(call, phase, result)).digest('hex');
  const reviewDigest = call.reviewSummary && phase === 'tool_call'
    ? createHash('sha256').update(JSON.stringify({ title: call.reviewSummary.title,
      fields: call.reviewSummary.fields.map(({ label, value }) => ({ label, value })) })).digest('hex')
    : undefined;
  const proofStatement = fields([
    ['type', goJSON('authrail.observe.executor.v1')],
    ['organisationId', goJSON(connection.organisationId)],
    ['deploymentId', goJSON(connection.deploymentId)],
    ['requestId', goJSON(call.requestId)], ['actionKey', goJSON(call.actionKey)],
    ['operationVersionId', goJSON(call.operationVersionId)], ['phase', goJSON(phase)],
    ['inputSha256', goJSON(inputDigest)], ['attribution', encodeAttribution(call)],
    ...(reviewDigest ? [['reviewSummarySha256', goJSON(reviewDigest)] as [string, string]] : []),
    ['issuedAt', goJSON(issued)], ['expiresAt', goJSON(issued + 30)],
  ]);
  const preflight = {
    formatVersion: 1, ...(expectedBundle ? { expectedBundle } : {}),
    requestId: call.requestId, operationVersionId: call.operationVersionId, phase,
    arguments: call.arguments, ...(phase === 'tool_result' ? { result } : {}),
    ...(call.factResolutions?.length ? { factResolutions: call.factResolutions } : {}),
    ...(call.trajectory ? { trajectory: call.trajectory } : {}),
    ...(call.guardEvidence?.length ? { guardEvidence: call.guardEvidence } : {}),
    attribution: { principalId: call.principalId, sessionId: call.sessionId,
      resourceId: call.resourceId ?? null, principalSource: call.principalSource,
      resourceSource: call.resourceSource },
    ...(reviewDigest ? { reviewSummary: call.reviewSummary } : {}),
    identityProof: { issuedAt: issued, expiresAt: issued + 30,
      signature: sign(null, Buffer.from(proofStatement), connection.executorPrivateKey).toString('base64url') },
  };
  const encodedPreflight = JSON.stringify(preflight);
  if (Buffer.byteLength(encodedPreflight) > MAX_EVALUATION_REQUEST_BYTES)
    throw new Error('Evaluation request exceeds its size limit');
  let response = await connection.fetch(new URL('/contextual-requirements', connection.sidecarUrl), {
    method: 'POST', redirect: 'manual', body: encodedPreflight,
    headers: { ...headers, 'Content-Type': 'application/json', 'Idempotency-Key': call.actionKey },
    signal: AbortSignal.timeout(4000),
  });
  // Older published typed-assessment contracts retain their v1 reader.
  if (response.status === 404 || response.status === 405)
    response = await connection.fetch(planURL, { method: 'GET', redirect: 'manual', headers,
      signal: AbortSignal.timeout(4000) });
  if (response.status === 404) return [];
  if (response.status === 409) {
    const conflict = await boundedJSON(response);
    if (jsonObject(conflict) && conflict.code === 'configuration_changed')
      throw new ConfigurationChangedError();
  }
  if (response.status !== 200) throw new Error('Contextual requirements are unavailable');
  const plan = await boundedJSON(response);
  if (!jsonObject(plan) || (plan.formatVersion !== 1 && plan.formatVersion !== 2) || plan.operationVersionId !== call.operationVersionId ||
    plan.phase !== phase || !Array.isArray(plan.requirements) || plan.requirements.length > 8) {
    throw new Error('Contextual requirements are invalid');
  }
  if (['uncovered', 'unavailable'].includes(String(plan.coverage)) && plan.requirements.length === 0) return [];
  if (plan.coverage !== 'evaluated' || typeof plan.bundleId !== 'string' || !uuid.test(plan.bundleId)) {
    throw new Error('Contextual requirements are invalid');
  }
  if (expectedBundle && (plan.bundleId !== expectedBundle.bundleId || plan.sequence !== expectedBundle.sequence)) throw new ConfigurationChangedError();
  const findings: ContextualFinding[] = [];
  if (plan.disclosureProcessing === true && !processedDisclosure(plan, call, phase, result)) return findings;
  const inputSha256 = createHash('sha256').update(encodeInput(call, phase, result)).digest('hex');
  const attributionSha256 = createHash('sha256').update(encodeAttribution(call)).digest('hex');
  const publicKey = createPublicKey(connection.executorPrivateKey).export({ format: 'jwk' });
  if (!publicKey.x) throw new Error('Application signing identity is unavailable');
  const keySha256 = createHash('sha256').update(Buffer.from(publicKey.x, 'base64url')).digest('hex');
  const seen = new Set<string>();
  for (const requirement of plan.requirements) {
    if (!jsonObject(requirement) || typeof requirement.railVersionId !== 'string' ||
      !uuid.test(requirement.railVersionId) || (Object.hasOwn(requirement, "checkId") &&
      (typeof requirement.checkId !== "string" || !uuid.test(requirement.checkId)))) {
      throw new Error('Contextual requirement is invalid');
    }
    const fallback = plan.formatVersion===2 && !Object.hasOwn(requirement,'assessment');
    const assessment = fallback ? {id:'',phase:requirement.phase,fields:requirement.fields} : requirement.assessment;
    if(!jsonObject(assessment))throw new Error('Contextual requirement is invalid');
    if (typeof assessment.id !== 'string' || (!fallback && !name.test(assessment.id)) || (fallback && assessment.phase!==phase) ||
      !['tool_call', 'tool_result'].includes(String(assessment.phase)) ||
      !Array.isArray(assessment.fields) || assessment.fields.length < 1 || assessment.fields.length > 4) {
      throw new Error('Contextual assessment is invalid');
    }
    const identity = `${requirement.railVersionId}:${requirement.checkId ?? ""}:${assessment.id}`;
    if (seen.has(identity)) throw new Error('Contextual assessment is duplicated');
    seen.add(identity);
    const selected: string[] = [];
    for (const field of assessment.fields) {
      if (!jsonObject(field) || !['arguments', 'result'].includes(String(field.root)) ||
        phase === 'tool_call' && field.root === 'result' || !Array.isArray(field.path) ||
        field.path.length < 1 || field.path.length > 8 ||
        field.path.some((part) => typeof part !== 'string' || !name.test(part) || forbidden.has(part))) {
        throw new Error('Contextual material selection is invalid');
      }
      let value: unknown = field.root === 'arguments' ? call.arguments : result;
      for (const part of field.path) {
        value = typeof part === 'string' && jsonObject(value) && Object.hasOwn(value, part) ? value[part] : undefined;
      }
      if (typeof value !== 'string' || !value.trim()) break;
      selected.push(value);
    }
    if (selected.length !== assessment.fields.length) continue;
    const materialBytes = Buffer.from(goJSON(selected));
    if (materialBytes.byteLength > 16_384) continue;
    const materialSha256 = createHash('sha256').update(materialBytes).digest('hex');
    const issuedAt = Math.floor(Date.now() / 1000), expiresAt = issuedAt + 30;
    const statement = fields([
      ['type', goJSON(fallback ? 'authrail.contextual.request.v2':'authrail.contextual.request.v1')], ['organisationId', goJSON(connection.organisationId)],
      ['deploymentId', goJSON(connection.deploymentId)], ['bundleId', goJSON(plan.bundleId)],
      ['railVersionId', goJSON(requirement.railVersionId)],
      ...(typeof requirement.checkId === 'string' ? [['checkId', goJSON(requirement.checkId)] as [string, string]] : []), ...(!fallback ? [['assessmentId',goJSON(assessment.id)] as [string,string]]:[]),
      ['operationVersionId', goJSON(call.operationVersionId)], ['requestId', goJSON(call.requestId)],
      ['phase', goJSON(phase)], ['inputSha256', goJSON(inputSha256)],
      ['attributionSha256', goJSON(attributionSha256)],
      ['materialSha256', goJSON(materialSha256)], ['keySha256', goJSON(keySha256)],
      ['issuedAt', goJSON(issuedAt)], ['expiresAt', goJSON(expiresAt)],
    ]);
    const body = { formatVersion: fallback ? 2:1, bundleId: plan.bundleId, railVersionId: requirement.railVersionId,
      ...(typeof requirement.checkId === "string" ? { checkId: requirement.checkId } : {}),
      ...(!fallback ? {assessmentId:assessment.id}:{}), operationVersionId: call.operationVersionId, requestId: call.requestId,
      phase, inputSha256, attributionSha256, material: materialBytes.toString('base64url'), keySha256,
      proof: { issuedAt, expiresAt, signature: sign(null, Buffer.from(statement), connection.executorPrivateKey).toString('base64url') } };
    try {
      const reading = await connection.fetch(new URL('/contextual-readings', connection.sidecarUrl), {
        method: 'POST', redirect: 'manual', headers: { ...headers, 'Content-Type': 'application/json' },
        body: JSON.stringify(body), signal: AbortSignal.timeout(12_000),
      });
      if (reading.status !== 200) continue;
      const finding = await boundedJSON(reading);
      if (!jsonObject(finding) || Object.keys(finding).length !== 4 ||
        typeof finding.payload !== 'string' || finding.payload.length > 4096 ||
        typeof finding.keyId !== 'string' || finding.algorithm !== 'ECDSA_SHA_256' ||
        typeof finding.signature !== 'string') continue;
      findings.push(finding as unknown as ContextualFinding);
    } catch { /* The evaluator receives a missing finding, never an invented answer. */ }
  }
  return findings;
}

/** Processing evidence must cover the selected bundle and actual processed fields before disclosure. */
function processedDisclosure(plan: Record<string, unknown>, call: ObservedCall, phase: Phase, result: unknown): boolean {
  if (!Array.isArray(plan.disclosureRequirements) || !plan.disclosureRequirements.length ||
    plan.disclosureRequirements.length > 128) return false;
  return plan.disclosureRequirements.every((requirement: unknown) => {
    if (!jsonObject(requirement) || !jsonObject(requirement.target) ||
      !['arguments', 'result'].includes(String(requirement.target.root)) ||
      !Array.isArray(requirement.target.path) || !requirement.target.path.length || requirement.target.path.length > 8 ||
      requirement.target.path.some((part) => typeof part !== 'string' || !name.test(part) || forbidden.has(part))) return false;
    const target = requirement.target;
    const processingPhase = target.root === 'arguments' ? 'tool_call' : 'tool_result';
    if (phase === 'tool_call' && processingPhase === 'tool_result') return false;
    let value: unknown = target.root === 'arguments' ? call.arguments : result;
    for (const part of target.path as string[]) value = jsonObject(value) && Object.hasOwn(value, part) ? value[part] : undefined;
    if (typeof value !== 'string') return false;
    const output = createHash('sha256').update(goJSON(value)).digest('hex');
    const proofs = call.guardEvidence?.filter((proof) => proof.bundleId === plan.bundleId && proof.phase === processingPhase &&
      proof.handlerId === requirement.handlerId && proof.handlerVersion === requirement.handlerVersion &&
      proof.kind === requirement.kind && proof.target.root === target.root &&
      JSON.stringify(proof.target.path) === JSON.stringify(target.path)) ?? [];
    return proofs.length === 1 && proofs[0]?.outputSha256 === output;
  });
}
