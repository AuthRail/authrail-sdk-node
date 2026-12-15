import { readBoundedText } from './discovery.js';
import { jsonObject } from './observe/protocol.js';
import type { ObserveClientConfig } from './observe/types.js';

/** The local sidecar supplies identity; application signing material stays local. */
export type SidecarClientConfig = Omit<ObserveClientConfig, 'organisationId' | 'deploymentId'>;

export async function resolveSidecarConfig(config: SidecarClientConfig): Promise<ObserveClientConfig> {
  let url: URL;
  try { url = new URL(config.sidecarUrl); }
  catch { throw new Error('Sidecar connection configuration is invalid'); }
  if (!['http:', 'https:'].includes(url.protocol) ||
    !['127.0.0.1', '[::1]'].includes(url.hostname) || url.username || url.password ||
    url.pathname !== '/' || url.search || url.hash || /\s/.test(config.sidecarUrl) ||
    !/^[A-Za-z0-9._:-]{32,128}$/.test(config.adapterToken)) {
    throw new Error('Sidecar connection configuration is invalid');
  }
  const response = await (config.fetch ?? fetch)(new URL('/integration-operations', url), {
    method: 'GET', redirect: 'manual', signal: AbortSignal.timeout(5000),
    headers: { Authorization: `Bearer ${config.adapterToken}`, Accept: 'application/json' },
  });
  if (response.status !== 200) {
    await response.body?.cancel();
    throw new Error('Sidecar identity is unavailable; check its connection and selected Rails');
  }
  const value: unknown = JSON.parse(await readBoundedText(response, 512 * 1024));
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
  if (!jsonObject(value) || value.formatVersion !== 1 ||
    typeof value.organisationId !== 'string' || !uuid.test(value.organisationId) ||
    typeof value.deploymentId !== 'string' || !uuid.test(value.deploymentId) ||
    typeof value.bundleId !== 'string' || !uuid.test(value.bundleId) ||
    typeof value.sequence !== 'number' || !Number.isSafeInteger(value.sequence) || value.sequence < 1 ||
    !['observe', 'enforce'].includes(String(value.mode)) ||
    typeof value.expiresAt !== 'string' || !Number.isFinite(Date.parse(value.expiresAt)) ||
    Date.parse(value.expiresAt) <= Date.now()) {
    throw new Error('Sidecar identity response is invalid or expired');
  }
  return { ...config, organisationId: value.organisationId, deploymentId: value.deploymentId };
}
