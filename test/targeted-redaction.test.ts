import { readFileSync } from 'node:fs';
import { strict as assert } from 'node:assert';
import { test } from 'node:test';
import { registeredHandlers } from '../src/enforce/guard.js';
import { targetedRedactors } from '../src/enforce/targeted-redaction.js';

type RedactionCase = { text: string; mask: number; expected: string };

async function checkRedaction(version: 'v2' | 'v3', cases: RedactionCase[]) {
  const handlers = registeredHandlers(undefined);
  const checked = new Set<string>();
  for (const item of cases) {
    const id = `authrail_redact_text_${version}_${item.mask}`;
    const metadata = targetedRedactors.find(value => value.handlerId === id && value.mask === item.mask);
    assert.ok(metadata, `Missing metadata for ${id}`);
    const handler = handlers.get(`${id}:${metadata.handlerVersion}:sanitize`);
    assert.ok(handler, `Missing handler for ${id}`);
    assert.equal(await handler.process(item.text), item.expected);
    if (!checked.has(id)) {
      assert.throws(() => registeredHandlers([handler]));
      checked.add(id);
    }
  }
}

test('pinned targeted redactors preserve surrounding text and unselected categories', async () => {
  const cases: RedactionCase[] = JSON.parse(readFileSync('test/fixtures/targeted-redaction-v2.json', 'utf8'));
  await checkRedaction('v2', cases);
});

test('expanded pinned targeted redactors preserve surrounding text and unselected categories', async () => {
  const cases: RedactionCase[] = JSON.parse(readFileSync('test/fixtures/expanded-redaction-v3.json', 'utf8'));
  cases.push({ text: 'Before sk_test_' + 'c'.repeat(24) + ' after', mask: 1, expected: 'Before [REDACTED] after' });
  await checkRedaction('v3', cases);
});
