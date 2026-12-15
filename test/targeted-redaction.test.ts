import {readFileSync} from 'node:fs';
import {strict as assert} from 'node:assert';
import {test} from 'node:test';
import {registeredHandlers} from '../src/enforce/guard.js';
import {targetedRedactors} from '../src/enforce/targeted-redaction.js';
test('pinned targeted redactors preserve surrounding text and unselected categories',async()=>{
 const cases=JSON.parse(readFileSync('test/fixtures/targeted-redaction-v2.json','utf8')) as Array<{text:string;mask:number;expected:string}>;
 const handlers=registeredHandlers(undefined);
 for (const item of cases){const metadata=targetedRedactors.find(value=>value.mask===item.mask && value.handlerId.startsWith("authrail_redact_text_v2_"))!;const handler=handlers.get(`${metadata.handlerId}:${metadata.handlerVersion}:sanitize`)!;assert.equal(await handler.process(item.text),item.expected);assert.throws(()=>registeredHandlers([handler]));}
});

test('expanded pinned targeted redactors preserve surrounding text and unselected categories',async()=>{
 const cases=JSON.parse(readFileSync('test/fixtures/expanded-redaction-v3.json','utf8')) as Array<{text:string;mask:number;expected:string}>;
 cases.push({text:'Before sk_test_'+ 'c'.repeat(24)+' after',mask:1,expected:'Before [REDACTED] after'});
 const handlers=registeredHandlers(undefined);
 for (const item of cases){const metadata=targetedRedactors.find(value=>value.mask===item.mask && value.handlerId.startsWith("authrail_redact_text_v3_"))!;const handler=handlers.get(`${metadata.handlerId}:${metadata.handlerVersion}:sanitize`)!;assert.equal(await handler.process(item.text),item.expected);assert.throws(()=>registeredHandlers([handler]));}
});
