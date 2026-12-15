export const expandedRedactors = [
  {
    "mask": 1,
    "handlerId": "authrail_redact_text_v3_1",
    "handlerVersion": "ed40b299a623ce1fd4410627d8c818acafde12c2f7fdd4af81cff8b192e3316c",
    "kind": "sanitize"
  },
  {
    "mask": 2,
    "handlerId": "authrail_redact_text_v3_2",
    "handlerVersion": "b97147c9055421b83c87c77860359d252aee5d41943d20aa23a956f1135312c5",
    "kind": "sanitize"
  },
  {
    "mask": 3,
    "handlerId": "authrail_redact_text_v3_3",
    "handlerVersion": "f24527c5aa338e4d9c03aa3a072575fb148524dcc41386df11c12102e09e0314",
    "kind": "sanitize"
  },
  {
    "mask": 4,
    "handlerId": "authrail_redact_text_v3_4",
    "handlerVersion": "08f3f3e05c2c325c48a025c7f46e2ba4b9a6fe9eb3607e6dc21ab85e27765704",
    "kind": "sanitize"
  },
  {
    "mask": 5,
    "handlerId": "authrail_redact_text_v3_5",
    "handlerVersion": "22bb6e64fbaebb9ef658a446f9c808cfe0a6f0badfb7022929e8cccd055a9b9c",
    "kind": "sanitize"
  },
  {
    "mask": 6,
    "handlerId": "authrail_redact_text_v3_6",
    "handlerVersion": "23164d76f736d4fc0288e19ce5b42b8fbb18ce93856aaffb66cb079644258738",
    "kind": "sanitize"
  },
  {
    "mask": 7,
    "handlerId": "authrail_redact_text_v3_7",
    "handlerVersion": "59fed272037e9f42bad7b5d44c774d5987499f07fde31067f51ad5bbd0edeeeb",
    "kind": "sanitize"
  }
] as const;
type Span = [number, number];
const tokensV3 = /gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|(?:AKIA|ASIA)[A-Z0-9]{16}|sk-(?:proj-|svcacct-|ant-api[0-9]{2}-)?[A-Za-z0-9_-]{20,200}|(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,200}|xox[baprs]-[A-Za-z0-9-]{20,200}|AIza[A-Za-z0-9_-]{35}|glpat-[A-Za-z0-9_-]{20,100}|npm_[A-Za-z0-9]{36}|pypi-[A-Za-z0-9_-]{16,200}|eyJ[A-Za-z0-9_-]{5,200}\.[A-Za-z0-9_-]{8,500}\.[A-Za-z0-9_-]{8,500}/g;
const emailsV3 = /[A-Za-z0-9!#$%&'*+\/=?^_`{|}~-][A-Za-z0-9.!#$%&'*+\/=?^_`{|}~-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+/g;
const cardsV3 = /[0-9](?:[0-9 \t\u00a0-]*[0-9])?/g;
/** Replace detected spans once, preserving all other text. Masks pin the selected categories. */
export function redactTargetedV3(text: string, mask: number): string {
  const spans: Span[] = [];
  if (mask & 1) {
    for (const label of [
      'PRIVATE KEY',
      'RSA PRIVATE KEY',
      'EC PRIVATE KEY',
      'OPENSSH PRIVATE KEY', 'ENCRYPTED PRIVATE KEY', 'DSA PRIVATE KEY',
    ]) {
      const opening = `-----BEGIN ${label}-----`,
        closing = `-----END ${label}-----`;
      let offset = 0;
      while (offset < text.length) {
        const start = text.indexOf(opening, offset);
        if (start < 0) break;
        const end = text.indexOf(closing, start + opening.length);
        offset = end < 0 ? text.length : end + closing.length;
        spans.push([start, offset]);
      }
    }
    for (const m of text.matchAll(tokensV3))
      if (
        !/[A-Za-z0-9_]/.test(text[m.index - 1] ?? '') &&
        !/[A-Za-z0-9_]/.test(text[m.index + m[0].length] ?? '')
      )
        spans.push([m.index, m.index + m[0].length]);
  }
  if (mask & 2)
    for (const m of text.matchAll(emailsV3)) {
      if (
        /[A-Za-z0-9.!#$%&'*+\/=?^_`{|}~@-]/.test(text[m.index - 1] ?? '') ||
        /[A-Za-z0-9_@-]/.test(text[m.index + m[0].length] ?? '')
      )
        continue;
      const [local, domain] = m[0].split('@') as [string, string];
      if (
        m[0].length <= 254 &&
        !local.includes('..') &&
        !local.endsWith('.') &&
        /^(?:[A-Za-z]{2,63}|xn--[A-Za-z0-9-]{2,59})$/.test(domain.split('.').at(-1)!)
      )
        spans.push([m.index, m.index + m[0].length]);
    }
  if (mask & 4)
    for (const m of text.matchAll(cardsV3)) {
      const digits = m[0].replace(/[ \t\u00a0-]/g, '');
      if (digits.length < 13 || digits.length > 19 || /^([0-9])\1+$/.test(digits)) continue;
      let sum = 0;
      for (let i = digits.length - 1, double = false; i >= 0; i--, double = !double) {
        let n = Number(digits[i]);
        if (double) {
          n *= 2;
          if (n > 9) n -= 9;
        }
        sum += n;
      }
      if (sum % 10 === 0) spans.push([m.index, m.index + m[0].length]);
    }
  spans.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const merged: Span[] = [];
  for (const span of spans) {
    const last = merged.at(-1);
    if (last && span[0] <= last[1]) last[1] = Math.max(last[1], span[1]);
    else merged.push([...span]);
  }
  let output = '',
    offset = 0;
  for (const [start, end] of merged) {
    output += text.slice(offset, start) + '[REDACTED]';
    offset = end;
  }
  return output + text.slice(offset);
}
