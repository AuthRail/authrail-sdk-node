import { expandedRedactors, redactTargetedV3 } from './expanded-redaction.js';
export const targetedRedactors = [
  ...expandedRedactors,
  {
    "mask": 1,
    "handlerId": "authrail_redact_text_v2_1",
    "handlerVersion": "a6059f5ea2a6e9bc618f2ee7b91238e0b975a11eaff8cdb7368071e4f1056674",
    "kind": "sanitize"
  },
  {
    "mask": 2,
    "handlerId": "authrail_redact_text_v2_2",
    "handlerVersion": "05dc6d6f033ad24578c9965dffaddc9e8a66454c9987f1a5dbae0ac14d3bbeb7",
    "kind": "sanitize"
  },
  {
    "mask": 3,
    "handlerId": "authrail_redact_text_v2_3",
    "handlerVersion": "2cbbbf7a02c54108dcf18a4f4e348f0c7ad602831b04a83ab1126a24aa5b1516",
    "kind": "sanitize"
  },
  {
    "mask": 4,
    "handlerId": "authrail_redact_text_v2_4",
    "handlerVersion": "9d655fd28609d8adc5db8b1db3cf2648d9cc00006fffaf728b60c7889bf01807",
    "kind": "sanitize"
  },
  {
    "mask": 5,
    "handlerId": "authrail_redact_text_v2_5",
    "handlerVersion": "6d237e9e396e9d9d871ca95a31873ca4640eac11cbbabcccdaeb6ec564c4f18c",
    "kind": "sanitize"
  },
  {
    "mask": 6,
    "handlerId": "authrail_redact_text_v2_6",
    "handlerVersion": "4974dc15a88bf86e0d24dcf6698c6efc1f73dbafc31ca2b3b01cace2213dd839",
    "kind": "sanitize"
  },
  {
    "mask": 7,
    "handlerId": "authrail_redact_text_v2_7",
    "handlerVersion": "48ddfd9dd679e92bd7e0ecc569e0680837d64b75373b89852fa5560da7aab403",
    "kind": "sanitize"
  }
] as const;

type Span = [number,number];
const tokensV2=/gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{82}|(?:AKIA|ASIA)[A-Z0-9]{16}/g;
const emailsV2=/[A-Za-z0-9][A-Za-z0-9._%+-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+/g;
const cardsV2=/[0-9](?:[0-9 -]*[0-9])?/g;
/** Replace detected spans once, preserving all other text. Masks pin the selected categories. */
export function redactTargetedV2(text:string,mask:number):string {
 const spans:Span[]=[];
 if (mask&1) {
  for (const label of ['PRIVATE KEY','RSA PRIVATE KEY','EC PRIVATE KEY','OPENSSH PRIVATE KEY']) {
   const opening=`-----BEGIN ${label}-----`, closing=`-----END ${label}-----`;
   let offset=0;
   while(offset<text.length) { const start=text.indexOf(opening,offset); if(start<0) break; const end=text.indexOf(closing,start+opening.length); offset=end<0?text.length:end+closing.length; spans.push([start,offset]); }
  }
  for(const m of text.matchAll(tokensV2)) if(!/[A-Za-z0-9_]/.test(text[m.index-1]??'')&&!/[A-Za-z0-9_]/.test(text[m.index+m[0].length]??'')) spans.push([m.index,m.index+m[0].length]);
 }
 if (mask&2) for(const m of text.matchAll(emailsV2)) {
  if (/[A-Za-z0-9._%+@-]/.test(text[m.index-1]??'')||/[A-Za-z0-9_@-]/.test(text[m.index+m[0].length]??'')) continue;
  const [local,domain]=m[0].split('@') as [string,string]; if(m[0].length<=254&&!local.includes('..')&&!local.endsWith('.')&&/^[A-Za-z]{2,63}$/.test(domain.split('.').at(-1)!)) spans.push([m.index,m.index+m[0].length]);
 }
 if (mask&4) for(const m of text.matchAll(cardsV2)) {
  const digits=m[0].replace(/[ -]/g,''); if(digits.length<13||digits.length>19||/^([0-9])\1+$/.test(digits)) continue;
  let sum=0;for(let i=digits.length-1,double=false;i>=0;i--,double=!double){let n=Number(digits[i]);if(double){n*=2;if(n>9)n-=9;}sum+=n;} if(sum%10===0)spans.push([m.index,m.index+m[0].length]);
 }
 spans.sort((a,b)=>a[0]-b[0]||a[1]-b[1]); const merged:Span[]=[];
 for(const span of spans){const last=merged.at(-1);if(last&&span[0]<=last[1])last[1]=Math.max(last[1],span[1]);else merged.push([...span]);}
 let output='',offset=0; for(const [start,end] of merged){output+=text.slice(offset,start)+'[REDACTED]';offset=end;}return output+text.slice(offset);
}

export function redactTargeted(text: string, item: {handlerId:string;mask:number}) { return item.handlerId.startsWith("authrail_redact_text_v3_") ? redactTargetedV3(text,item.mask) : redactTargetedV2(text,item.mask); }
