# Architecture

The Node SDK connects a protected application to a customer-side AuthRail
sidecar. It is an adapter, not a policy engine or an AuthRail-hosted decision
endpoint.

## Boundaries

- The application authenticates the caller, resolves the target, owns provider
  credentials, and executes the business function.
- The SDK freezes and bounds application context, signs its input digest and
  identity claims with the application's Ed25519 key, and sends call/result
  checks to the loopback sidecar. It holds no AuthRail deployment credential.
- The sidecar verifies the application proof, evaluates the active signed Rails,
  and reports bounded decision metadata to AuthRail. Its durable queue handles
  interrupted report delivery.
- AuthRail retains accepted Actions, decision certificates, Activity Records,
  and customer logs. A sidecar response distinguishes retained, queued, and
  unavailable reporting.

The SDK does not independently establish that an application claim is true or
that every action passed through the hook. Observe never blocks the function.
Enforce requires a covered, centrally retained allow and a fresh authenticated
`started` receipt before invoking the callback. Optional per-call execution
checkpoints let the application durably save a frozen recovery identity before
the start request. A failed save prevents start; missing, invalid or replayed
start acknowledgements withhold the callback and preserve unknown ownership.
These options are private application callbacks, never protocol fields or a
storage implementation supplied by the SDK. The callback receives a stable
provider idempotency reference derived from the Action. The SDK reports
completion or uncertainty separately from the result check; a failed result
check cannot undo an effect. Missing or invalid checks never become allow
decisions. Unknown outcomes require an executor-owned provider lookup and a
signed reconciliation report; the SDK never retries the effect itself.
After an authenticated no-effect reconciliation, a caller may invoke Enforce
again with the same action key and business arguments. The new signed call ID
is its attempt ID; current Rails and any required approval are checked anew.

Configured Guard processing remains at the protected application boundary.
The SDK reads exact requirements from the authenticated sidecar, resolves a
registered handler by ID, version digest, and kind, and changes only copied
reviewed string targets. The signed final evaluation binds processing evidence
and the exact bundle; a stale plan, missing handler, or processing failure cannot
authorize execution or result exposure. Call evidence stays in persisted approval
continuations and result checks. Observe never transforms content. Isolation
requires a separate supported protected boundary and is not supplied by this
SDK's string handlers.

## Contextual fallback preparation

Before disclosing selected text for Policy Contextual AI, the adapter sends the
normal signed evaluation envelope to local `POST /contextual-requirements`. The
sidecar checks deterministic rules first and returns a v2 plan only for eligible
indeterminate Policy Rails. Known decisions and missing ordinary data do not
become model requests. The plan supplies exact fields without private business
instructions. The sidecar owns the decision; the SDK does not infer eligibility.

The adapter selects only reviewed text fields and preserves Guard disclosure
checks, material bounds, deadlines and bundle fences. A v2 reading proof binds the
exact request, Action version, phase, input, caller, selected material and executor
key. The returned signed outcome is opaque to the adapter and reaches the final
evaluator without any assessment ID or locally invented answer. Trusted AI
uncertainty requires approval; a missing or invalid finding cannot allow execution.
Managed Data refresh still rebinds findings when the canonical input changes.

Published v1 typed-assessment Rails remain readable through the legacy contract.
The separate application-owned Data extraction helpers retain their existing
reviewed question and provenance model.

## Connection identity

Async client factories obtain organisation/deployment IDs from the local sidecar's
adapter-authenticated `GET /integration-operations` response. The response must
identify a current unexpired signed configuration; the SDK binds those IDs into
subsequent application proofs. The URL is restricted to loopback, redirects are
disabled, and the response and request duration are bounded. The sidecar retains
its deployment credential; the application retains its private key. Existing
constructors support explicit IDs without an additional discovery request.

## Code layout

- `src/index.ts` is the public package entry point.
- `src/observe/client.ts` owns client configuration, the protected-function
  wrapper, request signing, HTTP exchange, and advisory failure behavior.
- `src/enforce/client.ts` owns the fail-closed protected callback boundary.
- `src/enforce/guard.ts` validates processing requirements and applies exact
  application-owned string handlers before final evaluation.
- `src/observe/protocol.ts` owns bounded JSON encoding and the exact signed
  protocol representation shared with the sidecar.
- `src/observe/types.ts` owns the public Observe types.
- `test/observe.test.ts` checks signatures, phase ordering, failure behavior,
  and loopback HTTP. The server's isolated connected verifier separately
  exercises Node and Go against one real sidecar and retained deployment.

Protocol changes must stay language-neutral and preserve compatibility with
the sidecar and server. Types alone do not establish wire compatibility.

## Fresh preparation and durable waiting

The customer application retains an exact checked call, private original arguments
and a separate execution recovery identity. A denial-only `expectedBundle`
selection is sent to the local sidecar. Only its typed pre-retention configuration
conflict permits one fresh preparation from original input. It never permits
repeating execution start or the business callback. Result preparation may retry
under the same restriction after an effect, with exact executed-input comparison
before refreshed contextual disclosure.

Approval status separates durable state from freshness. Explicit refresh keeps
business identity, replaces applicable automatic facts, uses a new attempt and
retains a new exact review. Older votes and expired permits do not grant that
new request. Standard claim/recovery remains bound to the original checked input.
The matching sidecar source contract is required; released version compatibility
is documented separately in the README.

When managed Data and Contextual AI are both active, preparation refreshes only
current registered Data sources once after interpretation. A changed canonical
input requires newly issued contextual findings for the same identity, selected
material and pinned bundle. Caller-owned facts remain caller-owned. Evaluation,
approval continuation and execution receipts bind the final detached snapshot;
this refresh never repeats the business callback.

## Managed session ownership

Session admission, retirement and explicit legacy migration use the existing
adapter-authenticated local listener. The sidecar owns monotonic generations,
active hook sequences and atomic private-journal checkpoints. The SDK includes
generation and sequence in the canonical input digest and reuses the frozen
snapshot for the result. Completed reads compact into verified ordered history
and the latest completed result replay fingerprint; older compacted sequences
cannot become fresh calls. Applications coordinate concurrent preparation using
the sidecar's durable next sequence.

Retirement frees one exact active generation without acknowledging reports,
resolving an uncertain effect or retrying a business callback. Explicit legacy
migration disables the unversioned protocol before freeing its histories; it is
never an automatic admission side effect. The journal belongs to one sidecar
instance. Existing central Action/attempt and evidence owners retain recovery;
these methods do not supply shared storage between replicas.

Direct customer fact-reader and extraction helpers bound the caller’s wait by the reviewed timeout and discard late values/errors. Cancellation is delivered to the callback, but the application still owns its requests, handles and cleanup. JavaScript that blocks the event loop cannot be forcibly interrupted; isolate blocking callbacks when needed. Automatic Data deadlines remain a separate outer boundary. No callback failure or uncertain value retries a business write.

### Targeted Guard redaction

Version-pinned v2 processors replace detected sensitive spans and preserve
surrounding text. Selected credential, email and payment-card categories can
share one exact-target processor. A recognised unterminated private-key block is
removed through the end of the selected text. Reserved identities cannot be
replaced by caller handlers. Existing v1 whole-field processors retain their
original semantics. The sidecar's exact operation/phase plan still owns which
content may change and what evidence is required.
