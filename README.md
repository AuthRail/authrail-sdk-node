<p align="center">
  <img src="assets/authrail-logo.png" alt="AuthRail" width="120" />
</p>

# AuthRail Node SDK

AuthRail helps organisations understand, govern and control what their AI systems do.
Gain visibility into AI operations, define rules using organisational policies,
control which actions AI systems can take, and require human approval for sensitive
decisions.

The Node.js SDK checks the JavaScript or TypeScript functions your agent calls. In the [payment example](examples/enforce-payment.mjs), `EnforceClient` sends the request to the **sidecar**, a process running beside the application that evaluates its published rules (Rails). When the request is allowed, the SDK runs the async callback and checks its result before returning it to the agent.

Start in **Observe** to see how the rules apply while the function continues
running. Switch to **Enforce** when the function should wait for permission;
the SDK also checks its result before returning it to the agent. A decision
explains permission, while a completion report describes what the application
says it did. When an operation affects an external provider, check that provider’s
record to establish its effect independently.

[Documentation](https://docs.authrail.io) ·
[Sidecar](https://github.com/AuthRail/authrail-sidecar) ·
[Node.js SDK](https://github.com/AuthRail/authrail-sdk-node) ·
[Go SDK](https://github.com/AuthRail/authrail-sdk-go) ·
[Python SDK](https://github.com/AuthRail/authrail-sdk-python)

## Install

Install the package in the Node.js application that runs the protected function. Keep the application signing key on the server.

```sh
npm install @authrail/sdk-node
npm list @authrail/sdk-node
```

Choose the Sidecar release from the [SDK compatibility guide](https://docs.authrail.io/docs/compatibility).

For a local rule check, the SDK sends the function arguments and result to the sidecar over loopback. AuthRail receives a decision record with identifiers and digests. When the application reports an outcome, the sidecar forwards its signed receipt, which can include a provider reference. Review summaries can also disclose fields the application supplies. Enabling Contextual AI or invoking a hosted model sends content for that separate request.

## Protect your first function

1. Register the Action and its inputs and result in AuthRail. Select its Rails for your application deployment.
2. Start the sidecar beside your application and connect the SDK. With sidecar 0.3.0, Docker users can pull `authrail/authrail-sidecar:0.3.0` from Docker Hub. The [Compose guide](https://github.com/AuthRail/authrail-sidecar/blob/main/docker/README.md) covers credentials, storage and readiness.
3. [Observe a call](INTEGRATION.md#observe-your-first-action) to see the decision. [Use Enforce](INTEGRATION.md#protect-a-tool-with-enforce) when the function should run only after permission is granted.

[Payment callback](examples/enforce-payment.mjs) · [Integration guide for this SDK](INTEGRATION.md) · [SDK and sidecar versions](https://docs.authrail.io/docs/compatibility)

## Unified Rails compatibility

SDK 0.2.1 carries unified check identities for Guard processing and Contextual AI. Use Sidecar 0.4.2 for unified Rails. SDK 0.2.0 and Sidecar 0.4.1 remain a supported pairing for existing Rails.

## Local Git checks

Install Lefthook 2.2.4 and run `lefthook install` from this repository.
