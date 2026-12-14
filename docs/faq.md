# Frequently asked questions

Back to the [README](../README.md).

## What is an agent gateway?

It sits between your agents and the models, tools and other agents they call, routes that traffic, enforces policies before a call runs, and records every call.

## Which models and MCP servers does TrustGate support?

The major model providers and any model that speaks the OpenAI API, self-hosted included; any MCP server over streamable HTTP.

## Does TrustGate support models other than text?

Yes: speech-to-text, text-to-speech, image generation, embeddings and reranking, through the same gateway.

## Do I need to change my agents to use TrustGate?

No. Point your agents at the gateway and use a credential it issues.

## What happens when a provider fails or hits a rate limit?

On errors, timeouts or rate limits, TrustGate can retry and fall back to the models or providers you configure, in your order. Unhealthy providers leave rotation and are retried later.

## Can I set a budget for each team and user?

Yes: monthly budgets per team and user, spend limits per application or key, blocking or downgrading models above a price ceiling, model allowlists, and per team or user skills and plugins.

## How does TrustGate stop prompt injections and data leaks?

Content policies run on every prompt and response, using the detection service you choose. TrustGate can mask sensitive data before the model, restrict tools an agent may call, and block violations before the call runs.

## Does TrustGate support SSO and role-based access?

TrustGate signs callers in through your identity provider with OAuth 2.0 and OpenID Connect, and also supports API keys and mutual TLS. Policies can be scoped by user group.

## Can TrustGate be self-hosted?

Yes. It is open source and runs on Kubernetes, your cloud account or your data center. The open-source version is free; enterprise features are paid. We can also manage it, from a managed control plane with your data plane to a fully on-prem deployment we operate.

## What is the difference between a gateway and a guardrail?

A guardrail inspects content inside one application. A gateway sits in front of all agents and models, routes traffic, and applies one policy across every app with one view of what happened.
