# Frequently asked questions

Back to the [README](../README.md).

## What is an agent gateway?

An agent gateway sits between your agents and the models, tools, and other agents they call. It routes that traffic, enforces your policies before a call runs, and records every call.

## Which models and MCP servers does TrustGate support?

TrustGate connects to the major model providers and to any model that speaks the OpenAI API, self-hosted ones included. For tools, it connects to any MCP server over streamable HTTP.

## Does TrustGate support models other than text?

Yes. Besides text models, TrustGate handles speech-to-text, text-to-speech, image generation, embeddings, and reranking through the same gateway.

## Do I need to change my agents to use TrustGate?

No. Point your agents at the gateway and use a credential it issues.

## What happens when a provider fails or hits a rate limit?

When a provider errors, times out, or returns a rate-limit response, TrustGate can retry and send the request to the fallback models or providers you configure, in the order you set. Unhealthy providers are taken out of rotation and tried again later.

## Can I set a budget for each team and user?

Yes. Set a monthly budget for each team and user, and spend limits per application or key. TrustGate can block or downgrade requests to models above a price ceiling, and restrict which models are allowed. You can also choose which skills and plugins each team and user can use.

## How does TrustGate stop prompt injections and data leaks?

TrustGate enforces your content policies on every prompt and response, using the detection service you choose. It can mask sensitive data before it reaches the model, restrict which tools an agent may call, and block violations before the call runs.

## Does TrustGate support SSO and role-based access?

TrustGate signs callers in through your identity provider with OAuth 2.0 and OpenID Connect, and also supports API keys and mutual TLS. Policies can be scoped by user group.

## Can TrustGate be self-hosted?

Yes. TrustGate is open source and runs on your own infrastructure, including Kubernetes, your own cloud account, or your data center. The open-source version is free, and enterprise features are paid. We can also manage it for you, from a managed control plane with your data plane in your environment to a fully on-prem deployment that we operate.

## What is the difference between a gateway and a guardrail?

A guardrail inspects content and allows or blocks it inside one application. A gateway sits in front of all your agents and models, routes their traffic, and applies one policy across every app with one view of what happened.
