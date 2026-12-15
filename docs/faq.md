# Frequently asked questions

Back to the [README](../README.md).

**What is an agent gateway?** It sits between your agents and the models, tools and other agents they call, routes that traffic, enforces policies before a call runs, and records every call. A guardrail inspects content inside one application; a gateway sits in front of all agents and models and applies one policy across every app.

**Which models and MCP servers are supported?** The major model providers and any OpenAI-compatible model, self-hosted included, in text, speech, image, embeddings and reranking ([reference](reference.md#providers)); any MCP server over streamable HTTP.

**Do I need to change my agents?** No. Point them at the gateway and use a credential it issues.

**What happens when a provider fails or rate-limits?** TrustGate can retry and fall back to the models or providers you configure, in your order. Unhealthy providers leave rotation and are retried later.

**Can I set budgets?** Yes: monthly budgets per team and user, spend limits per application or key, blocking or downgrading models above a price ceiling, model allowlists, and per team or user skills and plugins ([policies](reference.md#policies)).

**How does it stop prompt injections and data leaks?** Content policies run on every prompt and response using the detection service you choose. TrustGate can mask sensitive data before the model, restrict the tools an agent may call, and block violations before the call runs.

**SSO and role-based access?** Callers sign in through your identity provider with OAuth 2.0 and OpenID Connect; API keys and mutual TLS are also supported. Policies can be scoped by user group.

**Can it be self-hosted?** Yes. It is open source and runs on Kubernetes, your cloud account or your data center. The open-source version is free; enterprise features are paid. We can also manage it, from a managed control plane with your data plane to a fully on-prem deployment we operate.
