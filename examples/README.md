# TrustGate Examples

Runnable examples for common TrustGate use cases.

## Prerequisites

All examples assume TrustGate is running locally:

```bash
# From the repo root
make up
```

This starts the Admin (`:8080`), Proxy (`:8081`), MCP (`:8082`) and Agent (`:8084`) planes.

## Examples

| Example | Description |
|---------|-------------|
| [curl-first-request/](curl-first-request/) | Shell script: set up a gateway + consumer and make your first chat completion |
| [proxy-v1-smoke/](proxy-v1-smoke/) | Shell script: smoke-test models / embeddings / files / audio / images against a consumer you already created |
| [openai-sdk/](openai-sdk/) | Python: use the OpenAI SDK through TrustGate |
| [openai-sdk-typescript/](openai-sdk-typescript/) | TypeScript: use the OpenAI SDK through TrustGate |
| [go-client/](go-client/) | Go: use go-openai through TrustGate |
| [anthropic-sdk/](anthropic-sdk/) | Python: use the Anthropic SDK through TrustGate's `/v1/messages` |
| [mcp-cursor/](mcp-cursor/) | Configure Cursor IDE to use TrustGate's MCP plane |

## Environment Variables

Most examples read these environment variables:

| Variable | Description |
|----------|-------------|
| `ADMIN_TOKEN` | JWT for Admin API (see [Admin token](#admin-token)) |
| `OPENAI_API_KEY` | Your upstream OpenAI key (stored in the registry) |
| `ANTHROPIC_API_KEY` | Your upstream Anthropic key (stored in the registry) |
| `CONSUMER_API_KEY` | Consumer API key (created via Admin API) |

### Admin Token

The Admin API requires a JWT signed with `SERVER_SECRET_KEY`:

```bash
export SERVER_SECRET_KEY="$(grep ^SERVER_SECRET_KEY .env | cut -d= -f2-)"
export ADMIN_TOKEN=$(python3 - <<'PY'
import jwt, os, time
secret = os.environ["SERVER_SECRET_KEY"]
print(jwt.encode({"sub": "admin", "tenant_id": "demo-tenant", "iat": int(time.time()), "exp": int(time.time()) + 3600}, secret, algorithm="HS256"))
PY
)
```

Or use the helper script:

```bash
# From the repo root
export SERVER_SECRET_KEY="$(grep ^SERVER_SECRET_KEY .env | cut -d= -f2-)"
export ADMIN_TOKEN=$(TENANT_ID=demo-tenant ./scripts/generate_jwt_token.sh)
```

## Adding Examples

We welcome new examples! Good candidates:
- Language SDKs (Java, Ruby, .NET)
- Framework integrations (LangChain, LlamaIndex, CrewAI)
- Specific provider setups (Bedrock, Azure OpenAI, Vertex AI)

See [CONTRIBUTING.md](../CONTRIBUTING.md) for guidelines.
