# Admin API walkthrough

Back to the [README](../README.md).

## Create a gateway, a provider and an application

These are the steps that [`first-request.sh`](../examples/curl-first-request/first-request.sh)
automates, run one at a time. They need `curl`, `jq` and Python with PyJWT
(`pip install pyjwt`), and `OPENAI_API_KEY` exported in your shell.

```bash
make up

ADMIN="http://localhost:8080"
PROXY="http://localhost:8081"
TOKEN="$ADMIN_TOKEN"   # from "Admin token" below

# 1. A gateway
GW=$(curl -sf -X POST "$ADMIN/v1/gateways" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"slug":"demo"}')
GW_ID=$(echo "$GW" | jq -r .id); GW_SLUG=$(echo "$GW" | jq -r .slug)

# 2. An upstream provider
REG=$(curl -sf -X POST "$ADMIN/v1/gateways/$GW_ID/registries" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"openai-primary","provider":"openai",
       "auth":{"type":"api_key","api_key":{"api_key":"'"$OPENAI_API_KEY"'"}}}')
REG_ID=$(echo "$REG" | jq -r .id)

# 3. An application (the consumers resource) that may use it
CON=$(curl -sf -X POST "$ADMIN/v1/gateways/$GW_ID/consumers" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"my-app","registries":[{"id":"'"$REG_ID"'"}]}')
CON_ID=$(echo "$CON" | jq -r .id); CON_SLUG=$(echo "$CON" | jq -r .slug)

# 4. An API key, attached to the application
AUTH=$(curl -sf -X POST "$ADMIN/v1/gateways/$GW_ID/auths" \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name":"my-app-key","type":"api_key"}')
AUTH_ID=$(echo "$AUTH" | jq -r .id); API_KEY=$(echo "$AUTH" | jq -r .api_key)
curl -sf -X POST "$ADMIN/v1/gateways/$GW_ID/consumers/$CON_ID/auths/$AUTH_ID" \
  -H "Authorization: Bearer $TOKEN"

# 5. A request through the proxy
curl -sf -X POST "$PROXY/$CON_SLUG/v1/chat/completions" \
  -H "X-AG-Gateway-Slug: $GW_SLUG" -H "X-AG-API-Key: $API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model":"gpt-4o-mini","messages":[{"role":"user","content":"Hello!"}]}'
```

The gateway can also be selected by host instead of the header:
`<gateway-slug>.<GATEWAY_BASE_DOMAIN>`.

## Admin token

The admin API takes a JWT (HS256) signed with `SERVER_SECRET_KEY`. A token with
a `tenant_id` claim manages that tenant's gateways. A `"platform_admin": true`
token works across tenants and must send `tenant_id` and `entitlements` when it
creates a gateway.

```bash
export SERVER_SECRET_KEY="$(grep ^SERVER_SECRET_KEY .env | cut -d= -f2-)"
export ADMIN_TOKEN=$(python3 - <<'PY'
import jwt, os, time
secret = os.environ["SERVER_SECRET_KEY"]
print(jwt.encode({"sub": "admin", "tenant_id": "demo-tenant", "iat": int(time.time()), "exp": int(time.time()) + 3600}, secret, algorithm="HS256"))
PY
)
```

The full reference is the [Admin API documentation](https://docs.neuraltrust.ai/trustgate/api)
and the generated spec in [`openapi.json`](openapi.json).
