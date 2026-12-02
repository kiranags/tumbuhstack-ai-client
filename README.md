# tumbuhstack-ai-client

Open-source **Sign in with ChatGPT (token sharing)** client library, extracted from
[TumbuhStack](https://tumbuhstack.com) so that the OAuth + inference path runs in open code,
per OpenAI's OSS flow requirements.

Implements <https://developers.openai.com/siwc/token-sharing-open-source>:

- Dynamic agent registration (`client_id=dynamic_agent_client`, `ext_agent_host_id`, `agent_name_hint`)
- OIDC + PKCE (S256) against `https://auth.openai.com/api/accounts/authorize` and `.../oauth/token`
- Scopes `openid email profile resource.invoke chatgpt.tokens.use.direct offline_access`
- Loopback redirect URI (`http://127.0.0.1:1455/auth/callback`) with a **manual-entry fallback**:
  remote/headless hosts show the authorize URL, the user approves in their own browser, then pastes
  the final loopback URL back; the code is exchanged server-side with the same redirect URI string
  (pattern proven by openclaw/openclaw)
- ID-token validation (iss/aud/exp/nonce)
- Token refresh with rotating refresh tokens
- Responses API inference at `https://api.openai.com/v1/responses` with the mandatory
  `store:false` + `stream:true`, model discovery via `/v1/models`, `response.completed` terminal
  handling and `subscription_sharing_*` usage-limit errors

## Eligibility note

OpenAI documents this flow for open-source and locally hosted apps; paid or remotely hosted
deployments should also register via <https://openai.com/form/sign-in-with-chatgpt-interest/>.
This library keeps the client-side of the flow open-source; hosts remain responsible for their
own eligibility and for protecting stored tokens.

## Usage

```ts
import { startAuthorization, parseCallbackUrl, exchangeCode, chat, newHostId } from "tumbuhstack-ai-client";

const req = startAuthorization({ agentName: "TumbuhStack", hostId: newHostId() });
// send the user to req.url; they paste back the final loopback URL:
const cb = parseCallbackUrl(pastedUrl, req.state);
const tokens = await exchangeCode({
  code: cb.code,
  codeVerifier: req.codeVerifier,
  redirectUri: req.redirectUri,
  clientId: cb.clientId ?? req.clientIdFromRegistration,
  nonce: req.nonce,
});
const answer = await chat({ accessToken: tokens.accessToken, messages: [{ role: "user", content: "Hi" }] });
```

License: MIT.
