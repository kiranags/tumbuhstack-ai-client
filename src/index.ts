/**
 * tumbuhstack-ai-client — open-source Sign in with ChatGPT (token sharing) client.
 *
 * Implements the OpenAI SIWC OSS flow (https://developers.openai.com/siwc/token-sharing-open-source):
 * dynamic agent registration (client_id=dynamic_agent_client), PKCE S256, loopback redirect URI
 * with a manual-entry fallback for headless/remote hosts, token refresh, and Responses API
 * inference (store:false, stream:true) billed to the signed-in user's ChatGPT plan.
 *
 * Reference implementations studied: openclaw/openclaw (extensions/openai/token-sharing.ts).
 */

export const ISSUER = "https://auth.openai.com";
export const AUTHORIZE_URL = `${ISSUER}/api/accounts/authorize`;
export const TOKEN_URL = `${ISSUER}/api/accounts/oauth/token`;
export const JWKS_URL = `${ISSUER}/.well-known/jwks.json`;
export const RESPONSES_URL = "https://api.openai.com/v1/responses";
export const MODELS_URL = "https://api.openai.com/v1/models";
export const DYNAMIC_CLIENT_ID = "dynamic_agent_client";
export const RESOURCE = "https://api.openai.com/v1";
export const SCOPES = "openid email profile resource.invoke chatgpt.tokens.use.direct offline_access";
/** Docs require an HTTP loopback callback on 127.0.0.1; the port may vary per attempt. */
export const DEFAULT_REDIRECT_URI = "http://127.0.0.1:1455/auth/callback";

export interface AuthorizationRequest {
  url: string;
  state: string;
  nonce: string;
  codeVerifier: string;
  redirectUri: string;
  hostId: string;
  agentName: string;
}

export interface Tokens {
  accessToken: string;
  refreshToken: string | null;
  idToken: string | null;
  expiresAt: number;
  scopes: string[];
  clientId: string;
  accountId: string | null;
  email: string | null;
}

export interface ChatMessage {
  role: "system" | "user" | "assistant";
  content: string;
}

function b64url(buf: ArrayBuffer | Uint8Array): string {
  const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function randomToken(bytes = 32): string {
  const c = globalThis.crypto;
  return b64url(c.getRandomValues(new Uint8Array(bytes)));
}

export async function pkceChallenge(verifier: string): Promise<string> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", new TextEncoder().encode(verifier));
  return b64url(digest);
}

/** Persisted per-host identifier required by the SIWC OSS flow (urn:uuid form). */
export function newHostId(): string {
  return `urn:uuid:${globalThis.crypto.randomUUID()}`;
}

export async function startAuthorization(opts: { agentName: string; hostId: string; redirectUri?: string }): Promise<AuthorizationRequest> {
  const state = randomToken(16);
  const nonce = randomToken(16);
  const codeVerifier = randomToken(48);
  const redirectUri = opts.redirectUri ?? DEFAULT_REDIRECT_URI;
  const url = new URL(AUTHORIZE_URL);
  url.searchParams.set("response_type", "code");
  url.searchParams.set("client_id", DYNAMIC_CLIENT_ID);
  url.searchParams.set("redirect_uri", redirectUri);
  url.searchParams.set("scope", SCOPES);
  url.searchParams.set("state", state);
  url.searchParams.set("nonce", nonce);
  url.searchParams.set("code_challenge", await pkceChallenge(codeVerifier));
  url.searchParams.set("code_challenge_method", "S256");
  url.searchParams.set("ext_agent_host_id", opts.hostId);
  url.searchParams.set("agent_name_hint", opts.agentName);
  return { url: url.toString(), state, nonce, codeVerifier, redirectUri, hostId: opts.hostId, agentName: opts.agentName };
}

export interface ParsedCallback {
  code: string;
  state: string;
  /** Issued client id returned by the dynamic registration (replaces dynamic_agent_client). */
  clientId: string | null;
}

/** Parses the loopback URL the user pastes back after approving in their browser. */
export function parseCallbackUrl(pasted: string, expectedState: string): ParsedCallback {
  const u = new URL(pasted.trim());
  if (!/^https?:$/.test(u.protocol)) throw new Error("Pasted value is not a URL.");
  const state = u.searchParams.get("state");
  const code = u.searchParams.get("code");
  if (!state || state !== expectedState) throw new Error("State mismatch — restart the connection and paste the matching URL.");
  if (!code) throw new Error("No authorization code in the pasted URL.");
  return { code, state, clientId: u.searchParams.get("client_id") };
}

async function postToken(form: URLSearchParams): Promise<Record<string, unknown>> {
  const res = await fetch(TOKEN_URL, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: form,
  });
  const json = (await res.json()) as Record<string, unknown>;
  if (!res.ok) throw new Error(`Token endpoint error: ${json.error ?? res.status} ${json.error_description ?? ""}`);
  return json;
}

function decodeIdToken(idToken: string): { payload: Record<string, unknown> } {
  const [, payload] = idToken.split(".");
  const json = JSON.parse(Buffer.from(payload.replace(/-/g, "+").replace(/_/g, "/"), "base64").toString("utf8"));
  return { payload: json };
}

/** Validates iss/aud/exp/nonce. Signature verification against JWKS is the caller's policy decision. */
export function validateIdToken(idToken: string, opts: { nonce: string; clientId: string }): Record<string, unknown> {
  const { payload } = decodeIdToken(idToken);
  if (payload.iss !== ISSUER) throw new Error("ID token issuer mismatch.");
  if (payload.aud !== opts.clientId && payload.aud !== DYNAMIC_CLIENT_ID) throw new Error("ID token audience mismatch.");
  if (typeof payload.exp === "number" && payload.exp * 1000 < Date.now()) throw new Error("ID token expired.");
  if (payload.nonce !== opts.nonce) throw new Error("ID token nonce mismatch.");
  return payload;
}

export async function exchangeCode(opts: {
  code: string;
  codeVerifier: string;
  redirectUri: string;
  clientId: string;
  nonce: string;
}): Promise<Tokens> {
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code: opts.code,
    redirect_uri: opts.redirectUri,
    client_id: opts.clientId,
    code_verifier: opts.codeVerifier,
  });
  const json = await postToken(form);
  const accessToken = String(json.access_token);
  const idToken = json.id_token ? String(json.id_token) : null;
  let accountId: string | null = null;
  let email: string | null = null;
  if (idToken) {
    const claims = validateIdToken(idToken, { nonce: opts.nonce, clientId: opts.clientId });
    accountId = typeof claims.sub === "string" ? claims.sub : null;
    email = typeof claims.email === "string" ? claims.email : null;
  }
  const scopes = String(json.scope ?? "").split(/\s+/).filter(Boolean);
  if (!scopes.includes("chatgpt.tokens.use.direct")) {
    throw new Error("ChatGPT plan usage scope was not granted; the account may not be eligible (Plus/Pro).");
  }
  return {
    accessToken,
    refreshToken: json.refresh_token ? String(json.refresh_token) : null,
    idToken,
    expiresAt: Date.now() + Number(json.expires_in ?? 3600) * 1000,
    scopes,
    clientId: opts.clientId,
    accountId,
    email,
  };
}

export async function refreshTokens(opts: { refreshToken: string; clientId: string }): Promise<Tokens> {
  const form = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: opts.refreshToken,
    client_id: opts.clientId,
  });
  const json = await postToken(form);
  return {
    accessToken: String(json.access_token),
    refreshToken: json.refresh_token ? String(json.refresh_token) : opts.refreshToken,
    idToken: json.id_token ? String(json.id_token) : null,
    expiresAt: Date.now() + Number(json.expires_in ?? 3600) * 1000,
    scopes: String(json.scope ?? "").split(/\s+/).filter(Boolean),
    clientId: opts.clientId,
    accountId: null,
    email: null,
  };
}

export async function listModels(accessToken: string): Promise<string[]> {
  const res = await fetch(MODELS_URL, { headers: { authorization: `Bearer ${accessToken}` } });
  if (!res.ok) return [];
  const json = (await res.json()) as { data?: { id?: string; slug?: string; visibility?: string }[] };
  return (json.data ?? [])
    .filter((m) => m.visibility === "list")
    .map((m) => m.slug ?? m.id ?? "")
    .filter(Boolean);
}

export class UsageLimitError extends Error {
  code: string;
  constructor(code: string) {
    super(`ChatGPT plan usage limit: ${code}`);
    this.code = code;
  }
}

/** Streams a Responses API call billed to the signed-in ChatGPT plan; returns the full text. */
export async function chat(opts: {
  accessToken: string;
  messages: ChatMessage[];
  model?: string;
  maxOutputTokens?: number;
}): Promise<string> {
  const models = opts.model ? [opts.model] : await listModels(opts.accessToken);
  const model = opts.model ?? models.find((m) => /gpt-.*-sol/.test(m)) ?? models[0];
  if (!model) throw new Error("No model available to the signed-in ChatGPT account.");
  const res = await fetch(RESPONSES_URL, {
    method: "POST",
    headers: { authorization: `Bearer ${opts.accessToken}`, "content-type": "application/json" },
    body: JSON.stringify({
      model,
      input: opts.messages.map((m) => ({ role: m.role, content: m.content })),
      store: false,
      stream: true,
      ...(opts.maxOutputTokens ? { max_output_tokens: opts.maxOutputTokens } : {}),
    }),
  });
  if (!res.ok || !res.body) {
    const text = await res.text().catch(() => "");
    throw new Error(`Responses API error ${res.status}: ${text.slice(0, 200)}`);
  }
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  let buffer = "";
  let out = "";
  let completed = false;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += decoder.decode(value, { stream: true });
    const lines = buffer.split("\n");
    buffer = lines.pop() ?? "";
    for (const line of lines) {
      if (!line.startsWith("data:")) continue;
      const payload = line.slice(5).trim();
      if (!payload || payload === "[DONE]") continue;
      let ev: { type?: string; delta?: string; code?: string; error?: { code?: string } };
      try {
        ev = JSON.parse(payload);
      } catch {
        continue;
      }
      if (ev.type === "response.output_text.delta" && typeof ev.delta === "string") out += ev.delta;
      if (ev.type === "response.completed") completed = true;
      if (ev.type === "response.failed" || ev.type === "response.incomplete" || ev.type === "error") {
        const code = ev.code ?? ev.error?.code ?? "unknown";
        if (code.includes("subscription_sharing")) throw new UsageLimitError(code);
        throw new Error(`Responses stream failed: ${code}`);
      }
    }
  }
  if (!completed) throw new Error("Responses stream ended without response.completed.");
  return out.trim();
}
