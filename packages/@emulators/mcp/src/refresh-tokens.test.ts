import { createHash } from "node:crypto";
import { describe, expect, it, vi } from "vitest";
import { Hono, Store, WebhookDispatcher, type TokenMap } from "@emulators/core";
import { mcpPlugin, seedFromConfig, type McpSeedConfig } from "./index.js";

const base = "https://emulator.example/mcp/run";
const redirectUri = "http://localhost:3000/callback";

function createApp(config: McpSeedConfig = {}, store = new Store()) {
  const app = new Hono();
  const tokens: TokenMap = new Map();
  mcpPlugin.register(app as never, store, new WebhookDispatcher(), base, tokens);
  if (!store.getData("mcp.oauthConfig")) {
    mcpPlugin.seed?.(store, base);
    seedFromConfig(store, base, config);
  }
  return { app, store };
}

function post(app: Hono, path: string, form: Record<string, string>) {
  return app.request(path, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams(form),
  });
}

async function register(app: Hono, authMethod = "none") {
  const response = await app.request("/register", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ redirect_uris: [redirectUri], token_endpoint_auth_method: authMethod }),
  });
  expect(response.status).toBe(201);
  return response.json() as Promise<{ client_id: string; client_secret?: string; grant_types: string[] }>;
}

async function authorize(app: Hono, clientId: string, scope: string, secret?: string) {
  const response = await post(app, "/authorize/approve", {
    client_id: clientId,
    redirect_uri: redirectUri,
    scope,
    resource: `${base}/mcp`,
    login: "admin",
  });
  expect(response.status).toBe(302);
  const code = new URL(response.headers.get("location")!).searchParams.get("code")!;
  const tokenResponse = await post(app, "/token", {
    grant_type: "authorization_code",
    client_id: clientId,
    code,
    redirect_uri: redirectUri,
    ...(secret ? { client_secret: secret } : {}),
  });
  expect(tokenResponse.status).toBe(200);
  return tokenResponse.json() as Promise<{ access_token: string; refresh_token?: string; scope: string }>;
}

async function assertIdentity(app: Hono, token: string) {
  const response = await app.request("/mcp", {
    method: "POST",
    headers: { authorization: `Bearer ${token}`, "content-type": "application/json" },
    body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "tools/call", params: { name: "get_me", arguments: {} } }),
  });
  expect(response.status).toBe(200);
  expect(await response.text()).toContain("admin");
}

describe("MCP refresh grants", () => {
  it.each([
    { enabled: false, scope: "read offline_access", issues: false },
    { enabled: true, scope: "read", issues: false },
    { enabled: true, scope: "", issues: false },
    { enabled: true, scope: "read offline_access", issues: true },
  ])("issues only when enabled=$enabled and scope=$scope", async ({ enabled, scope, issues }) => {
    const { app } = createApp({ oauth: { refreshTokens: enabled } });
    const metadata = (await (await app.request("/.well-known/oauth-authorization-server")).json()) as {
      grant_types_supported: string[];
    };
    expect(metadata.grant_types_supported.includes("refresh_token")).toBe(enabled);
    const client = await register(app);
    expect(client.grant_types.includes("refresh_token")).toBe(enabled);
    const token = await authorize(app, client.client_id, scope);
    expect(typeof token.refresh_token === "string").toBe(issues);
  });

  it("defaults to no refresh grants and rejects the grant when disabled", async () => {
    const { app } = createApp();
    const client = await register(app);
    expect(await authorize(app, client.client_id, "offline_access")).not.toHaveProperty("refresh_token");
    const response = await post(app, "/token", { grant_type: "refresh_token", client_id: client.client_id });
    expect(response.status).toBe(400);
    expect(await response.json()).toHaveProperty("error", "unsupported_grant_type");
  });

  it("rotates refresh grants, rejects replay, and preserves identity after snapshot restoration", async () => {
    const { app, store } = createApp({ oauth: { refreshTokens: true } });
    const client = await register(app);
    const token = await authorize(app, client.client_id, "read write offline_access");
    const restored = new Store();
    restored.restore(structuredClone(store.snapshot()));
    const next = createApp({}, restored).app;
    await assertIdentity(next, token.access_token);
    const form = { grant_type: "refresh_token", client_id: client.client_id, refresh_token: token.refresh_token! };
    const response = await post(next, "/token", form);
    expect(response.status).toBe(200);
    const refreshed = (await response.json()) as {
      refresh_token: string;
      access_token: string;
      scope: string;
      resource: string;
    };
    expect(refreshed.refresh_token).not.toBe(token.refresh_token);
    expect(refreshed.access_token).not.toBe(token.access_token);
    expect(refreshed.scope).toBe("read write offline_access");
    expect(refreshed.resource).toBe(`${base}/mcp`);
    await assertIdentity(next, refreshed.access_token);
    const replay = await post(next, "/token", form);
    expect(replay.status).toBe(400);
    expect(await replay.json()).toHaveProperty("error", "invalid_grant");
  });

  it("rejects foreign clients and resource/scope expansion without consuming the grant", async () => {
    const { app } = createApp({ oauth: { refreshTokens: true } });
    const client = await register(app);
    const other = await register(app);
    const token = await authorize(app, client.client_id, "read write offline_access");
    const form = { grant_type: "refresh_token", client_id: client.client_id, refresh_token: token.refresh_token! };
    for (const [override, error] of [
      [{ client_id: other.client_id }, "invalid_grant"],
      [{ refresh_token: "unknown" }, "invalid_grant"],
      [{ resource: "https://other.example" }, "invalid_target"],
      [{ scope: "read admin" }, "invalid_scope"],
    ] as const) {
      const response = await post(app, "/token", { ...form, ...override });
      expect(response.status).toBe(400);
      expect(await response.json()).toHaveProperty("error", error);
    }
    const response = await post(app, "/token", { ...form, resource: `${base}/mcp`, scope: "read" });
    expect(response.status).toBe(200);
    const narrowed = (await response.json()) as { scope: string; refresh_token: string };
    expect(narrowed.scope).toBe("read");
    const expansion = await post(app, "/token", { ...form, refresh_token: narrowed.refresh_token, scope: "write" });
    expect(expansion.status).toBe(400);
    expect(await expansion.json()).toHaveProperty("error", "invalid_scope");
  });

  it("requires confidential client authentication for refresh", async () => {
    const { app } = createApp({ oauth: { refreshTokens: true } });
    const client = await register(app, "client_secret_post");
    const token = await authorize(app, client.client_id, "offline_access", client.client_secret);
    const form = { grant_type: "refresh_token", client_id: client.client_id, refresh_token: token.refresh_token! };
    expect((await post(app, "/token", form)).status).toBe(401);
    expect((await post(app, "/token", { ...form, client_secret: client.client_secret! })).status).toBe(200);
  });
});

describe("MCP rendered consent forms", () => {
  it.each(["initial", "recovery"])(
    "submits the selected seeded identity and OAuth fields from the %s form",
    async (page) => {
      const login = "refresh-user";
      const { app } = createApp({ users: [{ login }], oauth: { refreshTokens: true } });
      const client = await register(app);
      const verifier = "rendered-consent-pkce-verifier-with-enough-entropy";
      const fields = {
        client_id: client.client_id,
        redirect_uri: redirectUri,
        state: "rendered-consent-state",
        scope: "read offline_access",
        resource: `${base}/mcp`,
        code_challenge: createHash("sha256").update(verifier).digest("base64url"),
        code_challenge_method: "S256",
      };
      const response =
        page === "initial"
          ? await app.request(`/authorize?${new URLSearchParams(fields)}`)
          : await post(app, "/authorize/approve", { ...fields, login: "unknown-user" });
      expect(response.status).toBe(page === "initial" ? 200 : 400);
      const html = await response.text();
      const forms = [...html.matchAll(/<form\b[^>]*>[\s\S]*?<\/form>/g)].map((match) => match[0]);
      const selected = forms.find((form) => form.includes(`<span class="user-login">${login}</span>`));
      expect(selected).toBeDefined();
      expect(selected).toContain(`method="post" action="${base}/authorize/approve"`);
      const submitted = Object.fromEntries(
        [...selected!.matchAll(/<input type="hidden" name="([^"]+)" value="([^"]*)"\/>/g)].map((match) => [
          match[1],
          match[2],
        ]),
      );
      expect(submitted).toEqual({ ...fields, login });
      // Submit only controls emitted by the HTML, as the browser does.
      const approved = await post(app, "/authorize/approve", submitted);
      expect(approved.status).toBe(302);
      const location = new URL(approved.headers.get("location")!);
      expect(location.searchParams.get("state")).toBe(fields.state);
      const token = await post(app, "/token", {
        grant_type: "authorization_code",
        client_id: client.client_id,
        redirect_uri: redirectUri,
        code: location.searchParams.get("code")!,
        code_verifier: verifier,
      });
      expect(token.status).toBe(200);
      const body = (await token.json()) as { refresh_token: string; scope: string };
      expect(body.refresh_token).toMatch(/^mcp_refresh_/);
      expect(body.scope).toBe(fields.scope);
    },
  );
});

describe("MCP access-token expiry", () => {
  it("expires short-lived grants across restoration and renews them with refresh", async () => {
    const now = vi.spyOn(Date, "now").mockReturnValue(1_000_000);
    try {
      const { app, store } = createApp({ oauth: { refreshTokens: true, accessTokenTtlSeconds: 2 } });
      const client = await register(app);
      const token = await authorize(app, client.client_id, "read offline_access");
      expect(token).toHaveProperty("expires_in", 2);
      await assertIdentity(app, token.access_token);
      const restored = new Store();
      restored.restore(structuredClone(store.snapshot()));
      const next = createApp({}, restored).app;
      now.mockReturnValue(1_002_000);
      const rejected = await next.request("/mcp", {
        method: "POST",
        headers: { authorization: `Bearer ${token.access_token}`, "content-type": "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: 1,
          method: "tools/call",
          params: { name: "get_me", arguments: {} },
        }),
      });
      expect(rejected.status).toBe(401);
      const response = await post(next, "/token", {
        grant_type: "refresh_token",
        client_id: client.client_id,
        refresh_token: token.refresh_token!,
      });
      expect(response.status).toBe(200);
      const refreshed = (await response.json()) as { access_token: string; expires_in: number };
      expect(refreshed.expires_in).toBe(2);
      await assertIdentity(next, refreshed.access_token);
    } finally {
      now.mockRestore();
    }
  });

  it.each([undefined, 0, -1, 1.5])(
    "keeps the legacy lifetime for invalid or absent configuration %s",
    async (accessTokenTtlSeconds) => {
      const { app } = createApp({ oauth: { accessTokenTtlSeconds } });
      const client = await register(app);
      expect(await authorize(app, client.client_id, "read")).toHaveProperty("expires_in", 3600);
    },
  );
});
