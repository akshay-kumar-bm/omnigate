import OAuthProvider from "@cloudflare/workers-oauth-provider";
import { createMcpHandler } from "agents/mcp/server";
import { GoogleHandler } from "./google-handler";
import { handleGateway } from "./gateway";
import { handleSlackInteraction } from "./slack-interactions";
import { handleSlackEvent } from "./slack-events";
import { handleLogo } from "./logo";
import { createServer, type Env } from "./server";

export type { Env } from "./server";
export { ApprovalStore } from "./approval-store";
export { MemoryStore } from "./memory-store";
export { Broker, RunSegment } from "./broker-rpc"; // RPC entrypoints: run_code sandboxes (Broker) and run segments (RunSegment)

let provider: OAuthProvider<Env> | undefined;
export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext) {
    // Gateway requests (/gw/... and aws CLI calls signed with a gateway key id) carry their own gateway token,
    // not an MCP OAuth token, so they are handled before the OAuth provider.
    const gw = await handleGateway(request, env);
    if (gw) return gw;
    // Slack button presses on approval cards: verified by Slack's request signature, not by an OAuth token.
    const slack = await handleSlackInteraction(request, env, ctx);
    if (slack) return slack;
    // Slack DM replies ("ok" / "no" to an approval DM): verified by Slack's request signature.
    const slackEvent = await handleSlackEvent(request, env, ctx);
    if (slackEvent) return slackEvent;
    // The logo and favicon are public.
    const logo = handleLogo(request);
    if (logo) return logo;
    // Built lazily because the RFC 9728 resource URL comes from config (PUBLIC_URL).
    provider ??= new OAuthProvider<Env>({
      apiRoute: "/mcp",
      apiHandler: { fetch: (req: Request, e: Env, c: ExecutionContext) => createMcpHandler(() => createServer(e, c))(req, e, c) } as any,
      defaultHandler: GoogleHandler as any,
      authorizeEndpoint: "/authorize",
      tokenEndpoint: "/token",
      clientRegistrationEndpoint: "/register",
      scopesSupported: ["mcp:read", "mcp:write"],
      requiredScopes: ["mcp:read"],
      resourceMetadata: { resource: `${env.PUBLIC_URL}/mcp`, authorization_servers: [env.PUBLIC_URL] },
    } as any);
    return provider.fetch(request, env, ctx);
  },
};
