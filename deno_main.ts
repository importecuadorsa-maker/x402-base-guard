/**
 * Deno Deploy zero-config HTTPS entrypoint for x402 Base Guard (Paid MCP + x402 v2 API).
 */
import worker from "./worker.js";

Deno.serve((request: Request) => {
  const env = typeof Deno !== "undefined" && Deno.env ? Deno.env.toObject() : {};
  return worker.fetch(request, env);
});
