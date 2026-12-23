import assert from "node:assert/strict";
import {
  BASE_NETWORK,
  BASE_USDC,
  PAY_TO,
  analyzeBytecodeAndMeta,
  decodeCalldataPayload,
  filterBaseBluechipPools,
  handleRequest,
} from "./worker.js";

function encodeAbiString(str) {
  const bytes = new TextEncoder().encode(str);
  const offset = "0000000000000000000000000000000000000000000000000000000000000020";
  const len = bytes.length.toString(16).padStart(64, "0");
  let hex = "";
  for (const b of bytes) hex += b.toString(16).padStart(2, "0");
  hex = hex.padEnd(Math.ceil(hex.length / 64) * 64, "0");
  return "0x" + offset + len + hex;
}

async function runTests() {
  // 1. Discovery & health endpoints
  const rHealth = await handleRequest(new Request("https://guard.example/health"));
  assert.equal(rHealth.status, 200);
  const hJson = await rHealth.json();
  assert.equal(hJson.service, "x402-base-guard");
  assert.equal(hJson.network, BASE_NETWORK);
  assert.equal(hJson.payTo, PAY_TO);

  // 2. Unpaid x402 REST returns 402 + PAYMENT-REQUIRED + canonical resource + Bazaar schema
  const r402 = await handleRequest(new Request(`https://guard.example/v1/base/token-audit?address=${BASE_USDC}`));
  assert.equal(r402.status, 402);
  assert.ok(r402.headers.get("PAYMENT-REQUIRED"));
  const body402 = await r402.json();
  assert.equal(body402.x402Version, 2);
  assert.equal(body402.resource.url, "https://guard.example/v1/base/token-audit");
  assert.equal(body402.accepts[0].payTo, PAY_TO);
  assert.ok(body402.extensions.bazaar.info.description.includes("Use this when"));
  assert.ok(body402.extensions.bazaar.info.input.queryParams.address);
  assert.equal(body402.extensions.bazaar.schema.properties.input.properties.type.const, "http");

  // 3. Calldata decoder flags unlimited approval to unverified spender
  const drainCalldata =
    "0x095ea7b3" +
    "0000000000000000000000001111111111111111111111111111111111111111" +
    "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
  const decDrain = decodeCalldataPayload(drainCalldata, BASE_USDC);
  assert.equal(decDrain.risk_level, "HIGH_UNLIMITED_APPROVAL");
  assert.ok(decDrain.flags.includes("UNLIMITED_TOKEN_APPROVAL"));
  assert.ok(decDrain.flags.includes("UNVERIFIED_SPENDER_ADDRESS"));

  // 4. Calldata decoder treats 0-amount revoke as LOW risk
  const revokeCalldata =
    "0x095ea7b3" +
    "0000000000000000000000001111111111111111111111111111111111111111" +
    "0000000000000000000000000000000000000000000000000000000000000000";
  const decRevoke = decodeCalldataPayload(revokeCalldata, BASE_USDC);
  assert.equal(decRevoke.risk_level, "LOW");
  assert.ok(decRevoke.flags.includes("APPROVAL_REVOKE_ZERO"));

  // 5. Bytecode & metadata analyzer detects mint/blacklist/setFee + EIP-1967 proxy
  const risky = analyzeBytecodeAndMeta({
    address: "0x1234567890abcdef1234567890abcdef12345678",
    codeHex: "0x6080604052" + "6340c10f19" + "6344337ea1" + "6369fe0e2d" + "00".repeat(200),
    implSlotHex: "0x0000000000000000000000009999999999999999999999999999999999999999",
    nameHex: encodeAbiString("ShadyCoin"),
    symbolHex: encodeAbiString("SHADY"),
    decimalsHex: "0x0000000000000000000000000000000000000000000000000000000000000012",
    supplyHex: "0x0000000000000000000000000000000000000000000000000de0b6b3a7640000",
    ownerHex: "0x000000000000000000000000aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
  });
  assert.equal(risky.verdict, "HIGH_RISK_CONTRACT");
  assert.equal(risky.token.symbol, "SHADY");
  assert.equal(risky.token.decimals, 18);
  assert.ok(risky.flags.includes("MINT_FUNCTION_PRESENT"));
  assert.ok(risky.flags.includes("BLACKLIST_FUNCTION_PRESENT"));

  // 6. DeFiLlama organic USDC yield filter separates organic vs reward-heavy pools
  const yields = filterBaseBluechipPools([
    { chain: "Base", stablecoin: true, symbol: "USDC", project: "morpho", pool: "p1", tvlUsd: 260_000_000, ilRisk: "no", apyBase: 4.8, apyReward: 0.0, apy: 4.8 },
    { chain: "Base", stablecoin: true, symbol: "USDC", project: "farm", pool: "p2", tvlUsd: 10_000_000, ilRisk: "no", apyBase: 1.1, apyReward: 18.0, apy: 19.1 },
    { chain: "Ethereum", stablecoin: true, symbol: "USDC", project: "aave", pool: "p3", tvlUsd: 500_000_000, ilRisk: "no", apyBase: 6.0, apyReward: 0, apy: 6.0 },
  ]);
  assert.equal(yields.count, 2);
  assert.equal(yields.pools[0].project, "morpho");
  assert.equal(yields.pools[1].subsidy_heavy, true);

  // 7. MCP JSON-RPC initialize & tools/list are free; paid tools/call enforces x402 402
  const rInit = await handleRequest(
    new Request("https://guard.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: {} }),
    })
  );
  assert.equal(rInit.status, 200);
  const initJson = await rInit.json();
  assert.equal(initJson.result.serverInfo.name, "x402-base-guard");

  const rList = await handleRequest(
    new Request("https://guard.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "tools/list" }),
    })
  );
  const listJson = await rList.json();
  assert.equal(listJson.result.tools.length, 4);

  const rPaidUnpaid = await handleRequest(
    new Request("https://guard.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/call", params: { name: "decode_base_calldata", arguments: { data: drainCalldata } } }),
    })
  );
  assert.equal(rPaidUnpaid.status, 402);

  // 8. Paid MCP tools/call with mocked facilitator settlement succeeds with PAYMENT-RESPONSE and forwards serverExtensions.bazaar
  let seenSettleBody = null;
  const mockFetch = async (url, init) => {
    if (String(url).endsWith("/verify")) return new Response(JSON.stringify({ isValid: true }), { status: 200 });
    if (String(url).endsWith("/settle")) {
      seenSettleBody = JSON.parse(init.body);
      return new Response(JSON.stringify({ success: true, transaction: "0xmocktx" }), { status: 200 });
    }
    throw new Error(`Unexpected fetch: ${url}`);
  };
  const rPaidOk = await handleRequest(
    new Request("https://guard.example/mcp", {
      method: "POST",
      headers: { "Content-Type": "application/json", "PAYMENT-SIGNATURE": btoa(JSON.stringify({ sig: "mock" })) },
      body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "tools/call", params: { name: "decode_base_calldata", arguments: { data: drainCalldata, to: BASE_USDC } } }),
    }),
    {},
    mockFetch
  );
  assert.equal(rPaidOk.status, 200);
  assert.ok(rPaidOk.headers.get("PAYMENT-RESPONSE"));
  assert.ok(seenSettleBody && seenSettleBody.serverExtensions && seenSettleBody.serverExtensions.bazaar);
  const paidJson = await rPaidOk.json();
  assert.equal(paidJson.result.structuredContent.risk_level, "HIGH_UNLIMITED_APPROVAL");

  // 9. Discovery /llms.txt and /.well-known/mcp.json work
  const rLlms = await handleRequest(new Request("https://guard.example/llms.txt"));
  assert.equal(rLlms.status, 200);
  const rMcpJson = await handleRequest(new Request("https://guard.example/.well-known/mcp.json"));
  assert.equal(rMcpJson.status, 200);

  console.log("ALL 9 x402-base-guard TESTS PASSED");
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
