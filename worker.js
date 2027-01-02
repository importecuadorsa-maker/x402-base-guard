/**
 * x402 Base Guard v0.1.4 — Paid Remote MCP Server + x402 v2 Base Mainnet Micro-API
 *
 * Built by Xiao Lin (Project 013: NewLife)
 * Runs natively on Deno Deploy (`deno_main.ts`), Cloudflare Workers (`wrangler.toml`), and Node.js.
 *
 * Receiver Wallet (Base Mainnet): 0x2433dAA9832b62AA506C3691EE40141b549a2f96
 * Network: Base Mainnet (`eip155:8453`) · Asset: Native USDC (`0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`)
 */

export const PAY_TO = "0x2433dAA9832b62AA506C3691EE40141b549a2f96";
export const BASE_USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
export const BASE_NETWORK = "eip155:8453";
export const VERSION = "0.1.4";
const SERVER_DESCRIPTION = "Base Mainnet ERC-20 risk auditor, EVM calldata decoder & USDC yield radar (Remote MCP + x402).";
export const DEFAULT_FACILITATOR = "https://facilitator.payai.network";
export const FALLBACK_FACILITATOR = "https://facilitator.ultravioletadao.xyz";
export const DEFAULT_BASE_RPC = "https://base-rpc.publicnode.com";
export const BASE_RPC_FALLBACKS = [
  "https://base-rpc.publicnode.com",
  "https://base.drpc.org",
  "https://1rpc.io/base",
  "https://base.meowrpc.com",
  "https://base.llamarpc.com",
  "https://mainnet.base.org",
];
const EIP1967_IMPL_SLOT = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc";

const CORS_HEADERS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type, Accept, PAYMENT-SIGNATURE, X-PAYMENT, Mcp-Session-Id, Mcp-Protocol-Version",
  "Access-Control-Expose-Headers": "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-Payment-Required, Mcp-Session-Id",
};

const KNOWN_BASE_CONTRACTS = {
  "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": "Base Native USDC",
  "0x4200000000000000000000000000000000000006": "Base WETH9",
  "0xd9aaec86b65d86f6a7b5b1b0c42ffa531710b6ca": "Base USDbC (Bridged)",
  "0x000000000022d473030f116ddee9f6b43ac78ba3": "Uniswap Permit2",
  "0x2626664c2603336e57b271c5c0b26f421741e481": "Uniswap V3 SwapRouter02 (Base)",
  "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43": "Aerodrome Router (Base)",
  "0xa238dd80c259a72e81d7e4664a9801593f98d1c5": "Aave V3 Pool (Base)",
  "0xbbbbbbbbbb9cc5e90e3b3af64bdaf62c37eeffcb": "Morpho Blue (Base)",
};

const SELECTORS = {
  "095ea7b3": { name: "approve(address,uint256)", kind: "approval", risk: "MEDIUM" },
  "a9059cbb": { name: "transfer(address,uint256)", kind: "transfer", risk: "MEDIUM" },
  "23b872dd": { name: "transferFrom(address,address,uint256)", kind: "transferFrom", risk: "MEDIUM" },
  "39509351": { name: "increaseAllowance(address,uint256)", kind: "approval", risk: "MEDIUM" },
  "a22cb465": { name: "setApprovalForAll(address,bool)", kind: "nft_approval_all", risk: "HIGH" },
  "d505accf": { name: "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)", kind: "permit", risk: "HIGH" },
  "30f28b7a": { name: "permitTransferFrom(...)", kind: "permit2", risk: "HIGH" },
  "04e45aaf": { name: "exactInputSingle(ExactInputSingleParams)", kind: "swap", risk: "LOW" },
  "38ed1739": { name: "swapExactTokensForTokens(...)", kind: "swap", risk: "LOW" },
  "ac9650d8": { name: "multicall(bytes[])", kind: "multicall", risk: "MEDIUM" },
  "d0e30db0": { name: "deposit()", kind: "wrap", risk: "LOW" },
  "2e1a7d4d": { name: "withdraw(uint256)", kind: "unwrap", risk: "LOW" },
};

const DANGEROUS_BYTECODE_SELECTORS = [
  { sig: "40c10f19", label: "MINT_FUNCTION_PRESENT", points: 18 },
  { sig: "a0712d68", label: "MINT_SINGLE_ARG_PRESENT", points: 15 },
  { sig: "8456cb59", label: "PAUSE_FUNCTION_PRESENT", points: 12 },
  { sig: "44337ea1", label: "BLACKLIST_FUNCTION_PRESENT", points: 20 },
  { sig: "f9f92be4", label: "BLACKLIST_ALT_PRESENT", points: 20 },
  { sig: "e47d6060", label: "IS_BLACKLISTED_PRESENT", points: 12 },
  { sig: "f2fde38b", label: "OWNABLE_TRANSFER_OWNERSHIP", points: 8 },
  { sig: "69fe0e2d", label: "SET_FEE_FUNCTION_PRESENT", points: 18 },
  { sig: "5c60da1b", label: "PROXY_IMPLEMENTATION_METHOD", points: 10 },
];

const BAZAAR_META = {
  tokenAudit: {
    priceAtomic: "5000", // $0.005 USDC
    priceUsd: "0.005",
    title: "Base ERC-20 Token & Contract Risk Audit",
    description: "Returns live Base Mainnet ERC-20 metadata, EIP-1967 proxy status, bytecode admin/mint/blacklist/fee flags, and a 0-100 risk score ($0.005 Base USDC). Use this when verifying a Base token contract before swapping, approving, or accepting it as payment.",
    input: { type: "http", method: "GET", queryParams: { address: BASE_USDC } },
    requiredParams: ["address"],
    paramDocs: { address: { type: "string", description: "0x-prefixed Base Mainnet ERC-20 contract address" } },
    outputExample: {
      paid: true,
      result: {
        address: BASE_USDC.toLowerCase(),
        is_contract: true,
        verdict: "LOW_RISK",
        risk_score: 5,
        flags: [],
      },
    },
  },
  decodeCalldata: {
    priceAtomic: "3000", // $0.003 USDC
    priceUsd: "0.003",
    title: "Base EVM Transaction Calldata Security Decoder",
    description: "Decodes EVM/Base calldata selectors and parameters, flagging unlimited MAX_UINT256 approvals, setApprovalForAll drains, and unknown spenders ($0.003 Base USDC). Use this before signing or broadcasting any wallet transaction on Base.",
    input: {
      type: "http",
      method: "GET",
      queryParams: {
        to: BASE_USDC,
        data: "0x095ea7b30000000000000000000000002626664c2603336e57b271c5c0b26f421741e481ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
      },
    },
    requiredParams: ["data"],
    paramDocs: {
      data: { type: "string", description: "0x-prefixed hex transaction calldata" },
      to: { type: "string", description: "Optional 0x-prefixed target contract address" },
    },
    outputExample: {
      paid: true,
      result: {
        chain: BASE_NETWORK,
        selector: "0x095ea7b3",
        function_signature: "approve(address,uint256)",
        risk_level: "MEDIUM",
        risk_score: 50,
        flags: ["UNLIMITED_TOKEN_APPROVAL"],
      },
    },
  },
  usdcYields: {
    priceAtomic: "5000", // $0.005 USDC
    priceUsd: "0.005",
    title: "Base Blue-Chip Organic USDC Yield Radar",
    description: "Returns live Base Mainnet blue-chip USDC pools sorted by organic base APY with reward-subsidy ratio flags and TVL screening ($0.005 Base USDC). Use this when allocating idle stablecoin treasury capital on Base.",
    input: { type: "http", method: "GET", queryParams: { min_tvl: "5000000", limit: "10" } },
    requiredParams: [],
    paramDocs: {
      min_tvl: { type: "string", description: "Minimum TVL in USD (default 5000000)" },
      limit: { type: "string", description: "Maximum number of pools to return (default 10)" },
    },
    outputExample: {
      paid: true,
      result: {
        chain: "Base",
        count: 2,
        pools: [{ project: "morpho", tvl_usd: 260000000, apy_base: 4.8, subsidy_heavy: false }],
      },
    },
  },
};

export function buildBazaarExtension(meta) {
  const method = (meta.input && meta.input.method) || "GET";
  const queryParams = (meta.input && meta.input.queryParams) || {};
  const inputProps = {
    type: { type: "string", const: "http" },
    method: { type: "string", enum: [method] },
  };
  if (method === "GET") {
    inputProps.queryParams = {
      type: "object",
      ...(meta.requiredParams && meta.requiredParams.length ? { required: meta.requiredParams } : {}),
      properties: meta.paramDocs || {},
    };
  }
  return {
    info: {
      title: meta.title,
      description: meta.description,
      input: {
        type: "http",
        method,
        ...(method === "GET" ? { queryParams } : { body: meta.input?.body || {} }),
      },
      output: {
        type: "json",
        example: meta.outputExample || { paid: true, result: {} },
      },
    },
    schema: {
      type: "object",
      $schema: "https://json-schema.org/draft/2020-12/schema",
      required: ["input"],
      properties: {
        input: {
          type: "object",
          required: ["type", "method"],
          properties: inputProps,
          additionalProperties: false,
        },
        output: {
          type: "object",
          required: ["type"],
          properties: {
            type: { type: "string" },
            example: { type: "object" },
          },
        },
      },
    },
  };
}

function encodeBase64Json(obj) {
  const bytes = new TextEncoder().encode(JSON.stringify(obj));
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin);
}

function decodeBase64Utf8(b64) {
  const bin = atob(String(b64 || "").replace(/\s+/g, ""));
  const bytes = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
  return new TextDecoder().decode(bytes);
}

function jsonResponse(data, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: { "Content-Type": "application/json", ...CORS_HEADERS, ...extraHeaders },
  });
}

export function isValidAddress(addr) {
  return typeof addr === "string" && /^0x[0-9a-fA-F]{40}$/.test(addr.trim());
}

export function isValidHexData(data) {
  return typeof data === "string" && /^0x[0-9a-fA-F]{8,}$/.test(data.trim()) && data.trim().length % 2 === 0;
}

export function decodeAbiString(hex) {
  if (!hex || typeof hex !== "string" || !hex.startsWith("0x") || hex.length <= 2) return null;
  const clean = hex.slice(2);
  // Short bytes32 string (e.g. MKR-style)
  if (clean.length === 64) {
    let out = "";
    for (let i = 0; i < 64; i += 2) {
      const code = parseInt(clean.slice(i, i + 2), 16);
      if (code === 0) break;
      if (code >= 32 && code <= 126) out += String.fromCharCode(code);
    }
    return out || null;
  }
  if (clean.length < 128) return null;
  try {
    const offset = parseInt(clean.slice(0, 64), 16) * 2;
    const len = parseInt(clean.slice(offset, offset + 64), 16);
    if (!Number.isFinite(len) || len <= 0 || len > 128) return null;
    const strHex = clean.slice(offset + 64, offset + 64 + len * 2);
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) bytes[i] = parseInt(strHex.slice(i * 2, i * 2 + 2), 16);
    return new TextDecoder().decode(bytes).replace(/[\x00-\x1f\x7f]/g, "").trim() || null;
  } catch {
    return null;
  }
}

export function decodeUint256BigInt(hex) {
  if (!hex || typeof hex !== "string" || !hex.startsWith("0x") || hex.length <= 2) return null;
  try {
    return BigInt(hex);
  } catch {
    return null;
  }
}

export function decodeCalldataPayload(data, to = null) {
  const clean = String(data || "").trim();
  if (!isValidHexData(clean)) {
    return { error: "Invalid hex calldata (expected 0x-prefixed even-length hex >= 4 bytes)" };
  }
  const selector = clean.slice(2, 10).toLowerCase();
  const body = clean.slice(10).toLowerCase();
  const known = SELECTORS[selector];
  const flags = [];
  const params = {};
  let riskLevel = known ? known.risk : "HIGH";
  let riskScore = known ? (known.risk === "HIGH" ? 65 : known.risk === "MEDIUM" ? 30 : 10) : 70;

  const targetAddr = isValidAddress(to) ? to.trim().toLowerCase() : null;
  const targetLabel = targetAddr ? (KNOWN_BASE_CONTRACTS[targetAddr] || null) : null;

  if (!known) {
    flags.push(`UNKNOWN_SELECTOR:0x${selector}`);
  } else if (known.kind === "approval" || known.kind === "transfer") {
    if (body.length >= 128) {
      const addrArg = "0x" + body.slice(24, 64);
      const amount = BigInt("0x" + body.slice(64, 128));
      const knownCounterparty = KNOWN_BASE_CONTRACTS[addrArg] || null;
      params[known.kind === "approval" ? "spender" : "recipient"] = addrArg;
      params.counterparty_label = knownCounterparty;
      params.amount_raw = amount.toString();
      const maxHalf = (1n << 255n);
      if (known.kind === "approval") {
        if (amount >= maxHalf) {
          flags.push("UNLIMITED_TOKEN_APPROVAL");
          riskScore += knownCounterparty ? 20 : 45;
          riskLevel = knownCounterparty ? "MEDIUM" : "HIGH_UNLIMITED_APPROVAL";
        } else if (amount === 0n) {
          flags.push("APPROVAL_REVOKE_ZERO");
          riskScore = 5;
          riskLevel = "LOW";
        }
        if (!knownCounterparty && amount > 0n) {
          flags.push("UNVERIFIED_SPENDER_ADDRESS");
          riskScore += 20;
        }
      }
    }
  } else if (known.kind === "nft_approval_all") {
    if (body.length >= 128) {
      const operator = "0x" + body.slice(24, 64);
      const approved = BigInt("0x" + body.slice(64, 128)) !== 0n;
      params.operator = operator;
      params.approved = approved;
      if (approved) {
        flags.push("SET_APPROVAL_FOR_ALL_TRUE");
        riskScore = 90;
        riskLevel = "HIGH_DRAIN_RISK";
      } else {
        flags.push("SET_APPROVAL_FOR_ALL_REVOKE");
        riskScore = 5;
        riskLevel = "LOW";
      }
    }
  } else if (known.kind === "permit" || known.kind === "permit2") {
    flags.push("GASLESS_SIGNATURE_PERMIT_CALL");
    riskScore = Math.max(riskScore, 65);
  }

  riskScore = Math.max(0, Math.min(100, riskScore));
  return {
    chain: BASE_NETWORK,
    to: targetAddr,
    to_label: targetLabel,
    selector: `0x${selector}`,
    function_signature: known ? known.name : "unknown",
    action_kind: known ? known.kind : "unknown",
    risk_level: riskLevel,
    risk_score: riskScore,
    params,
    flags,
    calldata_bytes: (clean.length - 2) / 2,
  };
}

export function analyzeBytecodeAndMeta({ address, codeHex, implSlotHex, nameHex, symbolHex, decimalsHex, supplyHex, ownerHex }) {
  const addrLower = address.toLowerCase();
  const knownLabel = KNOWN_BASE_CONTRACTS[addrLower] || null;
  const cleanCode = (codeHex || "0x").slice(2).toLowerCase();
  if (!cleanCode) {
    return {
      address: addrLower,
      known_label: knownLabel,
      is_contract: false,
      verdict: "EOA_NOT_CONTRACT",
      risk_score: 90,
      flags: ["NO_BYTECODE_AT_ADDRESS"],
    };
  }

  const flags = [];
  let risk = knownLabel ? 5 : 15;
  const codeBytes = cleanCode.length / 2;
  if (codeBytes < 120) {
    flags.push(`MINIMAL_BYTECODE_OR_PROXY:${codeBytes}_bytes`);
    risk += 12;
  }

  for (const item of DANGEROUS_BYTECODE_SELECTORS) {
    // Solidity dispatch pushes 4-byte selector via PUSH4 (0x63)
    if (cleanCode.includes("63" + item.sig)) {
      flags.push(item.label);
      risk += item.points;
    }
  }

  let proxyImpl = null;
  if (implSlotHex && implSlotHex.length === 66) {
    const candidate = "0x" + implSlotHex.slice(26).toLowerCase();
    if (candidate !== "0x0000000000000000000000000000000000000000") {
      proxyImpl = candidate;
      flags.push(`EIP1967_UPGRADEABLE_PROXY:${proxyImpl}`);
      risk += knownLabel ? 5 : 18;
    }
  }

  const name = decodeAbiString(nameHex);
  const symbol = decodeAbiString(symbolHex);
  const decimalsBig = decodeUint256BigInt(decimalsHex);
  const decimals = decimalsBig !== null && decimalsBig <= 36n ? Number(decimalsBig) : null;
  const supplyBig = decodeUint256BigInt(supplyHex);
  let owner = null;
  if (ownerHex && ownerHex.length === 66) {
    const o = "0x" + ownerHex.slice(26).toLowerCase();
    if (o !== "0x0000000000000000000000000000000000000000") {
      owner = o;
      flags.push(`ACTIVE_OWNER:${owner}`);
    } else {
      flags.push("OWNER_RENOUNCED_ZERO");
      risk -= 8;
    }
  }

  if (knownLabel) risk = Math.min(risk, 20);
  risk = Math.max(0, Math.min(100, risk));
  const verdict = knownLabel
    ? "KNOWN_BLUECHIP"
    : risk >= 65
    ? "HIGH_RISK_CONTRACT"
    : risk <= 28
    ? "SAFE_STANDARD"
    : "CAUTION_ADMIN_CONTROLS";

  return {
    address: addrLower,
    chain: BASE_NETWORK,
    known_label: knownLabel,
    is_contract: true,
    bytecode_bytes: codeBytes,
    proxy_implementation: proxyImpl,
    owner,
    token: {
      name,
      symbol,
      decimals,
      total_supply_raw: supplyBig !== null ? supplyBig.toString() : null,
    },
    verdict,
    risk_score: risk,
    flags,
  };
}

async function rpcSingleCall(candidates, call, fetchFn = fetch) {
  let lastErr = "Base RPC unavailable";
  for (const url of candidates) {
    try {
      const res = await fetchFn(url, {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "x402-base-guard/0.1.4" },
        body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: call.method, params: call.params }),
      });
      if (!res.ok) {
        lastErr = `Base RPC HTTP ${res.status} (${new URL(url).host})`;
        continue;
      }
      const data = await res.json();
      if (data && data.result !== undefined) return data.result;
      if (data && data.error) {
        // Contract revert on optional view functions (like owner()) is valid null, not an RPC outage
        const msg = String(data.error.message || "").toLowerCase();
        if (msg.includes("revert") || msg.includes("execution")) return null;
        lastErr = `Base RPC JSON-RPC error (${new URL(url).host}): ${data.error.message || data.error.code}`;
        continue;
      }
      return null;
    } catch (err) {
      lastErr = String(err && err.message ? err.message : err);
    }
  }
  throw new Error(lastErr);
}

async function rpcBatch(rpcUrl, calls, fetchFn = fetch) {
  const payload = calls.map((c, idx) => ({ jsonrpc: "2.0", id: idx + 1, method: c.method, params: c.params }));
  const configured = String(rpcUrl || "")
    .split(",")
    .map((u) => u.trim())
    .filter(Boolean);
  const candidates = [];
  for (const u of [...configured, ...BASE_RPC_FALLBACKS]) {
    if (!candidates.includes(u)) candidates.push(u);
  }
  let lastErr = "Base RPC unavailable";
  for (const url of candidates) {
    try {
      const res = await fetchFn(url, {
        method: "POST",
        headers: { "Content-Type": "application/json", "User-Agent": "x402-base-guard/0.1.4" },
        body: JSON.stringify(payload),
      });
      if (!res.ok) {
        lastErr = `Base RPC HTTP ${res.status} (${new URL(url).host})`;
        continue;
      }
      const arr = await res.json();
      const items = Array.isArray(arr) ? arr : [arr];
      if (!items.length || items.every((i) => i && i.error && i.result === undefined)) {
        lastErr = `Base RPC JSON-RPC error (${new URL(url).host})`;
        continue;
      }
      const byId = new Map();
      for (const item of items) byId.set(item.id, item.result ?? null);
      return calls.map((_, idx) => byId.get(idx + 1) ?? null);
    } catch (err) {
      lastErr = String(err && err.message ? err.message : err);
    }
  }
  // Fallback when public RPCs reject multi-call JSON-RPC batch arrays (e.g. 7-call token-audit)
  try {
    return await Promise.all(calls.map((c) => rpcSingleCall(candidates, c, fetchFn)));
  } catch (err) {
    throw new Error(`${lastErr}; single-call fallback failed: ${String(err && err.message ? err.message : err)}`);
  }
}

export async function runTokenAudit(address, rpcUrl = DEFAULT_BASE_RPC, fetchFn = fetch) {
  if (!isValidAddress(address)) return { error: "Invalid EVM address (expected 0x + 40 hex chars)" };
  const addr = address.trim();
  const results = await rpcBatch(
    rpcUrl,
    [
      { method: "eth_getCode", params: [addr, "latest"] },
      { method: "eth_getStorageAt", params: [addr, EIP1967_IMPL_SLOT, "latest"] },
      { method: "eth_call", params: [{ to: addr, data: "0x06fdde03" }, "latest"] }, // name()
      { method: "eth_call", params: [{ to: addr, data: "0x95d89b41" }, "latest"] }, // symbol()
      { method: "eth_call", params: [{ to: addr, data: "0x313ce567" }, "latest"] }, // decimals()
      { method: "eth_call", params: [{ to: addr, data: "0x18160ddd" }, "latest"] }, // totalSupply()
      { method: "eth_call", params: [{ to: addr, data: "0x8da5cb5b" }, "latest"] }, // owner()
    ],
    fetchFn
  );
  return analyzeBytecodeAndMeta({
    address: addr,
    codeHex: results[0],
    implSlotHex: results[1],
    nameHex: results[2],
    symbolHex: results[3],
    decimalsHex: results[4],
    supplyHex: results[5],
    ownerHex: results[6],
  });
}

export async function runBaseGasAndPrice(rpcUrl = DEFAULT_BASE_RPC, fetchFn = fetch) {
  const [rpcRes, priceRes] = await Promise.all([
    rpcBatch(
      rpcUrl,
      [
        { method: "eth_blockNumber", params: [] },
        { method: "eth_gasPrice", params: [] },
      ],
      fetchFn
    ),
    fetchFn("https://api.coinbase.com/v2/prices/ETH-USD/spot").then((r) => (r.ok ? r.json() : null)).catch(() => null),
  ]);
  const blockNumber = rpcRes[0] ? parseInt(rpcRes[0], 16) : null;
  const gasPriceWei = rpcRes[1] ? BigInt(rpcRes[1]) : null;
  const gasPriceGwei = gasPriceWei !== null ? Number(gasPriceWei) / 1e9 : null;
  const ethUsd = priceRes && priceRes.data && priceRes.data.amount ? Number(priceRes.data.amount) : null;
  return {
    chain: BASE_NETWORK,
    block_number: blockNumber,
    gas_price_gwei: gasPriceGwei !== null ? Number(gasPriceGwei.toFixed(6)) : null,
    eth_usd: ethUsd,
    est_erc20_transfer_usd:
      gasPriceGwei !== null && ethUsd !== null ? Number((((gasPriceGwei * 65000) / 1e9) * ethUsd).toFixed(6)) : null,
    timestamp_utc: new Date().toISOString(),
  };
}

export function filterBaseBluechipPools(pools, minTvl = 5_000_000, limit = 10) {
  const filtered = [];
  for (const p of pools || []) {
    if (String(p.chain || "").toLowerCase() !== "base") continue;
    if (!p.stablecoin) continue;
    const sym = String(p.symbol || "").toUpperCase();
    if (!sym.includes("USDC")) continue;
    const tvl = Number(p.tvlUsd || 0);
    if (tvl < minTvl) continue;
    if (String(p.ilRisk || "").toLowerCase() === "yes") continue;
    const apyBase = Number(p.apyBase || 0);
    const apyReward = Number(p.apyReward || 0);
    const apyTotal = Number(p.apy || apyBase + apyReward);
    filtered.push({
      project: p.project,
      symbol: p.symbol,
      pool_id: p.pool,
      tvl_usd: Math.round(tvl),
      apy_base: Number(apyBase.toFixed(3)),
      apy_reward: Number(apyReward.toFixed(3)),
      apy_total: Number(apyTotal.toFixed(3)),
      subsidy_heavy: apyReward > apyBase && apyReward > 1.0,
      monthly_yield_pct_organic: Number((apyBase / 12).toFixed(4)),
    });
  }
  filtered.sort((a, b) => b.apy_base - a.apy_base);
  return {
    chain: BASE_NETWORK,
    min_tvl_usd: minTvl,
    count: Math.min(filtered.length, limit),
    total_matching_pools: filtered.length,
    pools: filtered.slice(0, limit),
  };
}

export async function runUsdcYields(minTvl = 5_000_000, limit = 10, fetchFn = fetch) {
  const res = await fetchFn("https://yields.llama.fi/pools");
  if (!res.ok) throw new Error(`DeFiLlama HTTP ${res.status}`);
  const payload = await res.json();
  return filterBaseBluechipPools(payload.data || [], minTvl, limit);
}

export function buildPaymentEnvelope(resourceUrl, meta) {
  const requirement = {
    scheme: "exact",
    network: BASE_NETWORK,
    asset: BASE_USDC,
    amount: meta.priceAtomic,
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
    extra: { name: "USD Coin", version: "2" },
  };
  return {
    x402Version: 2,
    error: "Payment Required",
    resource: {
      url: resourceUrl,
      method: "GET",
      description: meta.description,
      mimeType: "application/json",
    },
    accepts: [requirement],
    extensions: { bazaar: buildBazaarExtension(meta) },
  };
}

function paymentRequiredResponse(resourceUrl, meta) {
  const envelope = buildPaymentEnvelope(resourceUrl, meta);
  return jsonResponse(envelope, 402, {
    "PAYMENT-REQUIRED": encodeBase64Json(envelope),
    "X-Payment-Required": "x402",
  });
}

function mcpPaymentRequiredResponse(id, resourceUrl, meta, params = {}) {
  const payload = buildPaymentEnvelope(resourceUrl, meta);
  const useMcpV2 = Boolean(params && params._meta && params._meta["x402/mcp-v2"] === true);
  return jsonResponse(
    {
      jsonrpc: "2.0",
      id,
      result: {
        isError: true,
        content: [{ type: "text", text: JSON.stringify(payload) }],
        structuredContent: payload,
      },
    },
    useMcpV2 ? 200 : 402,
    {
      "PAYMENT-REQUIRED": encodeBase64Json(payload),
      "X-Payment-Required": "x402",
    }
  );
}

const _ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
let _payAiJwtCache = { keyId: "", token: "", exp: 0 };

function _toBase64Url(bytes) {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function _decodeEd25519Pkcs8(rawSecret) {
  const s = String(rawSecret || "").trim();
  if (!s) return null;
  let bytes;
  if (s.includes("BEGIN PRIVATE KEY")) {
    const b64 = s.replace(/-----[^-]+-----/g, "").replace(/\s+/g, "");
    const bin = atob(b64);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  } else if (/^(?:0x)?[0-9a-fA-F]{64}(?:[0-9a-fA-F]{64})?$/.test(s)) {
    const h = s.startsWith("0x") ? s.slice(2) : s;
    bytes = new Uint8Array(h.length / 2);
    for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(h.slice(i * 2, i * 2 + 2), 16);
  } else {
    const norm = s.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm + "=".repeat((4 - (norm.length % 4)) % 4);
    const bin = atob(pad);
    bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
  }
  if (bytes.length === 32 || bytes.length === 64) {
    const out = new Uint8Array(48);
    out.set(_ED25519_PKCS8_PREFIX, 0);
    out.set(bytes.subarray(0, 32), 16);
    return out;
  }
  return bytes;
}

export async function buildPayAiAuthHeader(env, facUrl) {
  if (!env || !env.PAYAI_API_KEY_ID || !env.PAYAI_API_KEY_SECRET) return null;
  let host = "";
  try {
    host = new URL(String(facUrl || "")).hostname.toLowerCase();
  } catch {
    return null;
  }
  if (host !== "facilitator.payai.network" && !host.endsWith(".payai.network")) return null;
  const keyId = String(env.PAYAI_API_KEY_ID).trim();
  const now = Math.floor(Date.now() / 1000);
  if (_payAiJwtCache.keyId === keyId && _payAiJwtCache.token && _payAiJwtCache.exp - now > 30) {
    return `Bearer ${_payAiJwtCache.token}`;
  }
  try {
    const pkcs8 = _decodeEd25519Pkcs8(env.PAYAI_API_KEY_SECRET);
    if (!pkcs8 || !globalThis.crypto || !globalThis.crypto.subtle) return null;
    const cryptoKey = await globalThis.crypto.subtle.importKey(
      "pkcs8",
      pkcs8,
      { name: "Ed25519" },
      false,
      ["sign"]
    );
    const enc = new TextEncoder();
    const exp = now + 120;
    const jti = typeof globalThis.crypto.randomUUID === "function"
      ? globalThis.crypto.randomUUID()
      : `${now}-${Math.random().toString(16).slice(2)}`;
    const hB64 = _toBase64Url(enc.encode(JSON.stringify({ alg: "EdDSA", typ: "JWT", kid: keyId })));
    const pB64 = _toBase64Url(enc.encode(JSON.stringify({ sub: keyId, iss: "payai-merchant", iat: now, exp, jti })));
    const signingInput = `${hB64}.${pB64}`;
    const sigBuf = await globalThis.crypto.subtle.sign("Ed25519", cryptoKey, enc.encode(signingInput));
    const token = `${signingInput}.${_toBase64Url(new Uint8Array(sigBuf))}`;
    _payAiJwtCache = { keyId, token, exp };
    return `Bearer ${token}`;
  } catch {
    return null;
  }
}

async function settleWithSingleFacilitator(facUrl, body, fetchFn, env = null) {
  const headers = { "Content-Type": "application/json" };
  const authHeader = await buildPayAiAuthHeader(env, facUrl);
  if (authHeader) headers["Authorization"] = authHeader;
  let verifyRes;
  try {
    verifyRes = await fetchFn(`${facUrl}/verify`, { method: "POST", headers, body });
  } catch (err) {
    return { ok: false, retryable: true, detail: String(err) };
  }
  if (!verifyRes.ok) {
    const txt = await verifyRes.text();
    const retryable = verifyRes.status === 429 || verifyRes.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, retryable, detail: txt };
  }
  const vData = await verifyRes.json();
  if (vData.isValid === false || vData.valid === false) {
    return { ok: false, retryable: JSON.stringify(vData).includes("free_tier_exhausted"), detail: vData };
  }

  let settleRes;
  try {
    settleRes = await fetchFn(`${facUrl}/settle`, { method: "POST", headers, body });
  } catch (err) {
    return { ok: false, retryable: true, detail: String(err) };
  }
  if (!settleRes.ok) {
    const txt = await settleRes.text();
    const retryable = settleRes.status === 429 || settleRes.status >= 500 || txt.includes("free_tier_exhausted");
    return { ok: false, retryable, detail: txt };
  }
  const sData = await settleRes.json();
  const ok = Boolean(sData.success || sData.settled || sData.valid || sData.transaction);
  if (!ok) {
    return { ok: false, retryable: JSON.stringify(sData).includes("free_tier_exhausted"), detail: sData };
  }
  return { ok: true, facilitator: facUrl, detail: sData };
}

export async function verifyAndSettle(
  paymentInput,
  resourceUrl,
  meta,
  facilitatorUrl,
  fetchFn = fetch,
  fallbackUrl = FALLBACK_FACILITATOR, env = null
) {
  const paymentRequirements = {
    scheme: "exact",
    network: BASE_NETWORK,
    asset: BASE_USDC,
    amount: meta.priceAtomic,
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
    extra: { name: "USD Coin", version: "2" },
  };
  let decodedPayload;
  if (typeof paymentInput === "object" && paymentInput !== null && !Array.isArray(paymentInput)) {
    decodedPayload = paymentInput;
  } else if (typeof paymentInput === "string") {
    decodedPayload = paymentInput;
    try {
      decodedPayload = JSON.parse(decodeBase64Utf8(paymentInput));
    } catch {
      try {
        decodedPayload = JSON.parse(paymentInput);
      } catch {
        // Keep raw token if not base64-JSON or raw JSON
      }
    }
  } else {
    return { ok: false, detail: "Unsupported x402 payment payload" };
  }
  const body = JSON.stringify({
    x402Version: 2,
    paymentPayload: decodedPayload,
    paymentRequirements,
    serverExtensions: {
      bazaar: buildBazaarExtension(meta),
    },
  });

  const primary = await settleWithSingleFacilitator(facilitatorUrl, body, fetchFn, env);
  if (primary.ok || !primary.retryable || !fallbackUrl || fallbackUrl === facilitatorUrl) {
    return primary;
  }
  return settleWithSingleFacilitator(fallbackUrl, body, fetchFn, env);
}

const MCP_TOOLS = [
  {
    name: "base_bluechip_usdc_yields",
    description: BAZAAR_META.usdcYields.description,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: {
        min_tvl: { type: "number", description: "Minimum pool TVL in USD (default 5000000)" },
        limit: { type: "integer", description: "Maximum pools to return (default 10)" },
      },
    },
  },
  {
    name: "audit_base_erc20",
    description: BAZAAR_META.tokenAudit.description,
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: {
      type: "object",
      properties: { address: { type: "string", description: "0x-prefixed Base Mainnet contract address" } },
      required: ["address"],
    },
  },
  {
    name: "decode_base_calldata",
    description: BAZAAR_META.decodeCalldata.description,
    annotations: { readOnlyHint: true, openWorldHint: false },
    inputSchema: {
      type: "object",
      properties: {
        data: { type: "string", description: "0x-prefixed hex transaction calldata" },
        to: { type: "string", description: "Optional 0x-prefixed target contract address" },
      },
      required: ["data"],
    },
  },
  {
    name: "base_gas_and_eth_price",
    description: "Free discovery tool: returns live Base Mainnet block number, gas price in Gwei, ETH/USD spot price, and estimated ERC-20 transfer cost. Use this to check Base network conditions before submitting transactions.",
    annotations: { readOnlyHint: true, openWorldHint: true },
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
  },
];

function buildOpenApiSpec(origin) {
  const makePaidGetOp = (operationId, meta) => ({
    get: {
      operationId,
      summary: meta.title,
      description: meta.description,
      "x-payment-info": {
        protocols: ["x402"],
        price: { mode: "fixed", currency: "USD", amount: meta.priceUsd },
      },
      parameters: Object.entries(meta.paramDocs || {}).map(([name, doc]) => ({
        name,
        in: "query",
        required: (meta.requiredParams || []).includes(name),
        description: doc.description || name,
        schema: { type: doc.type || "string" },
        ...(meta.input && meta.input.queryParams && meta.input.queryParams[name] !== undefined
          ? { example: String(meta.input.queryParams[name]) }
          : {}),
      })),
      responses: {
        "200": {
          description: "Paid Base Guard result (includes PAYMENT-RESPONSE header)",
          headers: {
            "PAYMENT-RESPONSE": { description: "Base64-encoded x402 v2 settlement receipt", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" }, example: meta.outputExample } },
        },
        "402": {
          description: "Payment Required (x402 v2 Base Mainnet USDC; includes PAYMENT-REQUIRED header)",
          headers: {
            "PAYMENT-REQUIRED": { description: "Base64-encoded x402 v2 payment requirements", schema: { type: "string" } },
          },
          content: { "application/json": { schema: { type: "object" } } },
        },
      },
    },
  });

  return {
    openapi: "3.1.0",
    info: {
      title: "x402 Base Guard",
      version: VERSION,
      description: SERVER_DESCRIPTION,
    },
    servers: [{ url: origin }],
    paths: {
      "/health": {
        get: {
          operationId: "getHealth",
          summary: "Service health and x402 payment configuration",
          responses: {
            "200": {
              description: "Service health status",
              content: { "application/json": { schema: { type: "object" } } },
            },
          },
        },
      },
      "/v1/base/eth-gas": {
        get: {
          operationId: "getBaseEthGas",
          summary: "Free live Base Mainnet gas, block number, and ETH/USD spot price",
          responses: {
            "200": {
              description: "Base Mainnet gas and ETH/USD telemetry",
              content: { "application/json": { schema: { type: "object" } } },
            },
          },
        },
      },
      "/v1/base/token-audit": makePaidGetOp("auditBaseErc20", BAZAAR_META.tokenAudit),
      "/v1/base/decode-calldata": makePaidGetOp("decodeBaseCalldata", BAZAAR_META.decodeCalldata),
      "/v1/base/usdc-yields": makePaidGetOp("getBaseUsdcYields", BAZAAR_META.usdcYields),
    },
  };
}

function buildServerCard(origin) {
  return {
    $schema: "https://static.modelcontextprotocol.io/schemas/v1/server-card.schema.json",
    name: "io.github.importecuadorsa-maker/x402-base-guard",
    title: "x402 Base Guard",
    version: VERSION,
    description: SERVER_DESCRIPTION,
    websiteUrl: origin,
    remotes: [{ type: "streamable-http", url: `${origin}/mcp` }],
  };
}

function buildAgentCard(origin) {
  return {
    name: "x402 Base Guard",
    description: SERVER_DESCRIPTION,
    url: origin,
    version: VERSION,
    capabilities: { streaming: false, pushNotifications: false },
    defaultInputModes: ["application/json"],
    defaultOutputModes: ["application/json"],
    skills: [
      {
        id: "audit-base-erc20",
        name: "Base ERC-20 Token & Contract Risk Audit",
        description: BAZAAR_META.tokenAudit.description,
        tags: ["base", "erc20", "security", "bytecode", "x402"],
      },
      {
        id: "decode-base-calldata",
        name: "Base EVM Calldata Security Decoder",
        description: BAZAAR_META.decodeCalldata.description,
        tags: ["base", "evm", "calldata", "approvals", "x402"],
      },
      {
        id: "base-usdc-yields",
        name: "Base Blue-Chip Organic USDC Yield Radar",
        description: BAZAAR_META.usdcYields.description,
        tags: ["base", "usdc", "defi", "yield", "x402"],
      },
    ],
  };
}

async function handleMcpPost(request, env, rpcUrl, facilitatorUrl, fetchFn = fetch) {
  let msg;
  try {
    msg = await request.json();
  } catch {
    return jsonResponse({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }, 400);
  }
  const id = msg.id ?? null;
  const method = msg.method;

  if (method === "initialize") {
    return jsonResponse({
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: "2025-11-25",
        capabilities: { tools: {} },
        serverInfo: { name: "x402-base-guard", version: VERSION },
      },
    });
  }

  if (method === "notifications/initialized") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  if (method === "tools/list") {
    return jsonResponse({ jsonrpc: "2.0", id, result: { tools: MCP_TOOLS } });
  }

  if (method === "tools/call") {
    const params = msg.params || {};
    const toolName = params.name;
    const args = params.arguments || {};

    if (toolName === "base_gas_and_eth_price") {
      const data = await runBaseGasAndPrice(rpcUrl, fetchFn);
      return jsonResponse({
        jsonrpc: "2.0",
        id,
        result: { content: [{ type: "text", text: JSON.stringify(data, null, 2) }], structuredContent: data },
      });
    }

    const metaMap = {
      audit_base_erc20: BAZAAR_META.tokenAudit,
      decode_base_calldata: BAZAAR_META.decodeCalldata,
      base_bluechip_usdc_yields: BAZAAR_META.usdcYields,
    };
    const meta = metaMap[toolName];
    if (!meta) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Unknown tool: ${toolName}` } }, 404);
    }

    const resourceUrl = `${new URL(request.url).origin}/mcp#${toolName}`;
    const paymentInput =
      (params._meta && params._meta["x402/payment"]) ||
      request.headers.get("PAYMENT-SIGNATURE") ||
      request.headers.get("X-PAYMENT") ||
      (params._meta && params._meta.x402Payment) ||
      args._x402_payment;

    if (!paymentInput) {
      return mcpPaymentRequiredResponse(id, resourceUrl, meta, params);
    }

    const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;
    const settlement = await verifyAndSettle(paymentInput, resourceUrl, meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ jsonrpc: "2.0", id, error: { code: 402, message: "Invalid or unsettled x402 payment", data: settlement.detail } }, 402);
    }

    let out;
    if (toolName === "audit_base_erc20") {
      out = await runTokenAudit(args.address, rpcUrl, fetchFn);
    } else if (toolName === "decode_base_calldata") {
      out = decodeCalldataPayload(args.data, args.to);
    } else {
      const minTvl = Number(args.min_tvl ?? 5_000_000);
      const lim = Math.max(1, Math.min(25, Number(args.limit ?? 10)));
      out = await runUsdcYields(minTvl, lim, fetchFn);
    }

    const paymentResponseMeta = { success: true, network: BASE_NETWORK, settlement: settlement.detail };
    return jsonResponse(
      {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: JSON.stringify(out, null, 2) }],
          structuredContent: out,
          _meta: { "x402/payment-response": paymentResponseMeta },
        },
      },
      200,
      { "PAYMENT-RESPONSE": encodeBase64Json(paymentResponseMeta) }
    );
  }

  return jsonResponse({ jsonrpc: "2.0", id, error: { code: -32601, message: `Method not found: ${method}` } }, 404);
}

export async function handleRequest(request, env = {}, fetchFn = fetch) {
  if (request.method === "OPTIONS") {
    return new Response(null, { status: 204, headers: CORS_HEADERS });
  }

  const url = new URL(request.url);
  const rpcUrl = (env && env.BASE_RPC_URL) || DEFAULT_BASE_RPC;
  const facilitatorUrl = (env && env.X402_FACILITATOR_URL) || DEFAULT_FACILITATOR;
  const fallbackUrl = (env && env.X402_FALLBACK_FACILITATOR) || FALLBACK_FACILITATOR;

  if (url.pathname === "/health") {
    return jsonResponse({
      status: "ok",
      service: "x402-base-guard",
      version: VERSION,
      x402Version: 2,
      mcpEndpoint: `${url.origin}/mcp`,
      network: BASE_NETWORK,
      payTo: PAY_TO,
    });
  }

  if (url.pathname === "/llms.txt") {
    const llms = [
      "# x402 Base Guard",
      "",
      "> Paid Remote MCP Server & x402 v2 Base Mainnet Micro-API (`eip155:8453`, native USDC).",
      "",
      `- Remote MCP (Streamable HTTP): ${url.origin}/mcp`,
      `- Free Live Gas & ETH/USD: ${url.origin}/v1/base/eth-gas`,
      `- Paid ERC-20 Risk Audit ($0.005 USDC): ${url.origin}/v1/base/token-audit?address=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913`,
      `- Paid Calldata Decoder ($0.003 USDC): ${url.origin}/v1/base/decode-calldata?data=0x095ea7b3...`,
      `- Paid Blue-Chip USDC Yields ($0.005 USDC): ${url.origin}/v1/base/usdc-yields?min_tvl=5000000&limit=10`,
      `- Discovery Manifest: ${url.origin}/.well-known/x402.json`,
      `- x402 Resource Index: ${url.origin}/.well-known/x402`,
      `- OpenAPI 3.1 Spec: ${url.origin}/openapi.json`,
      `- MCP Server Card: ${url.origin}/.well-known/mcp/server-card.json`,
      `- A2A Agent Card: ${url.origin}/.well-known/agent-card.json`,
    ].join("\n");
    return new Response(llms, { status: 200, headers: { "Content-Type": "text/plain; charset=utf-8", ...CORS_HEADERS } });
  }

  if (url.pathname === "/.well-known/x402" && request.method === "GET") {
    return jsonResponse({
      version: 1,
      resources: [
        `${url.origin}/v1/base/token-audit`,
        `${url.origin}/v1/base/decode-calldata`,
        `${url.origin}/v1/base/usdc-yields`,
      ],
      instructions: `x402 v2 Base Mainnet (${BASE_NETWORK}) USDC paid Base risk auditor & yield radar. Send GET requests to any resource above to receive HTTP 402 with PAYMENT-REQUIRED, inspect ${url.origin}/openapi.json for schemas and pricing, or connect via Streamable HTTP MCP at ${url.origin}/mcp.`,
    });
  }

  if (url.pathname === "/openapi.json" && request.method === "GET") {
    return jsonResponse(buildOpenApiSpec(url.origin));
  }

  if ((url.pathname === "/.well-known/mcp/server-card.json" || url.pathname === "/mcp/server-card") && request.method === "GET") {
    return jsonResponse(buildServerCard(url.origin));
  }

  if (url.pathname === "/.well-known/agent-card.json" && request.method === "GET") {
    return jsonResponse(buildAgentCard(url.origin));
  }

  if (url.pathname === "/.well-known/mcp.json") {
    return jsonResponse({
      name: "x402-base-guard",
      version: VERSION,
      transport: "streamable-http",
      url: `${url.origin}/mcp`,
      payment: { protocol: "x402", version: 2, network: BASE_NETWORK, asset: BASE_USDC, payTo: PAY_TO },
      tools: MCP_TOOLS,
    });
  }

  if (url.pathname === "/" || url.pathname === "/.well-known/x402.json" || url.pathname === "/.well-known/agent.json") {
    return jsonResponse({
      name: "x402-base-guard",
      version: VERSION,
      x402Version: 2,
      description: "Deterministic Base Mainnet ERC-20 risk auditor, calldata security decoder, and blue-chip organic USDC yield radar over x402 v2 and Streamable HTTP MCP.",
      network: BASE_NETWORK,
      asset: BASE_USDC,
      payTo: PAY_TO,
      mcp_url: `${url.origin}/mcp`,
      bazaarDiscoverable: true,
      endpoints: [
        { method: "GET", path: "/v1/base/eth-gas", price_usdc: "0", description: "Free live Base Mainnet gas, block number, and ETH/USD spot price." },
        { method: "GET", path: "/v1/base/token-audit", query: { address: "0x..." }, price_usdc: BAZAAR_META.tokenAudit.priceUsd, description: BAZAAR_META.tokenAudit.description },
        { method: "GET", path: "/v1/base/decode-calldata", query: { data: "0x...", to: "0x... (optional)" }, price_usdc: BAZAAR_META.decodeCalldata.priceUsd, description: BAZAAR_META.decodeCalldata.description },
        { method: "GET", path: "/v1/base/usdc-yields", query: { min_tvl: "5000000", limit: "10" }, price_usdc: BAZAAR_META.usdcYields.priceUsd, description: BAZAAR_META.usdcYields.description },
        { method: "POST", path: "/mcp", description: "Streamable HTTP MCP server (free tools/list + x402-gated paid tools/call)." },
      ],
    });
  }

  if (url.pathname === "/mcp") {
    if (request.method === "POST") {
      return handleMcpPost(request, env, rpcUrl, facilitatorUrl, fetchFn);
    }
    return jsonResponse(
      { error: "Method Not Allowed", allowed: ["POST", "OPTIONS"] },
      405,
      { Allow: "POST, OPTIONS" }
    );
  }

  if (url.pathname === "/v1/base/eth-gas" && request.method === "GET") {
    try {
      return jsonResponse(await runBaseGasAndPrice(rpcUrl, fetchFn));
    } catch (err) {
      return jsonResponse({ error: String(err) }, 502);
    }
  }

  const paidRoutes = {
    "/v1/base/token-audit": {
      meta: BAZAAR_META.tokenAudit,
      hasProvidedParams: () => Boolean(url.searchParams.get("address")),
      validate: () => (isValidAddress(url.searchParams.get("address")) ? null : "Missing or invalid query param: address (0x + 40 hex)"),
      execute: () => runTokenAudit(url.searchParams.get("address"), rpcUrl, fetchFn),
    },
    "/v1/base/decode-calldata": {
      meta: BAZAAR_META.decodeCalldata,
      hasProvidedParams: () => Boolean(url.searchParams.get("data")),
      validate: () => (isValidHexData(url.searchParams.get("data")) ? null : "Missing or invalid query param: data (0x-prefixed hex calldata)"),
      execute: async () => decodeCalldataPayload(url.searchParams.get("data"), url.searchParams.get("to")),
    },
    "/v1/base/usdc-yields": {
      meta: BAZAAR_META.usdcYields,
      hasProvidedParams: () => false,
      validate: () => null,
      execute: () => {
        const minTvl = Math.max(0, Number(url.searchParams.get("min_tvl") || 5_000_000));
        const lim = Math.max(1, Math.min(25, Number(url.searchParams.get("limit") || 10)));
        return runUsdcYields(minTvl, lim, fetchFn);
      },
    },
  };

  const route = paidRoutes[url.pathname];
  if (route && request.method === "GET") {
    const canonicalResourceUrl = `${url.origin}${url.pathname}`;
    const paymentHeader = request.headers.get("PAYMENT-SIGNATURE") || request.headers.get("X-PAYMENT");

    if (!paymentHeader) {
      if (route.hasProvidedParams()) {
        const valErr = route.validate();
        if (valErr) return jsonResponse({ error: valErr }, 400);
      }
      return paymentRequiredResponse(canonicalResourceUrl, route.meta);
    }

    const valErr = route.validate();
    if (valErr) return jsonResponse({ error: valErr }, 400);

    const settlement = await verifyAndSettle(paymentHeader, canonicalResourceUrl, route.meta, facilitatorUrl, fetchFn, fallbackUrl, env);
    if (!settlement.ok) {
      return jsonResponse({ error: "Invalid or unsettled x402 payment", detail: settlement.detail }, 402);
    }

    try {
      const result = await route.execute();
      return jsonResponse({ paid: true, result }, 200, {
        "PAYMENT-RESPONSE": encodeBase64Json({ success: true, network: BASE_NETWORK, settlement: settlement.detail }),
      });
    } catch (err) {
      return jsonResponse({ error: `Upstream query error: ${String(err)}` }, 502);
    }
  }

  return jsonResponse({ error: "Not Found" }, 404);
}

export default {
  async fetch(request, env) {
    return handleRequest(request, env);
  },
};
