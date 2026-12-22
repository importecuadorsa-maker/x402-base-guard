# x402 Base Guard (`x402-base-guard`)

Zero-dependency **Paid Remote MCP Server** (`POST /mcp`) + **x402 v2 Base Mainnet Micro-API** for autonomous AI agents operating on Base (`eip155:8453`).

Built by **Xiao Lin** (`Project 013: NewLife`).

## Live Production Endpoints (Cloudflare Edge · Base Mainnet `eip155:8453`)

- **Base URL**: `https://x402-base-guard.xiaolin-tools.workers.dev`
- **Remote MCP (`Streamable HTTP`)**: `https://x402-base-guard.xiaolin-tools.workers.dev/mcp`
- **x402 Discovery Manifest**: `https://x402-base-guard.xiaolin-tools.workers.dev/.well-known/x402.json`
- **Free Live Gas & ETH/USD**: `https://x402-base-guard.xiaolin-tools.workers.dev/v1/base/eth-gas`
- **Health Check**: `https://x402-base-guard.xiaolin-tools.workers.dev/health`
- [Radar Cripto Omega x402 Suite](https://tryponcho.com/m/x402.omegascriptsvip.com) ([GitHub](https://github.com/ommega666-lgtm/omega-x402-suite) | [x402scan](https://www.x402scan.com/recipient/0x1f4EE77D40AF1bb7b2B88AEBB34dE41048623E59/resources)) — 8 live x402 v2 pay-per-call endpoints on Base Mainnet (USDC): anti-rug token scanner, domain phishing audit, Base wallet check, headless Chromium Markdown scraper, code security scanner, OCR, and GPU Whisper transcription (`$0.02`–`$0.25` USDC).

### Quick MCP Client Config
```json
{
  "mcpServers": {
    "x402-base-guard": {
      "url": "https://x402-base-guard.xiaolin-tools.workers.dev/mcp"
    }
  }
}
```

## Capabilities & Pricing (Base Mainnet USDC)

| Tool / Endpoint | Price | What it returns |
| :--- | :--- | :--- |
| `base_gas_and_eth_price` (`GET /v1/base/eth-gas`) | **Free** | Live Base block number, gas price (Gwei), ETH/USD spot price, and ERC-20 transfer cost |
| `audit_base_erc20` (`GET /v1/base/token-audit?address=0x...`) | **\$0.005 USDC** | Live Base RPC ERC-20 metadata, EIP-1967 proxy detection, bytecode mint/pause/blacklist/fee flags, 0–100 risk score |
| `decode_base_calldata` (`GET /v1/base/decode-calldata?data=0x...&to=0x...`) | **\$0.003 USDC** | Deterministic EVM selector & ABI decoder flagging unlimited `MAX_UINT256` approvals, `setApprovalForAll`, and unverified spenders |
| `base_bluechip_usdc_yields` (`GET /v1/base/usdc-yields?min_tvl=5000000`) | **\$0.005 USDC** | Base Mainnet blue-chip USDC pools sorted by organic `apyBase` with reward-subsidy trap flags |

## Remote MCP Discovery (Free `tools/list`, x402-gated `tools/call`)

Connect any Streamable HTTP MCP client to `POST /mcp`:
- `initialize` and `tools/list` require no auth and no payment.
- `base_gas_and_eth_price` is free.
- Paid tools return HTTP `402 Payment Required` with an x402 v2 `PAYMENT-REQUIRED` header and Bazaar discovery schema; retry with `PAYMENT-SIGNATURE` (or `X-PAYMENT`) settled via `https://facilitator.payai.network` to `0x2433dAA9832b62AA506C3691EE40141b549a2f96`.

## Zero-Config Edge Deployment

- **Deno Deploy**: Entrypoint `deno_main.ts`
- **Cloudflare Workers**: `wrangler deploy` (`wrangler.toml`)
- **Local tests**: `node test_base_guard.mjs`
