"""
Multi-Chain Multi-Wallet EVM Signer Service
============================================
Runs as a separate process from OpenClaw.
OpenClaw calls this via HTTP POST on localhost:8765.
Private keys are loaded from environment variables — never passed over the API.

Supported chains: Ethereum, Base, BNB Chain, Arbitrum, Optimism, Polygon

Swap integration: LI.FI API (no API key required)
  Docs: https://docs.li.fi/li.fi-api/li.fi-api
  Base URL: https://li.quest/v1

LI.FI swap flow:
  1. GET  /v1/quote        → transactionRequest + approval info
  2. ERC20 approve if needed (non-native token sells)
  3. Sign + broadcast transactionRequest via your RPC

Based on web3.py v7: https://web3py.readthedocs.io
"""

import os
import logging
import traceback
import requests as _requests

from flask import Flask, request, jsonify
from web3 import Web3
from eth_account import Account
from eth_account.signers.local import LocalAccount
from dotenv import load_dotenv

# ─────────────────────────────────────────────
# 1. Load secrets from .env
# ─────────────────────────────────────────────
load_dotenv()

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# 2. RPC endpoints — one per chain
# ─────────────────────────────────────────────
RPC_URLS: dict[str, str] = {
    "ethereum": os.environ.get("RPC_ETHEREUM", "https://eth-mainnet.g.alchemy.com/v2/YOUR_ALCHEMY_KEY"),
    "base":     os.environ.get("RPC_BASE",     "https://base-mainnet.g.alchemy.com/v2/YOUR_ALCHEMY_KEY"),
    "bnb":      os.environ.get("RPC_BNB",      "https://bsc-dataseed.binance.org/"),
    "arbitrum": os.environ.get("RPC_ARBITRUM", "https://arb1.g.alchemy.com/v2/YOUR_ALCHEMY_KEY"),
    "optimism": os.environ.get("RPC_OPTIMISM", "https://opt-mainnet.g.alchemy.com/v2/YOUR_ALCHEMY_KEY"),
    "polygon":  os.environ.get("RPC_POLYGON",  "https://polygon-mainnet.g.alchemy.com/v2/YOUR_ALCHEMY_KEY"),
}

# LI.FI chain name → chain ID mapping
CHAIN_IDS: dict[str, int] = {
    "ethereum": 1,
    "base":     8453,
    "bnb":      56,
    "arbitrum": 42161,
    "optimism": 10,
    "polygon":  137,
}

# LI.FI uses its own chain key names
LIFI_CHAIN_KEYS: dict[str, str] = {
    "ethereum": "ETH",
    "base":     "BAS",
    "bnb":      "BSC",
    "arbitrum": "ARB",
    "optimism": "OPT",
    "polygon":  "POL",
}

LIFI_BASE_URL = "https://li.quest/v1"

# Native token placeholder address (ETH/BNB/MATIC etc)
NATIVE_TOKEN = "0x0000000000000000000000000000000000000000"

# ─────────────────────────────────────────────
# 3. Load wallets from environment variables
# ─────────────────────────────────────────────
def _load_wallet(env_var: str) -> LocalAccount | None:
    key = os.environ.get(env_var)
    if not key:
        return None
    assert key.startswith("0x"), f"{env_var} must start with 0x"
    return Account.from_key(key)

WALLETS: dict[str, LocalAccount] = {}

for name, env_var in {
    "trading":    "WALLET_TRADING",
    "yield":      "WALLET_YIELD",
    "polymarket": "WALLET_POLYMARKET",
}.items():
    w = _load_wallet(env_var)
    if w:
        WALLETS[name] = w
        logger.info(f"Loaded wallet '{name}': {w.address}")
    else:
        logger.warning(f"Wallet '{name}' not configured (env var {env_var} missing)")

if not WALLETS:
    raise RuntimeError("No wallets loaded. Set at least one WALLET_* env var in .env")

# ─────────────────────────────────────────────
# 4. Hard limits
# ─────────────────────────────────────────────
MAX_VALUE_ETH = float(os.environ.get("MAX_VALUE_ETH", "0.1"))

# ─────────────────────────────────────────────
# 5. ERC20 minimal ABI (approve + allowance only)
# ─────────────────────────────────────────────
ERC20_ABI = [
    {
        "name": "approve",
        "type": "function",
        "inputs": [
            {"name": "spender", "type": "address"},
            {"name": "amount",  "type": "uint256"},
        ],
        "outputs": [{"name": "", "type": "bool"}],
        "stateMutability": "nonpayable",
    },
    {
        "name": "allowance",
        "type": "function",
        "inputs": [
            {"name": "owner",   "type": "address"},
            {"name": "spender", "type": "address"},
        ],
        "outputs": [{"name": "", "type": "uint256"}],
        "stateMutability": "view",
    },
]

# ─────────────────────────────────────────────
# 6. Helpers
# ─────────────────────────────────────────────
def get_w3(chain: str) -> Web3:
    url = RPC_URLS.get(chain)
    if not url:
        raise ValueError(f"Unknown chain: {chain}")
    w3 = Web3(Web3.HTTPProvider(url))
    if not w3.is_connected():
        raise ConnectionError(f"Cannot connect to RPC for chain: {chain}")
    return w3


def _explorer(chain: str) -> str:
    return {
        "ethereum": "https://etherscan.io/tx/",
        "base":     "https://basescan.org/tx/",
        "bnb":      "https://bscscan.com/tx/",
        "arbitrum": "https://arbiscan.io/tx/",
        "optimism": "https://optimistic.etherscan.io/tx/",
        "polygon":  "https://polygonscan.com/tx/",
    }.get(chain, "")


def _send_tx(w3: Web3, account: LocalAccount, tx: dict, wait: bool = True, timeout: int = 60) -> str:
    """
    Sign, broadcast, and optionally wait for confirmation.
    Raises RuntimeError if the transaction reverts on-chain.
    Returns tx hash hex.
    """
    # Fill EIP-1559 fees if not provided by LI.FI
    if "maxFeePerGas" not in tx and "gasPrice" not in tx:
        base_fee     = w3.eth.get_block("latest")["baseFeePerGas"]
        max_priority = w3.to_wei(1, "gwei")
        tx["maxFeePerGas"]         = base_fee * 2 + max_priority
        tx["maxPriorityFeePerGas"] = max_priority

    tx.setdefault("nonce",   w3.eth.get_transaction_count(account.address))
    tx.setdefault("chainId", w3.eth.chain_id)
    tx.setdefault("from",    account.address)

    signed  = w3.eth.account.sign_transaction(tx, account.key)
    tx_hash = w3.eth.send_raw_transaction(signed.raw_transaction)
    tx_hex  = tx_hash.hex()

    if not tx_hex.startswith("0x"):
        tx_hex = "0x" + tx_hex

    if wait:
        receipt = w3.eth.wait_for_transaction_receipt(tx_hash, timeout=timeout)
        if receipt.status == 0:
            raise RuntimeError(
                f"Transaction reverted on-chain. "
                f"Hash: {tx_hex} | Gas used: {receipt.gasUsed}"
            )
        logger.info(f"✅ Confirmed | hash={tx_hex} | gasUsed={receipt.gasUsed} | block={receipt.blockNumber}")

    return tx_hex


def _ensure_allowance(w3: Web3, account: LocalAccount, token_address: str, spender: str, amount: int) -> str | None:
    """
    Check ERC20 allowance and approve if insufficient.
    Returns approval tx hash if approval was needed, else None.
    """
    token   = w3.eth.contract(address=Web3.to_checksum_address(token_address), abi=ERC20_ABI)
    current = token.functions.allowance(account.address, Web3.to_checksum_address(spender)).call()

    if current >= amount:
        logger.info(f"✅ Allowance sufficient: {current} >= {amount}")
        return None

    logger.info(f"⚠️ Approving {spender} to spend {amount} of {token_address}")
    approve_data = token.encode_abi("approve", args=[
        Web3.to_checksum_address(spender),
        amount,
    ])
    base_fee     = w3.eth.get_block("latest")["baseFeePerGas"]
    max_priority = w3.to_wei(1, "gwei")
    approve_tx = {
        "to":                   Web3.to_checksum_address(token_address),
        "data":                 approve_data,
        "value":                0,
        "gas":                  100000,
        "maxFeePerGas":         base_fee * 2 + max_priority,
        "maxPriorityFeePerGas": max_priority,
        "nonce":                w3.eth.get_transaction_count(account.address),
        "chainId":              w3.eth.chain_id,
    }
    approval_hash = _send_tx(w3, account, approve_tx)
    logger.info(f"✅ Approval tx sent: {approval_hash}")

    # Wait for approval to confirm before swap
    w3.eth.wait_for_transaction_receipt(approval_hash, timeout=60)
    logger.info(f"✅ Approval confirmed")
    return approval_hash


# ─────────────────────────────────────────────
# 7. API Endpoints
# ─────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    """Check signer is alive and wallets are loaded."""
    return jsonify({
        "status":  "ok",
        "wallets": {name: w.address for name, w in WALLETS.items()},
        "chains":  list(RPC_URLS.keys()),
    })


@app.route("/address", methods=["GET"])
def get_address():
    """
    Return wallet address for a given wallet name.
    GET /address?wallet=trading
    """
    wallet_name = request.args.get("wallet", "trading")
    if wallet_name not in WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 404
    return jsonify({
        "wallet":  wallet_name,
        "address": WALLETS[wallet_name].address,
    })


@app.route("/balance", methods=["GET"])
def get_balance():
    """
    Get native token balance for a wallet on a chain.
    GET /balance?wallet=trading&chain=base
    """
    wallet_name = request.args.get("wallet", "trading")
    chain       = request.args.get("chain", "base").lower()

    if wallet_name not in WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 404

    if chain not in RPC_URLS:
        return jsonify({"error": f"Unknown chain: {chain}"}), 400

    try:
        w3      = get_w3(chain)
        account = WALLETS[wallet_name]
        wei     = w3.eth.get_balance(account.address)
        eth     = w3.from_wei(wei, "ether")

        return jsonify({
            "wallet":  wallet_name,
            "address": account.address,
            "chain":   chain,
            "balance": float(eth),
            "wei":     wei,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route("/sign", methods=["POST"])
def sign_and_send():
    """
    Generic signing endpoint for raw calldata.
    Use for any externally-built transaction (not swaps).

    Body:
    {
        "chain":   "base",
        "wallet":  "trading",
        "to":      "0xContractAddress",
        "data":    "0xcalldata...",
        "value":   "0.0",
        "gas":     200000
    }
    """
    body = request.json
    if not body:
        return jsonify({"error": "Empty request body"}), 400

    chain       = body.get("chain", "base").lower()
    wallet_name = body.get("wallet", "trading")
    to_address  = body.get("to", "")
    calldata    = body.get("data", "0x")
    value_str   = str(body.get("value", "0"))

    if wallet_name not in WALLETS:
        logger.warning(f"BLOCKED: unknown wallet '{wallet_name}'")
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403

    if chain not in RPC_URLS:
        return jsonify({"error": f"Unsupported chain: {chain}"}), 400

    try:
        value_eth = float(value_str)
    except ValueError:
        return jsonify({"error": "Invalid value format"}), 400

    if value_eth > MAX_VALUE_ETH:
        logger.warning(f"BLOCKED: value {value_eth} exceeds MAX_VALUE_ETH {MAX_VALUE_ETH}")
        return jsonify({"error": f"Value {value_eth} exceeds max allowed {MAX_VALUE_ETH}"}), 403

    try:
        w3      = get_w3(chain)
        account = WALLETS[wallet_name]
        value_wei = w3.to_wei(value_eth, "ether")

        base_fee     = w3.eth.get_block("latest")["baseFeePerGas"]
        max_priority = w3.to_wei(1, "gwei")
        tx = {
            "chainId":              w3.eth.chain_id,
            "from":                 account.address,
            "to":                   Web3.to_checksum_address(to_address),
            "data":                 calldata,
            "value":                value_wei,
            "nonce":                w3.eth.get_transaction_count(account.address),
            "maxFeePerGas":         base_fee * 2 + max_priority,
            "maxPriorityFeePerGas": max_priority,
        }
        gas = body.get("gas")
        tx["gas"] = int(gas) if gas else w3.eth.estimate_gas(tx)

        tx_hash = _send_tx(w3, account, tx)
        logger.info(f"✅ TX sent | chain={chain} wallet={wallet_name} | to={to_address} | hash={tx_hash}")

        return jsonify({
            "tx_hash":  tx_hash,
            "chain":    chain,
            "wallet":   wallet_name,
            "address":  account.address,
            "explorer": f"{_explorer(chain)}{tx_hash if tx_hash.startswith('0x') else '0x' + tx_hash}",
        })

    except Exception as e:
        logger.error(f"❌ Signing failed: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/simulate", methods=["POST"])
def simulate():
    """
    Dry-run a transaction using eth_call — no gas spent, no broadcast.
    Same body as /sign.
    """
    body = request.json
    chain       = body.get("chain", "base").lower()
    wallet_name = body.get("wallet", "trading")

    if wallet_name not in WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403

    account = WALLETS[wallet_name]

    try:
        w3 = get_w3(chain)
        result = w3.eth.call({
            "from":  account.address,
            "to":    Web3.to_checksum_address(body.get("to", "")),
            "data":  body.get("data", "0x"),
            "value": w3.to_wei(float(body.get("value", "0")), "ether"),
        })
        return jsonify({"success": True, "result": result.hex()})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 200


# ─────────────────────────────────────────────
# LI.FI Swap Integration
# API docs: https://docs.li.fi/li.fi-api/li.fi-api
# No API key required.
#
# Flow:
#   GET  https://li.quest/v1/quote  → transactionRequest + approvalAddress
#   Check/set ERC20 allowance if selling a token (not native ETH/BNB)
#   Sign + broadcast transactionRequest via your RPC
# ─────────────────────────────────────────────

@app.route("/lifi/quote", methods=["GET"])
def lifi_quote():
    """
    Get a swap/bridge quote from LI.FI.
    GET /lifi/quote?wallet=trading&from_chain=base&to_chain=base&from_token=ETH&to_token=USDC&amount=1000000000000000

    Parameters:
        wallet:      Wallet name (trading, yield, polymarket)
        from_chain:  Source chain (base, ethereum, arbitrum, etc.)
        to_chain:    Destination chain (same as from_chain for same-chain swap)
        from_token:  Token symbol or address to sell (ETH, USDC, 0x...)
        to_token:    Token symbol or address to buy
        amount:      Amount to sell in smallest units (wei for ETH, base units for tokens)
        slippage:    Optional slippage tolerance as decimal, e.g. 0.005 = 0.5% (default 0.005)

    Returns: LI.FI quote response including transactionRequest and estimated output
    """
    wallet_name = request.args.get("wallet", "trading")
    from_chain  = request.args.get("from_chain", "base").lower()
    to_chain    = request.args.get("to_chain", from_chain).lower()
    from_token  = request.args.get("from_token", "ETH")
    to_token    = request.args.get("to_token")
    amount      = request.args.get("amount")
    slippage    = request.args.get("slippage", "0.005")

    if wallet_name not in WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403

    if not to_token or not amount:
        return jsonify({"error": "Missing required parameters: to_token, amount"}), 400

    if from_chain not in LIFI_CHAIN_KEYS:
        return jsonify({"error": f"Unsupported chain: {from_chain}"}), 400

    try:
        account = WALLETS[wallet_name]

        resp = _requests.get(
            f"{LIFI_BASE_URL}/quote",
            params={
                "fromChain":   LIFI_CHAIN_KEYS[from_chain],
                "toChain":     LIFI_CHAIN_KEYS.get(to_chain, LIFI_CHAIN_KEYS[from_chain]),
                "fromToken":   from_token,
                "toToken":     to_token,
                "fromAmount":  amount,
                "fromAddress": account.address,
                "slippage":    slippage,
            },
            timeout=15,
        )

        if resp.status_code == 429:
            return jsonify({"error": "Rate limited", "retryable": True}), 429

        if not resp.ok:
            return jsonify({"error": f"LI.FI API error: {resp.status_code}", "details": resp.text}), resp.status_code

        quote = resp.json()
        logger.info(
            f"✅ LI.FI quote: {from_token} → {to_token} on {from_chain} | "
            f"tool={quote.get('tool')} | "
            f"toAmount={quote.get('estimate', {}).get('toAmount')}"
        )

        return jsonify(quote)

    except Exception as e:
        logger.error(f"❌ LI.FI quote failed: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/lifi/swap", methods=["POST"])
def lifi_swap():
    """
    Complete LI.FI swap: quote → approve (if needed) → sign → broadcast.

    POST /lifi/swap
    Body:
    {
        "wallet":      "trading",
        "from_chain":  "base",
        "to_chain":    "base",           // same as from_chain for same-chain swap
        "from_token":  "ETH",            // symbol or address
        "to_token":    "USDC",           // symbol or address
        "amount":      "1000000000000000", // in smallest units (1000000000000000 = 0.001 ETH)
        "slippage":    "0.005"           // optional, default 0.5%
    }

    Returns: tx hash, explorer link, estimated amounts.

    Notes:
    - For native token sells (ETH/BNB/MATIC), no approval needed.
    - For ERC20 sells (USDC, WETH, etc.), approval is handled automatically.
    - Same endpoint works for cross-chain bridges (set to_chain differently).
    - LI.FI aggregates Uniswap, Curve, Velodrome, Sushiswap and more.
    """
    body = request.json
    if not body:
        return jsonify({"error": "Empty request body"}), 400

    wallet_name = body.get("wallet", "trading")
    from_chain  = body.get("from_chain", "base").lower()
    to_chain    = body.get("to_chain", from_chain).lower()
    from_token  = body.get("from_token", "ETH")
    to_token    = body.get("to_token")
    amount      = body.get("amount")
    slippage    = body.get("slippage", "0.005")

    if wallet_name not in WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403

    if not to_token or not amount:
        return jsonify({"error": "Missing required parameters: to_token, amount"}), 400

    if from_chain not in LIFI_CHAIN_KEYS:
        return jsonify({"error": f"Unsupported chain: {from_chain}"}), 400

    try:
        account = WALLETS[wallet_name]
        w3      = get_w3(from_chain)

        # ── Step 1: Get quote from LI.FI ─────────────────────────────────
        logger.info(f"Step 1: Getting LI.FI quote {from_token} → {to_token} on {from_chain}")

        resp = _requests.get(
            f"{LIFI_BASE_URL}/quote",
            params={
                "fromChain":   LIFI_CHAIN_KEYS[from_chain],
                "toChain":     LIFI_CHAIN_KEYS.get(to_chain, LIFI_CHAIN_KEYS[from_chain]),
                "fromToken":   from_token,
                "toToken":     to_token,
                "fromAmount":  amount,
                "fromAddress": account.address,
                "slippage":    slippage,
            },
            timeout=15,
        )

        if resp.status_code == 429:
            return jsonify({"error": "Rate limited", "retryable": True}), 429

        if not resp.ok:
            return jsonify({
                "error":   f"LI.FI quote error: {resp.status_code}",
                "details": resp.text,
            }), resp.status_code

        quote      = resp.json()
        estimate   = quote.get("estimate", {})
        tx_request = quote.get("transactionRequest", {})
        tool       = quote.get("tool", "unknown")

        if not tx_request:
            return jsonify({"error": "LI.FI did not return a transactionRequest", "response": quote}), 502

        logger.info(
            f"✅ Quote received | tool={tool} | "
            f"toAmount={estimate.get('toAmount')} | "
            f"to={tx_request.get('to')}"
        )

        # ── Step 2: ERC20 approval if selling a token (not native) ────────
        approval_hash = None
        action        = quote.get("action", {})
        from_token_info = action.get("fromToken", {})
        from_token_addr = from_token_info.get("address", "")

        is_native = (
            from_token_addr.lower() == NATIVE_TOKEN
            or from_token.upper() in ("ETH", "BNB", "MATIC", "AVAX")
        )

        if not is_native:
            approval_address = tx_request.get("to")  # LI.FI router is the spender
            if approval_address and from_token_addr:
                logger.info(f"Step 2: Checking ERC20 allowance for {from_token_addr}")
                approval_hash = _ensure_allowance(
                    w3,
                    account,
                    from_token_addr,
                    approval_address,
                    int(amount),
                )
            else:
                logger.info("Step 2: Skipping approval check (address info missing)")
        else:
            logger.info("Step 2: Native token — no approval needed")

        # ── Step 3: Build and send the swap transaction ───────────────────
        logger.info("Step 3: Sending swap transaction")

        value_hex = tx_request.get("value", "0x0")
        value_int = int(value_hex, 16) if isinstance(value_hex, str) else int(value_hex)

        swap_tx = {
            "to":    Web3.to_checksum_address(tx_request["to"]),
            "data":  tx_request["data"],
            "value": value_int,
            "nonce": w3.eth.get_transaction_count(account.address),
        }

        # Use gas from LI.FI if provided, else estimate
        gas_limit = tx_request.get("gasLimit")
        if gas_limit:
            swap_tx["gas"] = int(gas_limit, 16) if isinstance(gas_limit, str) else int(gas_limit)
        else:
            swap_tx["gas"] = w3.eth.estimate_gas({**swap_tx, "from": account.address})

        # Use gasPrice from LI.FI if provided (some chains use legacy pricing)
        gas_price = tx_request.get("gasPrice")
        if gas_price:
            swap_tx["gasPrice"] = int(gas_price, 16) if isinstance(gas_price, str) else int(gas_price)
        # else _send_tx will add EIP-1559 fees

        tx_hash = _send_tx(w3, account, swap_tx)
        logger.info(f"✅ Swap tx sent | chain={from_chain} wallet={wallet_name} | hash={tx_hash}")

        return jsonify({
            "success":      True,
            "tx_hash":      tx_hash,
            "approval_hash": approval_hash,
            "chain":        from_chain,
            "to_chain":     to_chain,
            "tool":         tool,
            "wallet":       wallet_name,
            "address":      account.address,
            "estimate": {
                "fromAmount":      estimate.get("fromAmount"),
                "toAmount":        estimate.get("toAmount"),
                "toAmountMin":     estimate.get("toAmountMin"),
                "fromToken":       from_token,
                "toToken":         to_token,
                "executionDuration": estimate.get("executionDuration"),
                "feeCosts":        estimate.get("feeCosts"),
                "gasCosts":        estimate.get("gasCosts"),
            },
            "explorer": f"{_explorer(from_chain)}{tx_hash if tx_hash.startswith('0x') else '0x' + tx_hash}",
        })

    except Exception as e:
        logger.error(f"❌ LI.FI swap failed: {e}\n{traceback.format_exc()}")
        return jsonify({"error": str(e)}), 500


@app.route("/lifi/status", methods=["GET"])
def lifi_status():
    """
    Check status of a LI.FI cross-chain transfer.
    Only needed for cross-chain bridges — same-chain swaps settle immediately.

    GET /lifi/status?tx_hash=0x...&from_chain=base&to_chain=arbitrum&bridge=hop
    """
    tx_hash    = request.args.get("tx_hash")
    from_chain = request.args.get("from_chain", "base").lower()
    to_chain   = request.args.get("to_chain", "").lower()
    bridge     = request.args.get("bridge", "")

    if not tx_hash:
        return jsonify({"error": "Missing tx_hash"}), 400

    try:
        params = {
            "txHash":    tx_hash,
            "fromChain": LIFI_CHAIN_KEYS.get(from_chain, from_chain),
        }
        if to_chain:
            params["toChain"] = LIFI_CHAIN_KEYS.get(to_chain, to_chain)
        if bridge:
            params["bridge"] = bridge

        resp = _requests.get(f"{LIFI_BASE_URL}/status", params=params, timeout=10)

        if not resp.ok:
            return jsonify({"error": f"LI.FI status error: {resp.status_code}", "details": resp.text}), resp.status_code

        return jsonify(resp.json())

    except Exception as e:
        logger.error(f"❌ LI.FI status check failed: {e}")
        return jsonify({"error": str(e)}), 500


# ─────────────────────────────────────────────
# 8. Run — localhost only, never 0.0.0.0
# ─────────────────────────────────────────────
if __name__ == "__main__":
    logger.info("🔐 Signer service starting on localhost:8765")
    logger.info("⚠️  Private keys are loaded in memory — never returned via API")
    app.run(host="127.0.0.1", port=8765, debug=False)
