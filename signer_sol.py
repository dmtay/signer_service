"""
Solana Multi-Wallet Signer Service
====================================
Companion to signer.py — handles Solana chain only.
Runs on localhost:8766 (EVM signer is on 8765).

Key differences from EVM signer:
- Private keys are base58 strings (not 0x hex)
- Uses solders + solana-py (not web3.py)
- Supports two tx formats:
    (A) Pre-built base64 transaction from Bitget skill / Jupiter — just sign & send
    (B) Raw calldata instruction — build VersionedTransaction then sign & send
- Blockhash must be fetched fresh per transaction (Solana requirement)

Libraries:
  solders  — keypair, signing, transaction building (Rust-backed, fast)
  solana-py — RPC client (get_latest_blockhash, send_raw_transaction)

Based on:
  https://kevinheavey.github.io/solders/
  https://github.com/michaelhly/solana-py
"""

import os
import base64
import logging
from flask import Flask, request, jsonify
from dotenv import load_dotenv

# solders — keypair and transaction types
from solders.keypair import Keypair
from solders.pubkey import Pubkey
from solders.transaction import VersionedTransaction
from solders.message import MessageV0
from solders.instruction import Instruction, AccountMeta
from solders.system_program import TransferParams, transfer
from solders.hash import Hash

# solana-py — RPC client
from solana.rpc.api import Client
from solana.rpc.types import TxOpts
from solana.rpc.commitment import Confirmed, Finalized

# ─────────────────────────────────────────────
# Base58 encoding/decoding (Bitcoin alphabet)
# ─────────────────────────────────────────────
_B58_ALPHABET = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_B58_MAP = {c: i for i, c in enumerate(_B58_ALPHABET)}

def b58encode(data: bytes) -> str:
    """Encode bytes to base58 string (Bitcoin alphabet)."""
    n = int.from_bytes(data, "big")
    result = []
    while n > 0:
        n, r = divmod(n, 58)
        result.append(_B58_ALPHABET[r:r + 1])
    # Leading zeros
    for byte in data:
        if byte == 0:
            result.append(b"1")
        else:
            break
    return b"".join(reversed(result)).decode()

def b58decode(s: str) -> bytes:
    """Decode base58 string to bytes."""
    n = 0
    for c in s.encode():
        n = n * 58 + _B58_MAP[c]
    # Determine byte length
    byte_length = (n.bit_length() + 7) // 8
    result = n.to_bytes(byte_length, "big") if byte_length > 0 else b""
    # Leading '1's → leading zero bytes
    leading_zeros = 0
    for c in s:
        if c == "1":
            leading_zeros += 1
        else:
            break
    return b"\x00" * leading_zeros + result

# ─────────────────────────────────────────────
# 1. Load secrets from .env
# ─────────────────────────────────────────────
load_dotenv()

app = Flask(__name__)
logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
logger = logging.getLogger(__name__)

# ─────────────────────────────────────────────
# 2. RPC endpoints
#    Recommended providers for Solana:
#      https://helius.dev         (best for Solana, free tier available)
#      https://alchemy.com        (also supports Solana)
#      https://quicknode.com      (Solana supported)
#    Public fallback: https://api.mainnet-beta.solana.com (rate-limited)
# ─────────────────────────────────────────────
RPC_URLS: dict[str, str] = {
    "mainnet": os.environ.get("SOL_RPC_MAINNET", "https://api.mainnet-beta.solana.com"),
    "devnet":  os.environ.get("SOL_RPC_DEVNET",  "https://api.devnet.solana.com"),
}

# ─────────────────────────────────────────────
# Jupiter API Configuration
# ─────────────────────────────────────────────
JUPITER_API_KEY = os.environ.get("JUPITER_API_KEY", "")
JUPITER_BASE_URL = "https://api.jup.ag"

# ─────────────────────────────────────────────
# 3. Load Solana wallets from environment variables
#    Format: base58 string (export from Phantom / Solflare)
#    Example: SOL_WALLET_TRADING=4wBqpZM9k...
# ─────────────────────────────────────────────
def _load_sol_wallet(env_var: str) -> Keypair | None:
    key = os.environ.get(env_var)
    if not key:
        return None
    try:
        return Keypair.from_base58_string(key.strip())
    except Exception as e:
        logger.error(f"Failed to load wallet from {env_var}: {e}")
        return None

SOL_WALLETS: dict[str, Keypair] = {}

for name, env_var in {
    "trading":    "SOL_WALLET_TRADING",
    "yield":      "SOL_WALLET_YIELD",
    "polymarket": "SOL_WALLET_POLYMARKET",
}.items():
    w = _load_sol_wallet(env_var)
    if w:
        SOL_WALLETS[name] = w
        logger.info(f"Loaded Solana wallet '{name}': {w.pubkey()}")
    else:
        logger.warning(f"Solana wallet '{name}' not configured (env var {env_var} missing)")

if not SOL_WALLETS:
    raise RuntimeError("No Solana wallets loaded. Set at least one SOL_WALLET_* env var in .env")

# ─────────────────────────────────────────────
# 4. Program (contract) whitelist
#    Bot can ONLY interact with these program IDs.
#    Add the programs your bot needs.
# ─────────────────────────────────────────────
ALLOWED_PROGRAMS: list[str] = [
    "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4",   # Jupiter V6 Aggregator
    "9W959DqEETiGZocYWCQPaJ6sBmUzgfxXfqGeTEdp3aQP",   # Orca Whirlpool
    "srmqPvymJeFKQ4zGQed1GFppgkRHL9kaELCbyksJtPX",    # Serum DEX v3
    "675kPX9MHTjS2zt1qfr1NYHuzeLXfQM9H24wFSUt1Mp8",   # Raydium AMM v4
    "11111111111111111111111111111111",                 # System Program (SOL transfers)
    "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",    # SPL Token Program
]

# ─────────────────────────────────────────────
# 5. Hard limits
# ─────────────────────────────────────────────
MAX_SOL_VALUE = float(os.environ.get("MAX_SOL_VALUE", "0.5"))  # max SOL per tx

# ─────────────────────────────────────────────
# 6. Helper: get RPC client
# ─────────────────────────────────────────────
def get_client(network: str = "mainnet") -> Client:
    url = RPC_URLS.get(network)
    if not url:
        raise ValueError(f"Unknown Solana network: {network}. Use 'mainnet' or 'devnet'")
    return Client(url)

# ─────────────────────────────────────────────
# 7. API Endpoints
# ─────────────────────────────────────────────

@app.route("/health", methods=["GET"])
def health():
    """Check signer is alive and wallets are loaded."""
    return jsonify({
        "status":   "ok",
        "chain":    "solana",
        "wallets":  {name: str(kp.pubkey()) for name, kp in SOL_WALLETS.items()},
        "networks": list(RPC_URLS.keys()),
    })


@app.route("/address", methods=["GET"])
def get_address():
    """
    Return public key for a given wallet name.
    GET /address?wallet=trading
    """
    wallet_name = request.args.get("wallet", "trading")
    if wallet_name not in SOL_WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 404
    return jsonify({
        "wallet":  wallet_name,
        "address": str(SOL_WALLETS[wallet_name].pubkey()),
    })


@app.route("/sign-transaction", methods=["POST"])
def sign_prebuilt_transaction():
    """
    Sign a pre-built transaction from Bitget skill or Jupiter API.
    Supports both base64 (legacy) and base58 (new Bitget format) transactions.
    This is the most common use case — Bitget/Jupiter builds the tx, we just sign it.

    Expected JSON body:
    {
        "wallet":      "trading",
        "network":     "mainnet",
        "transaction": "<base64 or base58 encoded unsigned transaction>",
        "format":      "base64" or "base58" (optional, defaults to base64),
        "program_id":  "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4"
    }

    Returns: { "signature": "base58_sig...", "explorer": "https://..." }
    """
    body = request.json
    if not body:
        return jsonify({"error": "Empty request body"}), 400

    wallet_name = body.get("wallet", "trading")
    network     = body.get("network", "mainnet")
    tx_data     = body.get("transaction", "")
    tx_format   = body.get("format", "base64")  # "base64" or "base58"
    program_id  = body.get("program_id", "")

    # ── Validate wallet ──
    if wallet_name not in SOL_WALLETS:
        logger.warning(f"BLOCKED: unknown wallet '{wallet_name}'")
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403

    keypair = SOL_WALLETS[wallet_name]

    # ── Validate program whitelist ──
    if program_id and program_id not in ALLOWED_PROGRAMS:
        logger.warning(f"BLOCKED: program {program_id} not whitelisted")
        return jsonify({"error": f"Program {program_id} is not whitelisted"}), 403

    if not tx_data:
        return jsonify({"error": "Missing 'transaction' field"}), 400

    try:
        client = get_client(network)

        # Decode transaction based on format
        if tx_format == "base58":
            tx_bytes = b58decode(tx_data)
            logger.info(f"Decoded base58 transaction: {len(tx_bytes)} bytes")
        else:
            # Default to base64
            tx_bytes = base64.b64decode(tx_data)
            logger.info(f"Decoded base64 transaction: {len(tx_bytes)} bytes")
        
        # Debug logging
        logger.info(f"First 20 bytes (hex): {tx_bytes[:20].hex()}")
        
        # Try to deserialize with better error handling
        try:
            tx = VersionedTransaction.from_bytes(tx_bytes)
            logger.info("Successfully deserialized as VersionedTransaction")
        except Exception as e:
            logger.error(f"VersionedTransaction.from_bytes failed: {e}")
            # Try alternative approach - maybe it's a legacy transaction
            try:
                from solders.transaction import Transaction
                tx = Transaction.from_bytes(tx_bytes)
                logger.info("Successfully deserialized as legacy Transaction")
            except Exception as e2:
                logger.error(f"Legacy Transaction.from_bytes also failed: {e2}")
                raise e

        # Fetch a fresh blockhash and update the transaction
        blockhash_resp = client.get_latest_blockhash(commitment=Confirmed)
        recent_blockhash = blockhash_resp.value.blockhash

        # Re-sign with fresh blockhash + our keypair
        msg = tx.message
        # Replace blockhash in the message
        new_msg = MessageV0(
            header=msg.header,
            account_keys=msg.account_keys,
            recent_blockhash=recent_blockhash,
            instructions=msg.instructions,
            address_table_lookups=msg.address_table_lookups,
        )
        signed_tx = VersionedTransaction(new_msg, [keypair])

        # Send
        result = client.send_raw_transaction(
            bytes(signed_tx),
            opts=TxOpts(skip_preflight=False, preflight_commitment=Confirmed)
        )
        sig = str(result.value)

        logger.info(f"✅ Solana TX sent | network={network} wallet={wallet_name} ({keypair.pubkey()}) | sig={sig}")

        return jsonify({
            "signature": sig,
            "wallet":    wallet_name,
            "address":   str(keypair.pubkey()),
            "network":   network,
            "explorer":  f"https://solscan.io/tx/{sig}",
        })

    except Exception as e:
        logger.error(f"❌ Solana signing failed: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/send-sol", methods=["POST"])
def send_sol():
    """
    Simple SOL transfer from one wallet to another.
    Useful for funding wallets or withdrawing profits.

    Expected JSON body:
    {
        "wallet":    "trading",
        "network":   "mainnet",
        "to":        "RecipientPublicKeyBase58...",
        "amount":    0.01
    }
    """
    body = request.json
    if not body:
        return jsonify({"error": "Empty request body"}), 400

    wallet_name = body.get("wallet", "trading")
    network     = body.get("network", "mainnet")
    to_address  = body.get("to", "")
    amount_sol  = float(body.get("amount", 0))

    # ── Validate wallet ──
    if wallet_name not in SOL_WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403

    keypair = SOL_WALLETS[wallet_name]

    # ── Validate amount cap ──
    if amount_sol > MAX_SOL_VALUE:
        logger.warning(f"BLOCKED: SOL transfer {amount_sol} exceeds MAX_SOL_VALUE {MAX_SOL_VALUE}")
        return jsonify({"error": f"Amount {amount_sol} SOL exceeds max allowed {MAX_SOL_VALUE} SOL"}), 403

    if not to_address:
        return jsonify({"error": "Missing 'to' field"}), 400

    try:
        client = get_client(network)
        receiver = Pubkey.from_string(to_address)
        lamports = int(amount_sol * 1_000_000_000)  # 1 SOL = 1,000,000,000 lamports

        # Build transfer instruction
        ix = transfer(TransferParams(
            from_pubkey=keypair.pubkey(),
            to_pubkey=receiver,
            lamports=lamports,
        ))

        # Get latest blockhash
        blockhash_resp = client.get_latest_blockhash(commitment=Confirmed)
        recent_blockhash = blockhash_resp.value.blockhash

        # Build VersionedTransaction (modern Solana standard)
        msg = MessageV0.try_compile(
            payer=keypair.pubkey(),
            instructions=[ix],
            address_lookup_table_accounts=[],
            recent_blockhash=recent_blockhash,
        )
        tx = VersionedTransaction(msg, [keypair])

        # Send
        result = client.send_raw_transaction(
            bytes(tx),
            opts=TxOpts(skip_preflight=False, preflight_commitment=Confirmed)
        )
        sig = str(result.value)

        logger.info(f"✅ SOL sent | {amount_sol} SOL | {keypair.pubkey()} → {to_address} | sig={sig}")

        return jsonify({
            "signature": sig,
            "from":      str(keypair.pubkey()),
            "to":        to_address,
            "amount":    amount_sol,
            "lamports":  lamports,
            "explorer":  f"https://solscan.io/tx/{sig}",
        })

    except Exception as e:
        logger.error(f"❌ SOL transfer failed: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/simulate", methods=["POST"])
def simulate():
    """
    Simulate a pre-built transaction without broadcasting.
    Supports both base64 (legacy) and base58 (new Bitget format) transactions.
    Bot should always call this before /sign-transaction.

    Same body as /sign-transaction.
    """
    body = request.json
    wallet_name = body.get("wallet", "trading")
    network     = body.get("network", "mainnet")
    tx_data     = body.get("transaction", "")
    tx_format   = body.get("format", "base64")  # "base64" or "base58"

    logger.info(f"=== SIMULATE REQUEST ===")
    logger.info(f"Wallet: {wallet_name}")
    logger.info(f"Network: {network}")
    logger.info(f"Format: {tx_format}")
    logger.info(f"TX data length: {len(tx_data)}")
    logger.info(f"TX data (first 100 chars): {tx_data[:100]}")

    if wallet_name not in SOL_WALLETS:
        logger.error(f"Unknown wallet: {wallet_name}")
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403

    if not tx_data:
        logger.error("Missing 'transaction' field")
        return jsonify({"error": "Missing 'transaction' field"}), 400

    try:
        client = get_client(network)
        logger.info(f"RPC client created for {network}")
        
        # Decode transaction based on format
        logger.info(f"Attempting to decode transaction as {tx_format}...")
        if tx_format == "base58":
            tx_bytes = b58decode(tx_data)
            logger.info(f"Decoded base58 transaction: {len(tx_bytes)} bytes")
        else:
            # Default to base64
            tx_bytes = base64.b64decode(tx_data)
            logger.info(f"Decoded base64 transaction: {len(tx_bytes)} bytes")
        
        # Debug logging
        logger.info(f"First 20 bytes (hex): {tx_bytes[:20].hex()}")
        logger.info(f"Last 20 bytes (hex): {tx_bytes[-20:].hex()}")
        
        # Try to deserialize with better error handling
        logger.info("Attempting to deserialize as VersionedTransaction...")
        try:
            tx = VersionedTransaction.from_bytes(tx_bytes)
            logger.info("✅ Successfully deserialized as VersionedTransaction")
            logger.info(f"Message header: {tx.message.header}")
            logger.info(f"Account keys count: {len(tx.message.account_keys)}")
            logger.info(f"Instructions count: {len(tx.message.instructions)}")
        except Exception as e:
            logger.error(f"❌ VersionedTransaction.from_bytes failed: {e}")
            logger.error(f"Exception type: {type(e).__name__}")
            # Try alternative approach - maybe it's a legacy transaction
            try:
                from solders.transaction import Transaction
                logger.info("Attempting to deserialize as legacy Transaction...")
                tx = Transaction.from_bytes(tx_bytes)
                logger.info("✅ Successfully deserialized as legacy Transaction")
            except Exception as e2:
                logger.error(f"❌ Legacy Transaction.from_bytes also failed: {e2}")
                logger.error(f"Exception type: {type(e2).__name__}")
                raise e

        logger.info("Attempting to simulate transaction...")
        result = client.simulate_transaction(tx, sig_verify=False, commitment=Confirmed)
        logger.info(f"✅ Simulation completed successfully")
        logger.info(f"Units consumed: {result.value.units_consumed}")
        logger.info(f"Logs count: {len(result.value.logs) if result.value.logs else 0}")

        if result.value.err:
            logger.error(f"❌ Simulation returned error: {result.value.err}")
            return jsonify({"success": False, "error": str(result.value.err)}), 200

        return jsonify({
            "success":      True,
            "units_consumed": result.value.units_consumed,
            "logs":         result.value.logs,
        })

    except Exception as e:
        logger.error(f"❌ Simulation failed with exception: {e}")
        logger.error(f"Exception type: {type(e).__name__}")
        logger.error(f"Exception args: {e.args}")
        import traceback
        logger.error(f"Traceback: {traceback.format_exc()}")
        return jsonify({"success": False, "error": str(e)}), 200


@app.route("/balance", methods=["GET"])
def get_balance():
    """
    Get SOL balance for a wallet.
    GET /balance?wallet=trading&network=mainnet
    """
    wallet_name = request.args.get("wallet", "trading")
    network     = request.args.get("network", "mainnet")

    if wallet_name not in SOL_WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 404

    try:
        client = get_client(network)
        keypair = SOL_WALLETS[wallet_name]
        resp = client.get_balance(keypair.pubkey(), commitment=Confirmed)
        lamports = resp.value
        sol = lamports / 1_000_000_000

        return jsonify({
            "wallet":   wallet_name,
            "address":  str(keypair.pubkey()),
            "balance":  sol,
            "lamports": lamports,
            "network":  network,
        })
    except Exception as e:
        return jsonify({"error": str(e)}), 500


# ─────────────────────────────────────────────
# Jupiter API Integration
# ─────────────────────────────────────────────

@app.route("/jupiter/quote", methods=["GET"])
def jupiter_quote():
    """
    Get a swap quote from Jupiter API using /build endpoint.
    GET /jupiter/quote?wallet=trading&input_mint={mint}&output_mint={mint}&amount={lamports}
    
    Parameters:
        wallet: Wallet name (trading, yield, polymarket)
        input_mint: Token mint address to swap from
        output_mint: Token mint address to swap to
        amount: Amount in smallest units (lamports for SOL, base units for tokens)
        slippage_bps: Optional slippage tolerance in basis points (default 100 = 1%)
    
    Returns: Jupiter quote response with swap transaction
    """
    wallet_name = request.args.get("wallet", "trading")
    input_mint = request.args.get("input_mint")
    output_mint = request.args.get("output_mint")
    amount = request.args.get("amount")
    slippage_bps = request.args.get("slippage_bps", "100")  # Default 1%
    
    if wallet_name not in SOL_WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403
    
    if not input_mint or not output_mint or not amount:
        return jsonify({"error": "Missing required parameters: input_mint, output_mint, amount"}), 400
    
    try:
        keypair = SOL_WALLETS[wallet_name]
        wallet_pubkey = str(keypair.pubkey())
        
        # Build Jupiter quote URL using /build endpoint
        params = {
            "inputMint": input_mint,
            "outputMint": output_mint,
            "amount": amount,
            "slippageBps": slippage_bps,
            "userPublicKey": wallet_pubkey,
            "taker": wallet_pubkey,  # Taker is required for /build endpoint
            "onlyDirectRoutes": "false",
        }
        
        headers = {}
        if JUPITER_API_KEY:
            headers["x-api-key"] = JUPITER_API_KEY
        
        import requests
        response = requests.get(
            f"{JUPITER_BASE_URL}/swap/v2/build",
            params=params,
            headers=headers,
            timeout=10
        )
        
        if response.status_code == 429:
            return jsonify({"error": "Rate limited", "retryable": True}), 429
        
        if not response.ok:
            return jsonify({"error": f"Jupiter API error: {response.status_code}", "details": response.text}), response.status_code
        
        quote_data = response.json()
        logger.info(f"✅ Jupiter quote: {input_mint} → {output_mint}, amount={amount}")
        
        return jsonify(quote_data)
        
    except Exception as e:
        logger.error(f"❌ Jupiter quote failed: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/jupiter/execute", methods=["POST"])
def jupiter_execute():
    """
    Execute a signed Jupiter swap transaction.
    POST /jupiter/execute
    
    Body:
    {
        "wallet": "trading",
        "signed_transaction": "<base64_encoded_signed_transaction>",
        "request_id": "<request_id_from_quote>"
    }
    
    Returns: Execution result with transaction signature
    """
    body = request.json
    if not body:
        return jsonify({"error": "Empty request body"}), 400
    
    wallet_name = body.get("wallet", "trading")
    signed_tx = body.get("signed_transaction")
    request_id = body.get("request_id")
    
    if wallet_name not in SOL_WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403
    
    if not signed_tx:
        return jsonify({"error": "Missing 'signed_transaction' field"}), 400
    
    try:
        headers = {}
        if JUPITER_API_KEY:
            headers["x-api-key"] = JUPITER_API_KEY
        
        payload = {
            "signedTransaction": signed_tx,
        }
        if request_id:
            payload["requestId"] = request_id
        
        import requests
        response = requests.post(
            f"{JUPITER_BASE_URL}/swap/v2/execute",
            json=payload,
            headers=headers,
            timeout=30
        )
        
        if response.status_code == 429:
            return jsonify({"error": "Rate limited", "retryable": True}), 429
        
        if not response.ok:
            return jsonify({"error": f"Jupiter execute error: {response.status_code}", "details": response.text}), response.status_code
        
        result = response.json()
        logger.info(f"✅ Jupiter execute: wallet={wallet_name}, result={result}")
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"❌ Jupiter execute failed: {e}")
        return jsonify({"error": str(e)}), 500


@app.route("/jupiter/swap", methods=["POST"])
def jupiter_swap():
    """
    Complete Jupiter swap flow: quote → sign → execute.
    POST /jupiter/swap
    
    Body:
    {
        "wallet": "trading",
        "input_mint": "So11111111111111111111111111111111111111112",
        "output_mint": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        "amount": "50000000",  // 0.05 SOL in lamports
        "slippage_bps": "100"  // Optional, default 1%
    }
    
    Returns: Complete swap result with transaction signature
    """
    body = request.json
    if not body:
        return jsonify({"error": "Empty request body"}), 400
    
    wallet_name = body.get("wallet", "trading")
    input_mint = body.get("input_mint")
    output_mint = body.get("output_mint")
    amount = body.get("amount")
    slippage_bps = body.get("slippage_bps", "100")
    
    if wallet_name not in SOL_WALLETS:
        return jsonify({"error": f"Unknown wallet: {wallet_name}"}), 403
    
    if not input_mint or not output_mint or not amount:
        return jsonify({"error": "Missing required parameters: input_mint, output_mint, amount"}), 400
    
    try:
        keypair = SOL_WALLETS[wallet_name]
        wallet_pubkey = str(keypair.pubkey())
        
        # Step 1: Get quote from Jupiter using /build endpoint
        logger.info(f"Step 1: Getting Jupiter quote for {input_mint} → {output_mint}")
        quote_params = {
            "inputMint": input_mint,
            "outputMint": output_mint,
            "amount": amount,
            "slippageBps": slippage_bps,
            "userPublicKey": wallet_pubkey,
            "taker": wallet_pubkey,  # Taker is required for /build endpoint
            "onlyDirectRoutes": "false",
        }
        
        headers = {}
        if JUPITER_API_KEY:
            headers["x-api-key"] = JUPITER_API_KEY
        
        import requests
        quote_response = requests.get(
            f"{JUPITER_BASE_URL}/swap/v2/build",
            params=quote_params,
            headers=headers,
            timeout=10
        )
        
        if quote_response.status_code == 429:
            return jsonify({"error": "Rate limited", "retryable": True}), 429
        
        if not quote_response.ok:
            return jsonify({"error": f"Jupiter quote error: {quote_response.status_code}", "details": quote_response.text}), quote_response.status_code
        
        quote_data = quote_response.json()
        
        logger.info(f"✅ Quote received, outAmount={quote_data.get('outAmount')}")
        
        # Step 2: Deserialize Jupiter's pre-built versioned transaction
        logger.info("Step 2: Deserializing Jupiter's versioned transaction")
        raw_bytes = base64.b64decode(quote_data["swapTransaction"])
        jupiter_tx = VersionedTransaction.from_bytes(raw_bytes)
        
        # Step 3: Re-sign with your keypair (message stays intact, ALTs preserved)
        logger.info("Step 3: Signing transaction")
        tx = VersionedTransaction(jupiter_tx.message, [keypair])
        logger.info("✅ Transaction signed")
        
        # Step 4: Send the transaction directly to Solana RPC
        logger.info("Step 4: Sending transaction to Solana")
        client = get_client("mainnet")
        
        result = client.send_raw_transaction(
            bytes(tx),
            opts=TxOpts(skip_preflight=False, preflight_commitment=Confirmed)
        )
        
        sig = str(result.value)
        logger.info(f"✅ Transaction sent: {sig}")
        
        return jsonify({
            "success": True,
            "signature": sig,
            "quote": {
                "inAmount": quote_data.get("inAmount"),
                "outAmount": quote_data.get("outAmount"),
                "inputMint": quote_data.get("inputMint"),
                "outputMint": quote_data.get("outputMint"),
                "priceImpactPct": quote_data.get("priceImpactPct"),
            },
            "explorer": f"https://solscan.io/tx/{sig}",
        })
        
    except Exception as e:
        logger.error(f"❌ Jupiter swap failed: {e}")
        import traceback
        logger.error(f"Traceback: {traceback.format_exc()}")
        return jsonify({"error": str(e)}), 500


# ─────────────────────────────────────────────
# 8. Run — localhost only, port 8766
#    (EVM signer is on 8765, Solana on 8766)
# ─────────────────────────────────────────────
if __name__ == "__main__":
    logger.info("🔐 Solana Signer Service starting on localhost:8766")
    logger.info("⚠️  Private keys loaded in memory — never returned via API")
    app.run(host="127.0.0.1", port=8766, debug=False)
