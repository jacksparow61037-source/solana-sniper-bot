#!/usr/bin/env python3
"""
Solana Sniper Bot – Main Engine
================================
Multi-DEX price scanner, honeypot detector, and trade execution via Jupiter API.
Async architecture built on asyncio + httpx.
"""

from __future__ import annotations

import asyncio
import logging
import os
import sys
import time
import traceback
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path
from typing import Any, Dict, List, Optional, Set

import httpx
import yaml
from base58 import b58decode
from base64 import b64decode

from solders.keypair import Keypair  # type: ignore[import-untyped]
from solders.pubkey import Pubkey  # type: ignore[import-untyped]
from solana.rpc.async_api import AsyncClient  # type: ignore[import-untyped]
from solana.rpc.commitment import Confirmed  # type: ignore[import-untyped]
from solana.rpc.types import TokenAccountOpts  # type: ignore[import-untyped]

# ---------------------------------------------------------------------------
# Logging
# ---------------------------------------------------------------------------
logger = logging.getLogger("solana-sniper.bot")


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------
class SniperError(Exception):
    """Base exception for the bot."""


class RpcError(SniperError):
    """RPC communication failure."""


class HoneypotDetected(SniperError):
    """Token flagged as a potential honeypot / scam."""


class InsufficientLiquidity(SniperError):
    """Pool has too little liquidity to trade safely."""


class TradeExecutionError(SniperError):
    """Trade failed on-chain."""


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------
@dataclass
class TokenInfo:
    mint: str
    symbol: str = ""
    name: str = ""
    decimals: int = 9
    freeze_authority: Optional[str] = None
    mint_authority: Optional[str] = None
    is_mutable: bool = True
    supply: int = 0
    holders_count: int = 0
    top_holder_pct: float = 0.0
    created_at: float = 0.0


@dataclass
class PoolInfo:
    dex: str
    pair_address: str
    base_mint: str
    quote_mint: str
    base_reserve: Decimal = Decimal("0")
    quote_reserve: Decimal = Decimal("0")
    liquidity_usd: Decimal = Decimal("0")
    price_usd: Decimal = Decimal("0")
    volume_24h_usd: Decimal = Decimal("0")


@dataclass
class TradeResult:
    success: bool
    tx_signature: Optional[str] = None
    error: Optional[str] = None
    input_amount_sol: Decimal = Decimal("0")
    output_amount_tokens: Decimal = Decimal("0")
    price_impact_pct: Decimal = Decimal("0")
    fee_sol: Decimal = Decimal("0")


# ---------------------------------------------------------------------------
# Config Loader
# ---------------------------------------------------------------------------
def load_config(path: str = "config.yaml") -> Dict[str, Any]:
    """Load YAML configuration with environment-variable overrides."""
    config_path = Path(path)
    if not config_path.exists():
        raise FileNotFoundError(f"Config file not found: {config_path}")

    with open(config_path, "r") as fh:
        cfg: Dict[str, Any] = yaml.safe_load(fh)

    # Allow env-var overrides for secrets
    if os.getenv("SOLANA_RPC_URL"):
        cfg.setdefault("rpc", {})["primary"] = os.getenv("SOLANA_RPC_URL")
    if os.getenv("SOLANA_PRIVATE_KEY"):
        cfg.setdefault("wallet", {})["private_key_env"] = os.getenv("SOLANA_PRIVATE_KEY")
    return cfg


# ---------------------------------------------------------------------------
# Wallet helpers
# ---------------------------------------------------------------------------
def load_keypair(cfg: Dict[str, Any]) -> Keypair:
    """Load a Solana Keypair from config or environment."""
    wallet_cfg = cfg.get("wallet", {})

    # 1. Raw private key from env var
    pk_env = wallet_cfg.get("private_key_env") or os.getenv("SOLANA_PRIVATE_KEY")
    if pk_env:
        try:
            secret = b58decode(pk_env)
            if len(secret) == 64:
                return Keypair.from_bytes(secret)
            return Keypair.from_bytes(secret[:32])
        except Exception as exc:
            raise SniperError(f"Invalid SOLANA_PRIVATE_KEY: {exc}") from exc

    # 2. Keypair file
    kp_path = Path(wallet_cfg.get("keypair_path", "~/.config/solana/id.json")).expanduser()
    if kp_path.exists():
        raw = kp_path.read_bytes()
        try:
            return Keypair.from_bytes(bytes(json.loads(raw)))
        except Exception:
            return Keypair.from_bytes(raw)

    raise SniperError("No valid keypair found. Set SOLANA_PRIVATE_KEY or place id.json.")


# ---------------------------------------------------------------------------
# RPC Client
# ---------------------------------------------------------------------------
class RpcManager:
    """Round-robin RPC client with automatic failover."""

    def __init__(self, cfg: Dict[str, Any]) -> None:
        rpc_cfg = cfg.get("rpc", {})
        self._urls = [rpc_cfg["primary"], *rpc_cfg.get("fallbacks", [])]
        self._commitment = rpc_cfg.get("commitment", "confirmed")
        self._timeout = rpc_cfg.get("timeout_secs", 30)
        self._index = 0
        self._client: Optional[AsyncClient] = None
        self._http = httpx.AsyncClient(timeout=self._timeout)

    @property
    def client(self) -> AsyncClient:
        if self._client is None:
            raise RpcError("RpcManager not started. Call `await manager.start()`.")
        return self._client

    async def start(self) -> None:
        self._client = AsyncClient(self._urls[self._index], commitment=Confirmed)

    async def close(self) -> None:
        if self._client:
            await self._client.close()
        await self._http.aclose()

    def _rotate(self) -> None:
        self._index = (self._index + 1) % len(self._urls)
        logger.warning("Rotating RPC endpoint → %s", self._urls[self._index])

    async def get_token_supply(self, mint: str) -> dict:
        """Fetch token supply info."""
        for attempt in range(3):
            try:
                resp = await self._client.get_token_supply(Pubkey.from_string(mint))
                return resp.value  # type: ignore[return-value]
            except Exception as exc:
                logger.warning("get_token_supply attempt %d failed: %s", attempt + 1, exc)
                self._rotate()
        raise RpcError(f"Failed to get token supply for {mint}")

    async def get_account_info(self, pubkey: str) -> dict:
        """Get raw account info."""
        resp = await self._client.get_account_info(Pubkey.from_string(pubkey))
        if resp.value is None:
            raise RpcError(f"Account {pubkey} not found or unfunded.")
        return resp.value  # type: ignore[return-value]


# ---------------------------------------------------------------------------
# Honeypot Detector
# ---------------------------------------------------------------------------
class HoneypotDetector:
    """On-chain checks to flag potential honeypot / scam tokens."""

    def __init__(self, rpc: RpcManager, cfg: Dict[str, Any]) -> None:
        self._rpc = rpc
        self._risk = cfg.get("risk", {}).get("honeypot", {})

    async def analyze(self, mint: str) -> TokenInfo:
        info = TokenInfo(mint=mint)

        # --- Fetch account data for the mint ---
        try:
            acct = await self._rpc.get_account_info(mint)
        except RpcError as exc:
            raise HoneypotDetected(f"Cannot read mint account {mint}: {exc}") from exc

        data_b64 = acct.get("data", [None, ""])
        raw_data = data_b64[0] if isinstance(data_b64, list) else data_b64
        if not raw_data:
            raise HoneypotDetected("Mint account has no data – likely not a token.")

        raw = b64decode(raw_data)

        # --- Parse SPL Token Mint layout ---
        # Layout:  |mintAuthority(32)|supply(8)|decimals(1)|isInitialized(1)|freezeAuthority(32→option)|
        def _pubkey_from_bytes(b: bytes) -> Optional[str]:
            if b == b"\x00" * 32:
                return None
            return str(Pubkey.from_bytes(b))

        info.mint_authority = _pubkey_from_bytes(raw[0:32]) if self._risk.get("check_mint_authority") else None
        info.supply = int.from_bytes(raw[36:44], "little")  # u64 supply at offset 36
        info.decimals = raw[44]

        # freeze authority at offset 45+1 = 46 (after isInitialized flag), option<Pubkey>
        if self._risk.get("check_freeze_authority"):
            try:
                # The freeze authority is an Option<Pubkey>: 4 bytes COption tag + 32 bytes pubkey
                freeze_tag = raw[45:49]
                if freeze_tag[0] == 1:  # Some
                    info.freeze_authority = _pubkey_from_bytes(raw[49:81])
                    raise HoneypotDetected(
                        f"Token {mint} has an active freeze authority: {info.freeze_authority}"
                    )
            except HoneypotDetected:
                raise
            except (IndexError, Exception):
                pass

        # Flag if mint authority still active (can mint new tokens = rug risk)
        if info.mint_authority:
            logger.warning(
                "⚠️  Token %s still has active mint authority %s — possible rug risk",
                mint, info.mint_authority,
            )

        try:
            supply_info = await self._rpc.get_token_supply(mint)
            info.supply = int(supply_info.get("amount", info.supply))
            info.decimals = supply_info.get("decimals", info.decimals)
        except Exception:
            pass

        return info


# ---------------------------------------------------------------------------
# Price Scanner (Multi-DEX)
# ---------------------------------------------------------------------------
class PriceScanner:
    """Query multiple DEXes for best price on a token pair."""

    JUPITER_QUOTE = "https://quote-api.jup.ag/v6/quote"
    RAYDIUM_PAIRS = "https://api.raydium.io/v2/main/pairs"
    ORCA_POOLS = "https://api.mainnet.orca.so/v1/pools"

    def __init__(self, rpc: RpcManager, cfg: Dict[str, Any], http: Optional[httpx.AsyncClient] = None) -> None:
        self._rpc = rpc
        self._dex_cfg = cfg.get("dexes", {})
        self._http = http or httpx.AsyncClient(timeout=15.0)

    async def close(self) -> None:
        await self._http.aclose()

    async def get_jupiter_quote(
        self,
        input_mint: str,
        output_mint: str,
        amount_lamports: int,
        slippage_bps: int = 100,
    ) -> Optional[Dict[str, Any]]:
        """Fetch a Jupiter swap quote."""
        params = {
            "inputMint": input_mint,
            "outputMint": output_mint,
            "amount": str(amount_lamports),
            "slippageBps": slippage_bps,
        }
        try:
            resp = await self._http.get(self.JUPITER_QUOTE, params=params)
            resp.raise_for_status()
            data = resp.json()
            if not data.get("routes"):
                logger.debug("Jupiter returned no routes for %s → %s", input_mint, output_mint)
                return None
            return data
        except Exception as exc:
            logger.error("Jupiter quote error: %s", exc)
            return None

    async def get_raydium_pairs(
        self, base_mint: Optional[str] = None
    ) -> List[Dict[str, Any]]:
        """Fetch Raydium pool list, optionally filtered by base mint."""
        try:
            resp = await self._http.get(self.RAYDIUM_PAIRS)
            resp.raise_for_status()
            pairs: List[Dict[str, Any]] = resp.json()
            if base_mint:
                pairs = [p for p in pairs if p.get("baseMint") == base_mint]
            return pairs
        except Exception as exc:
            logger.error("Raydium API error: %s", exc)
            return []

    async def get_orca_pools(self) -> List[Dict[str, Any]]:
        """Fetch Orca whirlpools."""
        try:
            resp = await self._http.get(self.ORCA_POOLS)
            resp.raise_for_status()
            return resp.json()
        except Exception as exc:
            logger.error("Orca API error: %s", exc)
            return []

    async def scan_pools(self, token_mint: str) -> List[PoolInfo]:
        """Return all known liquidity pools for a token mint."""
        pools: List[PoolInfo] = []

        # --- Raydium ---
        if self._dex_cfg.get("raydium", {}).get("enabled"):
            raydium_pairs = await self.get_raydium_pairs(token_mint)
            for p in raydium_pairs:
                pools.append(
                    PoolInfo(
                        dex="raydium",
                        pair_address=p.get("ammId", ""),
                        base_mint=p.get("baseMint", ""),
                        quote_mint=p.get("quoteMint", ""),
                        base_reserve=Decimal(str(p.get("baseReserve", 0))),
                        quote_reserve=Decimal(str(p.get("quoteReserve", 0))),
                        liquidity_usd=Decimal(str(p.get("liquidity", 0))),
                        price_usd=Decimal(str(p.get("price", 0))),
                    )
                )

        # --- Orca ---
        if self._dex_cfg.get("orca", {}).get("enabled"):
            orca_pools = await self.get_orca_pools()
            for o in orca_pools:
                token_a = o.get("tokenA", {}).get("mint", "")
                token_b = o.get("tokenB", {}).get("mint", "")
                if token_mint in (token_a, token_b):
                    pools.append(
                        PoolInfo(
                            dex="orca",
                            pair_address=o.get("address", ""),
                            base_mint=token_a,
                            quote_mint=token_b,
                            liquidity_usd=Decimal(str(o.get("liquidity", 0))),
                            volume_24h_usd=Decimal(str(o.get("volume", {}).get("day", 0))),
                        )
                    )

        return pools

    async def best_price(
        self, input_mint: str, output_mint: str, amount_lamports: int, slippage_bps: int
    ) -> Optional[Dict[str, Any]]:
        """Find the best price across DEXes via Jupiter (aggregator)."""
        return await self.get_jupiter_quote(input_mint, output_mint, amount_lamports, slippage_bps)


# ---------------------------------------------------------------------------
# Trade Executor
# ---------------------------------------------------------------------------
class TradeExecutor:
    """Execute swaps via Jupiter API (v6)."""

    JUPITER_SWAP = "https://quote-api.jup.ag/v6/swap"
    WSOL_MINT = "So11111111111111111111111111111111111111112"

    def __init__(
        self,
        keypair: Keypair,
        rpc: RpcManager,
        scanner: PriceScanner,
        cfg: Dict[str, Any],
        http: Optional[httpx.AsyncClient] = None,
    ) -> None:
        self._keypair = keypair
        self._rpc = rpc
        self._scanner = scanner
        self._http = http or httpx.AsyncClient(timeout=30.0)
        self._trade_cfg = cfg.get("trade", {})
        self._risk_cfg = cfg.get("risk", {})

    async def close(self) -> None:
        await self._http.aclose()

    async def _get_quote(self, input_mint: str, output_mint: str, lamports: int) -> dict:
        slippage = self._trade_cfg.get("slippage_bps", 100)
        quote = await self._scanner.best_price(input_mint, output_mint, lamports, slippage)
        if not quote:
            raise TradeExecutionError("No routes available for swap.")
        return quote

    async def execute_swap(
        self,
        input_mint: str,
        output_mint: str,
        amount_sol: Decimal,
    ) -> TradeResult:
        """Execute a swap from input_mint → output_mint."""
        lamports = int(amount_sol * Decimal("1_000_000_000"))

        # --- Pre-trade checks ---
        if lamports < 1_000_000:
            raise TradeExecutionError("Amount too small.")

        quote = await self._get_quote(input_mint, output_mint, lamports)
        route = quote["routes"][0]

        price_impact = Decimal(str(route.get("priceImpactPct", 0)))
        max_impact = Decimal(str(self._risk_cfg.get("max_price_impact_pct", 15.0)))
        if price_impact > max_impact:
            raise TradeExecutionError(
                f"Price impact {price_impact:.2f}% exceeds max {max_impact}%"
            )

        # Build swap transaction via Jupiter
        swap_payload = {
            "quoteResponse": quote,
            "userPublicKey": str(self._keypair.pubkey()),
            "wrapAndUnwrapSol": True,
            "dynamicComputeUnitLimit": True,
            "prioritizationFeeLamports": self._trade_cfg.get("priority_fee_lamports", 100_000),
        }

        try:
            resp = await self._http.post(
                self.JUPITER_SWAP,
                json=swap_payload,
            )
            resp.raise_for_status()
            swap_data = resp.json()
        except Exception as exc:
            raise TradeExecutionError(f"Jupiter swap API error: {exc}") from exc

        swap_tx_b64 = swap_data.get("swapTransaction")
        if not swap_tx_b64:
            raise TradeExecutionError("No swapTransaction in Jupiter response.")

        # Deserialize, sign, and send
        try:
            from solders.transaction import VersionedTransaction  # type: ignore[import-untyped]

            raw_tx = b64decode(swap_tx_b64)
            tx = VersionedTransaction.from_bytes(raw_tx)
            # Sign with our keypair
            tx.sign([self._keypair])

            sig = await self._rpc.client.send_raw_transaction(
                bytes(tx),
                opts={"skip_preflight": False, "max_retries": 3},
            )
            tx_sig = str(sig.value)

            # Confirm
            timeout = self._trade_cfg.get("confirmation_timeout_secs", 45)
            await self._confirm_transaction(tx_sig, timeout)

            # Derive output amount from route
            out_amount = Decimal(str(route.get("outAmount", 0)))

            logger.info("✅ Swap confirmed: %s", tx_sig)
            return TradeResult(
                success=True,
                tx_signature=tx_sig,
                input_amount_sol=amount_sol,
                output_amount_tokens=out_amount / Decimal(str(10 ** (route.get("outDecimals", 9) or 9))),
                price_impact_pct=price_impact,
                fee_sol=Decimal("0.000005"),  # approximate
            )

        except Exception as exc:
            logger.error("Swap execution failed: %s\n%s", exc, traceback.format_exc())
            return TradeResult(success=False, error=str(exc))

    async def _confirm_transaction(self, signature: str, timeout_secs: int) -> None:
        """Poll until the transaction is confirmed or timeout."""
        start = time.monotonic()
        while time.monotonic() - start < timeout_secs:
            try:
                resp = await self._rpc.client.get_signature_statuses([signature])
                statuses = resp.value
                if statuses and statuses[0] is not None:
                    if statuses[0].confirmation_status:
                        return
                    if hasattr(statuses[0], "err") and statuses[0].err:
                        raise TradeExecutionError(f"Transaction failed: {statuses[0].err}")
            except TradeExecutionError:
                raise
            except Exception:
                pass
            await asyncio.sleep(1.0)
        raise TradeExecutionError(f"Transaction {signature} not confirmed within {timeout_secs}s")


# ---------------------------------------------------------------------------
# Bot Orchestrator
# ---------------------------------------------------------------------------
class SniperBot:
    """Top-level bot that wires together scanner, honeypot, and executor."""

    SOL_MINT = "So11111111111111111111111111111111111111112"

    def __init__(self, config_path: str = "config.yaml") -> None:
        self._cfg = load_config(config_path)
        self._rpc = RpcManager(self._cfg)
        self._honeypot = HoneypotDetector(self._rpc, self._cfg)
        self._scanner = PriceScanner(self._rpc, self._cfg)
        self._keypair: Optional[Keypair] = None
        self._executor: Optional[TradeExecutor] = None
        self._running = False

        # Setup logging
        log_cfg = self._cfg.get("logging", {})
        logging.basicConfig(
            level=getattr(logging, log_cfg.get("level", "INFO")),
            format=log_cfg.get("format", "%(asctime)s | %(levelname)-8s | %(name)s | %(message)s"),
            handlers=[
                logging.StreamHandler(sys.stdout),
                logging.FileHandler(log_cfg.get("file", "logs/bot.log")) if log_cfg.get("file") else logging.NullHandler(),
            ],
        )

    async def start(self) -> None:
        """Initialize connections and load wallet."""
        logger.info("🚀 Starting Solana Sniper Bot...")
        await self._rpc.start()

        self._keypair = load_keypair(self._cfg)
        logger.info("Wallet loaded: %s", self._keypair.pubkey())

        self._executor = TradeExecutor(self._keypair, self._rpc, self._scanner, self._cfg)
        self._running = True
        logger.info("Bot initialized and ready.")

    async def stop(self) -> None:
        """Graceful shutdown."""
        logger.info("Shutting down...")
        self._running = False
        await self._scanner.close()
        if self._executor:
            await self._executor.close()
        await self._rpc.close()
        logger.info("Bot stopped.")

    async def snipe(self, token_mint: str, amount_sol: Decimal) -> TradeResult:
        """Run full snipe pipeline: detect → scan pools → execute."""
        if not self._executor:
            raise SniperError("Bot not started. Call `await bot.start()` first.")

        logger.info("🔍 Analyzing token: %s", token_mint)

        # 1. Honeypot check
        try:
            info = await self._honeypot.analyze(token_mint)
            logger.info(
                "Token: %s | supply=%s | freeze=%s | mint_auth=%s",
                token_mint, info.supply, info.freeze_authority, info.mint_authority,
            )
        except HoneypotDetected as exc:
            logger.error("🛑 Honeypot detected: %s", exc)
            raise

        # 2. Scan pools
        pools = await self._scanner.scan_pools(token_mint)
        if not pools:
            logger.warning("No liquidity pools found for %s", token_mint)
            raise InsufficientLiquidity(f"No pools for {token_mint}")

        for pool in pools:
            logger.info(
                "Pool: %s | DEX=%s | liquidity=$%s | price=$%s",
                pool.pair_address, pool.dex, pool.liquidity_usd, pool.price_usd,
            )

        # 3. Execute swap (SOL → token)
        result = await self._executor.execute_swap(
            input_mint=self.SOL_MINT,
            output_mint=token_mint,
            amount_sol=amount_sol,
        )
        return result

    async def run_forever(self) -> None:
        """Keep the bot alive (used with external scanner)."""
        logger.info("Bot running – press Ctrl+C to stop.")
        try:
            while self._running:
                await asyncio.sleep(1)
        except KeyboardInterrupt:
            logger.info("Interrupted by user.")
        finally:
            await self.stop()


# ---------------------------------------------------------------------------
# CLI Entry Point
# ---------------------------------------------------------------------------
async def main() -> None:
    import argparse

    parser = argparse.ArgumentParser(description="Solana Sniper Bot")
    parser.add_argument("--config", default="config.yaml", help="Path to config.yaml")
    sub = parser.add_subparsers(dest="command")

    snipe_parser = sub.add_parser("snipe", help="Snipe a token")
    snipe_parser.add_argument("mint", help="Token mint address")
    snipe_parser.add_argument("--amount", type=float, default=1.0, help="SOL amount")

    sub.add_parser("run", help="Run bot in watch mode")

    args = parser.parse_args()

    bot = SniperBot(config_path=args.config)
    await bot.start()

    try:
        if args.command == "snipe":
            result = await bot.snipe(args.mint, Decimal(str(args.amount)))
            if result.success:
                print(f"✅ Snipe successful! TX: {result.tx_signature}")
                print(f"   Input: {result.input_amount_sol} SOL")
                print(f"   Output: {result.output_amount_tokens} tokens")
                print(f"   Price Impact: {result.price_impact_pct}%")
            else:
                print(f"❌ Snipe failed: {result.error}")
                sys.exit(1)
        elif args.command == "run":
            await bot.run_forever()
        else:
            parser.print_help()
    finally:
        await bot.stop()


if __name__ == "__main__":
    asyncio.run(main())
