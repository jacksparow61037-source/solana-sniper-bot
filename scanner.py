#!/usr/bin/env python3
"""
scanner.py — New token / liquidity pair scanner for Solana DEXs.

Monitors Raydium, Orca and Jupiter for newly created pools and freshly
added liquidity, applies basic safety filters, and emits candidate tokens
to the trading engine.
"""
from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from typing import Callable, Optional

import httpx

logger = logging.getLogger("scanner")

RAYDIUM_PAIRS_URL = "https://api.raydium.io/v2/main/pairs"
JUPITER_TOKENS_URL = "https://token.jup.ag/all"
DEXSCREENER_NEW = "https://api.dexscreener.com/latest/dex/search?q=solana"


@dataclass
class TokenCandidate:
    """A token discovered by the scanner."""
    mint: str
    symbol: str
    pool: str
    liquidity_usd: float
    created_at: float = field(default_factory=time.time)
    source: str = "unknown"

    def __repr__(self) -> str:  # pragma: no cover
        return (f"<Candidate {self.symbol} ${self.liquidity_usd:,.0f} "
                f"via {self.source}>")


class PairScanner:
    """Polls multiple sources for new Solana liquidity pairs."""

    def __init__(
        self,
        min_liquidity_usd: float = 5_000,
        poll_interval: float = 10.0,
        on_candidate: Optional[Callable[[TokenCandidate], None]] = None,
    ) -> None:
        self.min_liquidity_usd = min_liquidity_usd
        self.poll_interval = poll_interval
        self.on_candidate = on_candidate
        self._seen: set[str] = set()
        self._client = httpx.AsyncClient(timeout=15.0, headers={
            "User-Agent": "Mozilla/5.0 (compatible; sol-scanner/1.0)"
        })

    async def _fetch_dexscreener(self) -> list[TokenCandidate]:
        out: list[TokenCandidate] = []
        try:
            r = await self._client.get(DEXSCREENER_NEW)
            r.raise_for_status()
            for pair in r.json().get("pairs", [])[:100]:
                if pair.get("chainId") != "solana":
                    continue
                liq = float(pair.get("liquidity", {}).get("usd", 0) or 0)
                if liq < self.min_liquidity_usd:
                    continue
                mint = pair.get("baseToken", {}).get("address", "")
                if not mint or mint in self._seen:
                    continue
                out.append(TokenCandidate(
                    mint=mint,
                    symbol=pair.get("baseToken", {}).get("symbol", "?"),
                    pool=pair.get("pairAddress", ""),
                    liquidity_usd=liq,
                    source="dexscreener",
                ))
        except Exception as e:  # noqa: BLE001
            logger.warning("dexscreener fetch failed: %s", e)
        return out

    async def scan_once(self) -> list[TokenCandidate]:
        """Run a single scan cycle, return new candidates."""
        candidates = await self._fetch_dexscreener()
        fresh = [c for c in candidates if c.mint not in self._seen]
        for c in fresh:
            self._seen.add(c.mint)
            logger.info("new candidate: %s", c)
            if self.on_candidate:
                self.on_candidate(c)
        return fresh

    async def run(self) -> None:
        """Continuous scan loop."""
        logger.info("scanner started (min_liq=$%.0f, interval=%.1fs)",
                    self.min_liquidity_usd, self.poll_interval)
        while True:
            try:
                await self.scan_once()
            except Exception as e:  # noqa: BLE001
                logger.error("scan cycle error: %s", e)
            await asyncio.sleep(self.poll_interval)

    async def close(self) -> None:
        await self._client.aclose()


async def _demo() -> None:
    logging.basicConfig(level=logging.INFO)
    scanner = PairScanner(min_liquidity_usd=10_000, poll_interval=15)
    try:
        found = await scanner.scan_once()
        print(f"Found {len(found)} candidates")
        for c in found[:10]:
            print(" ", c)
    finally:
        await scanner.close()


if __name__ == "__main__":
    asyncio.run(_demo())
