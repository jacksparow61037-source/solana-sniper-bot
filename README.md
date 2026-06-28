# ⚡ Solana Sniper Bot

<div align="center">

![Python](https://img.shields.io/badge/Python-3.10+-3776AB?style=for-the-badge&logo=python&logoColor=white)
![Solana](https://img.shields.io/badge/Solana-9945FF?style=for-the-badge&logo=solana&logoColor=white)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)
![Async](https://img.shields.io/badge/asyncio-powered-orange?style=for-the-badge)

**High-performance Solana trading bot with multi-DEX scanning, honeypot detection, and auto-sniping.**

</div>

---

## ✨ Features

- 🔍 **Multi-DEX scanner** — monitors Raydium, Orca & Jupiter for new pairs
- 🍯 **Honeypot detection** — checks freeze authority, mint authority, and sell simulation
- ⚡ **Fast execution** — async architecture via Jupiter swap API
- 🛡️ **Risk controls** — configurable slippage, position caps, blacklists
- 📊 **Liquidity filters** — only acts on pools above a USD threshold
- 🔔 **Real-time alerts** — candidate tokens emitted to your handler

## 🏗️ Architecture

```
┌──────────────┐     ┌──────────────┐     ┌──────────────┐
│  PairScanner │────▶│  SafetyCheck │────▶│  TradeEngine │
│ (scanner.py) │     │  (honeypot)  │     │   (bot.py)   │
└──────────────┘     └──────────────┘     └──────────────┘
       │                                          │
       ▼                                          ▼
  DexScreener                              Jupiter Swap API
  Raydium API                              Solana RPC
```

## 📦 Installation

```bash
git clone https://github.com/jacksparow61037-source/solana-sniper-bot.git
cd solana-sniper-bot
pip install -r requirements.txt
cp config.yaml config.local.yaml   # edit your wallet + RPC
```

## ⚙️ Configuration

Edit `config.yaml`:

```yaml
rpc:
  endpoint: "https://api.mainnet-beta.solana.com"
wallet:
  keypair_path: "~/.config/solana/id.json"
risk:
  max_position_sol: 0.5
  slippage_bps: 100
scanner:
  min_liquidity_usd: 10000
  poll_interval: 10
```

## 🚀 Usage

```bash
# Run the scanner only (dry run)
python scanner.py

# Run the full bot
python bot.py --config config.local.yaml
```

## 🧪 Safety Checks

Before any buy, the bot verifies:

| Check | Description |
|-------|-------------|
| Freeze authority | Token must not be freezable |
| Mint authority | No open mint (anti-rug) |
| Liquidity | Pool ≥ configured USD floor |
| Sell simulation | Token must be sellable (anti-honeypot) |
| Holder concentration | Top holder share below threshold |

## ⚠️ Disclaimer

This software is for **educational purposes**. Trading crypto involves substantial risk. Use at your own risk; the authors are not responsible for any financial losses.

## 📄 License

MIT
