# demonhat Auditing Portfolio
This is my Audit portfolio collecting the contests I participated in and my engagements in Web3 security.


## About demonhat
I am a smart contract auditor with experience across major web3 security platforms and real-world protocol reviews. I combine public contest performance and private-audit experience. Also, worked as a Full-time security Engineer at Octane-Security.

- 20+ private audit at Octane Security.
- 10+ public audit contests on Code4rena, Cantina, and CodeHawks.
- Found more than 30+ confirmed H/Ms in public contests.
- Worked with Octane Security as a Fulltime Security Researcher.
- Private firms worked with: Octane Security, Pashov Group, BurraSec, Valsec Security. 

## Languages
- Solidity
- Rust
- Golang
- C++
- Move
- ZK

## Expertise 
I've audited projects in the following categories:

- Lending and Borrowing
- Synthetic tokens
- Vaults and Yield Aggregators
- AMMs (Automated Market Makers)
- Vesting
- Staking
- Launchpads

And a lot more..


This is a portfolio of my profile on [Cantina](https://cantina.xyz/)

I do contests on different platforms like [code4rena](https://code4rena.com/) and [Cantina](https://www.sherlock.xyz/), and bug bounty reports via [HackenProof](https://hackenproof.com/).


## Audit Contests

|Contest|Description|Findings|Rank|
|:------|:----------|:-------|:--:|
|[XRP LEDGER](https://github.com/sherlock-audit/2026-04-xrp-ledger-april-2026)|XRPL — AMM, MPT, Vaults, Lending, Delegation|[2 H, 3 M](Contests/2026-04-xrp-ledger.md)|6th|
|[RAINDROPS]()|Solana|private contest|3rd|
|[IGNITE-LABS]()|LB-Pair-AMM-DLMM| [3 C, 3 H, 7 M, 5 L](Contests/2025-12-IgniteLabs.md)|- |
|[RESERVE](https://cantina.xyz/competitions/efb6f308-f13b-4110-aff8-0d67181608dd/leaderboard)|Revert Lend — V3Vault lending / daily throttle|[1 M](Contests/2026-03-reserve.md)|4th|
|[Sui Finance](https://github.com/sherlock-audit/2026-03-currentsui-contest-march-2026)|Current Finance — Sui Move (lending, rewards, oracles, limits)|[2 H, 2 M](Contests/2026-03-sui-finance-sherlock.md)|6th|
|[Soon](https://cantina.xyz/competitions/08c2b0b4-8449-4136-82a2-7074ccdfffac/leaderboard)|SVM, layer2, OP Stack|[1 H, 4 L](Contests/2024-12-soon.md)|4th|
|[RAAC](https://codehawks.cyfrin.io/c/2025-02-raac)|Regnum Aurum Acquisition Corp| [6 H, 8 M, 3 L](Contests/2025-02-Raac.md)|- |
|[JIGSAW](https://cantina.xyz/code/7a40c849-0b35-4128-b084-d9a83fd533ea/findings/465)|Jigsaw Finance: A CDP-based stablecoin protocol| [1 H](Contests/2025-06-jigsaw.md)|- |
|[METROPOLIS]()|Liquidity-Vaults-books| [2 M](Contests/2025-04-Metropolis.md)|10th|
|[PLUME-NETWORK]()|EVM-compatible-blockchain| [1 C](Contests/2025-10-PlumeNetwork.md)|[X-proof](https://x.com/adeolRxxxx/status/1967670086778724550?s=20)|
|[VECHAIN-STARGATE]()|Staking-Protocol| [1 C](Contests/2025-11-vechain.md)|[X-proof](https://x.com/adeolRxxxx/status/1998345793397194967?s=20)|


## Bug bounties

Reports filed via [HackenProof](https://hackenproof.com/) and other bug bounty platforms.

|Target|Finding|Severity|Report|
|:----|:------|:------:|:----|
|NEAR Intent Bridge|AuxPoW difficulty target bypass — zero-cost block forgery enables bridge fund theft|Critical|[dogecoin-auxpow-finding](https://github.com/blessingblockchain/dogecoin-auxpow-finding)|
|NEAR Intent Bridge|`is_refund_required()` treats `PromiseResult::Failed` as success — user BTC deposit absorbed without minting nBTC|Medium|[finding-6-is-refund-required-bug](https://github.com/blessingblockchain/finding-6-is-refund-required-bug)|
|NEAR Intent Bridge|Entropy issue|Medium|[olas-mpc-finding-1-entropy](https://github.com/blessingblockchain/olas-mpc-finding-1-entropy)|
|Chainflip|BTC change-UTXO poison — a previous-epoch vault output is recorded as a current-key change UTXO; the next egress batch is unminable and the BTC leg halts network-wide|High|[F1 writeup](Bug-Bounties/chainflip/F1-BTC-change-utxo-poison.md)|
|Chainflip|BHW vote-payload OOM — unbounded headers and payload-blind weight exhaust the 128 MiB wasm heap in `on_finalize`; one vote halts block production network-wide|Critical|[F2 writeup](Bug-Bounties/chainflip/F2-BHW-vote-payload-OOM.md)|
|Bitcoin ABC (eCash)|Stale `m_recent_rejects` filter lets an unprivileged peer force a zero-confirmation avalanche double spend|High|[writeup](Bug-Bounties/bitcoin-abc/DISCLOSURE_avalanche_stale_rejects_doublespend.md)|
|Bitcoin ABC (eCash)|Staking reward age gate bypass pays a gated proof and splits honest nodes|High|[writeup](Bug-Bounties/bitcoin-abc/DISCLOSURE_avalanche_staking_reward_age_gate.md)|
|Bitcoin ABC (eCash)|Avalanche preconsensus finality is reversible once the transaction is mined|Critical|[writeup](Bug-Bounties/bitcoin-abc/DISCLOSURE_preconsensus_finality_reorg.md)|
|TOS Network|Weak controller key accepted on the legacy agent-account spend path — anyone can drain the account with a keyless Ed25519 forgery (R = identity, S = 0)|Critical|[writeup](Bug-Bounties/tos-network/tos-weak-key-agent-account-drain.md)|
|TOS Network|Streaming state importer allocates attacker-controlled scratch before validating the cell — one overlay peer OOMs any syncing node and pins it in a 1 Hz retry loop|Critical|[writeup](Bug-Bounties/tos-network/tos-streaming-state-import-ram-bypass.md)|
|Trezor — Monero firmware (Web2)|Monero confirm screen shows the recipient and amount, but the signed one-time destination is built with the sender's view key via a `change_dts` amount-0 alias — the output is unspendable and the sent XMR is burned|Medium|[writeup](Bug-Bounties/trezor-monero/monero-change-dts-alias-confirm-screen.md)|
|Fireblocks MPC (mpc-lib)|Non-atomic partial commit in `store_presigning_data` resurrects a consumed presigning slot — one abort and two ordinary signatures recover the full ECDSA private key on all three curves and on protocol v13|Critical|[F-24 writeup](Bug-Bounties/fireblocks-mpc-lib/F-24-ecdsa-presigning-slot-resurrection.md)|
|Fireblocks MPC (mpc-lib)|`decommit_r` → `broadcast_r` re-entry after the honest server reveals its nonces — a 0-abort, single-transaction ROS forgery on any derived Ed25519 address (n ≥ 3)|Critical|[F-19 writeup](Bug-Bounties/fireblocks-mpc-lib/F-19-eddsa-decommit-broadcast-reentry-ros.md)|
|Fireblocks MPC (mpc-lib)|Damgård–Fujisaki parameter ZKP soundness collapses from 2^128 to 2^17 at BAM's deployed 40-bit challenge — a forged parameter proof costs seconds and breaks commitment hiding|High|[F-01 writeup](Bug-Bounties/fireblocks-mpc-lib/F-01-damgard-fujisaki-zkp-soundness.md)|
|Fireblocks MPC (mpc-lib)|`broadcast_si` can be replayed on one txid and re-persists the spent ephemeral nonce — two signatures recover an honest server's Ed25519 share with 0 aborts|Medium|[F-16 writeup](Bug-Bounties/fireblocks-mpc-lib/F-16-eddsa-broadcast-si-nonce-reuse.md)|

The three Bitcoin ABC reports were acknowledged by the Bitcoin ABC security team, and bounties were paid. The two TOS Network reports were acknowledged by the TOS Network team. The Trezor/Monero report is a Web2 bounty (hardware-wallet firmware / signing).

The four Fireblocks `mpc-lib` reports were filed through the Fireblocks Bugcrowd program against commit `00ae08b7`; F-19 was triaged as a valid bug and closed as a duplicate, and F-16 was triaged Medium. F-01 and F-24 remain under submission. Every report ships with a self-contained PoC built against the unmodified library.


## Private Security reveiws 

All undisclosed engagements can be backed with a reference, in case of interest


|Protocol|Firm|Ecosystem|Report| 
|:--------|:----|:---------|:------:|
|246-core|Octane_Security|EVM|Private|
|capricorn-main|Octane_Security|EVM|Private|
|trust-biz|Octane_Security|EVM|Private|
|panoptic-next-core|Octane_Security|EVM|Private|
|marinde-finance-liquid-staking-program|Octane_Security|Solana|Private|
|mellow-finance-alm|Octane_Security|EVM|Private|
|drxtrade_v2|Octane_Security|EVM|Private|
|coophive-alkahest-review|Octane_Security|EVM|Private|
|monday-v3-contracts|Octane_Security|EVM|Private|
|super-loop|Octane_Security|EVM|Private|
|Berachain-internal|Octane_Security|EVM|Private|
|Gamma-swap|Octane_Security|EVM|Private|
|Impulse|Octane_Security|EVM|Private|
|ETO|Octane_Security|EVM|Private|
|Chainlink|Octane_Security|EVM|Private|
|morphous|Octane_Security|EVM|Private|
|Zer0pulse-main|Octane_Security|EVM|Private|
|Skymavis-AxieBattlePass|Octane_Security|EVM|Private|
|Plofi-Og|Octane_Security|EVM|Private|
|ConvenantFi|Octane_Security|EVM|Private|

## Private Audit

|Protocol|Description|Firm|Findings|
|:------|:----------|:---|:-------|
|Spicenet|DeFi brokerage network — cross-chain coordination and settlement; **Spice Flow** (distribution API/SDK) and **Spice Edge** (composable execution across liquidity venues and chains).|Pashov Group|[Security review (PDF)](https://github.com/pashov/audits/blob/master/team/pdf/Spicenet-security-review_2026-04-06.pdf)|
|LI.FI|Cross-chain intent settlement on Solana — escrowed swap orders, solver competition on destination chains, Wormhole/Polymer oracle settlement.|Pashov Group|Completed|
|[BIO]()|Bio Protocol — DeSci launchpad / agent-token launches (Pancake V3, Aerodrome, vesting, BYOT).|Pashov Group|[5 H, 8 M, 7 L](Contests/2026-03-bio.md)|
|[MENTAT MINDS]()|Bittensor-native lending (Mentat Lend) — TAO / subnet-token collateral, dual-EMA oracles, and liquidation.|BurraSec|[5 M, 9 L, 8 I](Contests/2026-07-mentat-minds.md)|
|ezmanagerfi|Open, manage, and track LP positions with full lifecycle history on Robinhood Chain.|Valsec Security|Private|
|[OXLEY]()|Oxley Core and Roundtable V2 — launch hooks, V4 pools, seats, and volume rewards on Robinhood Chain.|solo|[3 H, 3 M, 1 L](Contests/2026-oxley.md)|
|[IGNITE-LABS]()|LB-Pair-AMM-DLMM|solo| [3 C, 3 H, 7 M, 5 L](Contests/2025-12-IgniteLabs.md)|
|[VENICE]()|Staking-Protocol|solo| [1 H, 1 M](Contests/2025-01-Venice.md)|
|[ASTERA-FINANCE]()|ERC721-based-withdraw-cooldown-mechanism|solo| [1 M](Contests/2025-09-astera.md)|
|[MYSTIC-FINANCE]()|A Liquid Restaking Protocol|solo| [3 H, 6 M, 5 L, 1 I](Contests/2025-09-mysticFinance.md)|
