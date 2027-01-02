# Followup: atomic BTC to restricted-asset swaps via adaptor signatures

> [!CAUTION]
> **DO NOT BUILD the latched reservation construction (sections 3 and 6).** It breaks atomicity and lets the buyer keep both legs ([#50](https://github.com/ConcatenaLabs/openamp/issues/50)).
>
> 1. Before `T_resv`, the buyer obtains the policy co-signature for `TX_asset` and withholds the transaction. The latch permanently blocks the seller's reclaim. The co-signed transaction does not expire.
> 2. After `T_btc_refund`, the buyer refunds the BTC through the CLTV path and waits for the refund to confirm.
> 3. The buyer then broadcasts `TX_asset` and receives the asset. This reveals `t` only after the BTC output has been spent. Even an online seller loses the asset without payment.

**Replacement design.** The [implemented Swap HTLC](../README.md#swap-htlcs-a-restricted-asset-for-on-chain-btc) replaces this proposal for on-chain BTC. The BTC payer holds the secret. To claim the asset, the buyer must reveal the preimage that satisfies the hash lock and provide signatures from both the buyer and the policy server. There is no latch. In the README, "the seller can reclaim" means that after `T_seq` (the Swap HTLC's Sequentia-side timelock), anyone can trigger the keyless refund of the unspent asset, returning the full amount only to the seller's enclave, even if the policy server previously co-signed a claim.

**Historical record only.** The unbuilt proposal below followed [venue wallet integration](venue-wallet-integration.md), section 2.4b. All steps, requirements and acceptance criteria below are superseded, including the Lightning extension.

---

## 1. Superseded premise: why this was not an HTLC swap, and what replaced the hashlock

> The [Swap HTLC](../README.md#swap-htlcs-a-restricted-asset-for-on-chain-btc) overturned the premise below that a restricted asset can never sit in a hash-locked output. The README covers on-chain BTC only and provides no replacement for the Lightning extension in section 11.

A restricted asset may only ever land on a registered enclave scriptPubKey (`transfer.go:62`, "restricted asset to an out-of-enclave destination"; OP_RETURN burn is the only other legal form). A hash-locked output is not an enclave, so the classic BTC-against-ordinary-asset HTLC swap cannot carry the restricted leg. Adaptor signatures replace the hashlock: they need no script support at all, so the enclave script is untouched and the coupling lives entirely in the signatures.

**The key enabler, unique to this architecture.** An enclave spend needs two BIP340 signatures over the same taproot sighash: the holder's user signature and the policy signature. `POST /v1/cosign` already returns the policy signature for a specific, fully-formed transaction WITHOUT broadcasting (`transfer.go:722-735`), and openampd computes it as a normal signature over the input's sighash (`transfer.go:712-724`, `SignPolicy` at `signer.go:106`). So the adaptor lock can be applied to the USER signature only; the policy signature is an ordinary signature the network verifies against `K_policy` in the leaf. Nothing about adaptor signatures is visible to consensus or to openampd: the completed user signature is a plain BIP340 signature, which is exactly what `<K_user> CHECKSIGVERIFY` expects.

Both chains use Schnorr, so both legs use BIP340 Schnorr adaptor signatures uniformly (no ECDSA adaptor on the Bitcoin side). This is a NEW, un-vendored, security-critical primitive: the `secp256k1-zkp` version SWK currently vendors (0.11.0) exposes only an ECDSA adaptor module, and the Sequentia enclave leg is BIP340, which an ECDSA adaptor cannot serve. A BIP340 Schnorr adaptor (sign, complete, extract, verify) must therefore be either built in-house on top of the vendored `schnorrsig` and point/scalar operations, with careful handling of the BIP340 nonce parity and negation (which also governs whether `extract(b, b̂)` actually recovers `t`), and independently audited; or obtained by upgrading to a `secp256k1-zkp` release that ships a `schnorr_adaptor` module. Do not build on the assumption that the primitive already exists. See section 8.

---

## 2. Superseded construction

### 2.1 Roles and the single secret

- **Buyer** holds BTC, wants the asset. Must already be a registered, eligible AID (eligibility is checked at cosign time, section 4).
- **Seller** holds the asset in their enclave, wants BTC.
- **Secret** `t` with adaptor point `T = t*G`. The buyer generates `t` and reveals it by claiming the asset, but only after the gated exchange of 2.3 has given the seller a verified BTC-leg presignature. This ordering cannot guarantee a timely reveal.

### 2.2 The two legs

- **TX_asset** (Sequentia): spends the seller's enclave UTXO, delivers the asset to the buyer's enclave (plus a seller change enclave output if needed, plus an explicit fee input and output in an ordinary Sequentia asset, since cosigned transactions are self-fee-paid, 2.4). Its enclave input needs the seller's user signature and the policy signature. All outputs must be transparent and enclave-shaped (2.4).
- **TX_pay** (Bitcoin): spends the buyer's BTC funding output, pays the seller. Its input needs the buyer's signature.

### 2.3 Proposed exchange order (flawed)

The coupling: the buyer generates `t` and can complete the seller's asset-leg adaptor signature `b̂` to a valid user signature `b = complete(b̂, t)`; the seller cannot complete the buyer's BTC-leg adaptor signature `â` until `t` becomes public, which happens when the buyer's completed `b` lands on-chain (the seller then computes `t = extract(b, b̂)`).

The ORDER of exchange is load-bearing, not cosmetic. The buyer already holds `t`, so if the buyer ever holds `b̂` before the seller holds a verified `â`, the buyer can claim the asset and simply never hand over `â`: the seller would then know `t` but have no presignature to complete over the buyer's key, and the seller gets neither the BTC nor a claim. The setup therefore proceeds strictly in this order, and each gate is a normative wallet rule:

1. Buyer and seller agree on TX_asset (delivers the asset to the buyer) and TX_pay (pays the seller in BTC).
2. Buyer funds the BTC output: a P2TR output spendable by the seller path (the completed `a = complete(â, t)`) OR by the buyer after `CLTV = T_btc_refund`. The buyer waits for this funding output to CONFIRM.
3. Buyer sends the seller `T` and the BTC-leg adaptor signature `â`.
4. Seller GATES on all of: `adaptorVerify(K_buyer, tx_pay_sighash, T, â)` passes; TX_pay pays the agreed amount to the seller; the funding output is on-chain and confirmed with the seller path spendable only via `complete(â, t)`. Seeing the TX_pay template is not enough; the seller must hold a verified `â` over a confirmed output. Only if every check passes does the seller proceed.
5. Seller places the superseded reservation (section 6) on the enclave UTXO for the exact TX_asset, and only now releases the asset-leg adaptor signature `b̂` to the buyer.
6. Buyer completes `b = complete(b̂, t)`, requests the claim-time policy cosign for the reserved TX_asset (flawed latch in section 3), assembles the witness `[policy_sig, b, leaf, control]` bottom to top (2.4), broadcasts TX_asset, receives the asset. The completed `b` is now on-chain.
7. Seller extracts `t = extract(b, b̂)`, completes `a = complete(â, t)`, broadcasts TX_pay, receives the BTC, before `T_btc_refund` (this is a real seller-liveness duty, section 5).

**Why the ordering fails.** Step 6 combines two independent actions. The buyer can obtain the co-signature immediately and delay broadcast indefinitely. A verified `â` in step 4 is useless once the refund spends the BTC output.

---

## 3. Superseded and flawed: claim-time co-signing with a latched reservation

If the seller obtains the policy signature at SETUP time and hands the whole bundle to the buyer, two real defects follow, both verified in code:

1. **Velocity pollution and griefing (Problem A).** Every `/v1/cosign` writes a velocity-counted `TransferRecord` with `Height: -1` (`transfer.go:729-731`), and the velocity window counts records with `rec.Height < 0` indefinitely (`transfer.go:123`). A cosign for a swap that is never broadcast therefore consumes the seller's velocity budget forever and can be used to grief a seller's own future transfers.
2. **Encumbrance with no revocation (Problem B).** Once the buyer holds `b̂` plus the policy signature, the buyer can broadcast TX_asset at any time. The policy server cannot revoke a signature it already issued. The seller's only cancel is to double-spend their own enclave UTXO (a self-transfer, itself needing a cosign), which races the buyer's broadcast.

The proposed reservation (section 6) would have restricted co-signing to the exact `TX_asset` before `T_resv`. The policy server would have checked eligibility and recorded velocity when the buyer requested the co-signature. At co-signing, the server would have permanently marked the outpoint as consumed, blocking seller reclaim before the buyer revealed `t`.

**The latch confuses signing with spending.** The buyer can withhold the signed claim without revealing `t`. That still consumes velocity and blocks reclaim, even though the outpoint remains unspent. The buyer can wait for the BTC refund to confirm and then take the asset as described above.

---

## 4. Eligibility under the superseded reservation

At the claim-time cosign, `checkTransfer` runs against confirmed chain state: the buyer (recipient) must be a registered AID holding an allowed category, not frozen, and TX_asset must satisfy lockup, vesting, velocity, holder-cap, and category-deny rules (`transfer.go:20-167`). A swap to an ineligible buyer is refused at claim, exactly as any transfer would be. So a buyer must complete SeqPal ID registration and hold the right category before the swap can settle, and the swap inherits every restriction the asset carries. The BTC payment changes none of this.

**Abort branch: seller frozen mid-swap.** If the SELLER is globally frozen between reservation and claim, the buyer's claim cosign 403s ("sender frozen", `transfer.go:21`) and the seller cannot reclaim either, because a reclaim is a self-transfer and hits the same frozen-sender check. The asset is stuck in the enclave until the freeze lifts. No principal is lost (the buyer's BTC refunds at `T_btc_refund` since `t` never revealed), but the seller's UTXO is immobilized meanwhile; the venue should surface this state rather than present it as a silent hang.

---

## 5. Superseded deadlines and refund assumptions

The proposal set `T_resv` in anchored Bitcoin height, earlier than the Bitcoin CLTV refund height `T_btc_refund`. The intended gap allowed the seller to observe `t`, wait for anchor depth (section 7) and confirm `TX_pay`.

| State at `T_resv` | Consequence under the flawed latch (section 3) |
| --- | --- |
| No claim co-signature issued | The seller can request a reclaim. The buyer can refund BTC after `T_btc_refund`. |
| Claim broadcast | The seller must extract `t` and collect BTC before the buyer refunds it. |
| Claim co-signed but withheld | The seller cannot reclaim or extract `t`. The buyer can refund BTC first and broadcast the claim later. |

No deadline margin or monitoring schedule fixes the last case. Only the time of co-signing is bounded.

---

## 6. Superseded and flawed: OA-SWAP reservation

The proposed `POST /v1/swap/reserve` would have bound a seller's outpoint to one exact `TX_asset` and an anchor-height deadline. The rejected rules were as follows.

- Before the deadline, the server would refuse to co-sign any competing spend.
- Co-signing `TX_asset` would mark the outpoint consumed permanently, even without a broadcast. This is the flawed latch from section 3.
- At expiry, the seller could reclaim only if the server had never co-signed the claim.

The server cannot revoke an issued signature. Refusing new claims at expiry leaves the withheld claim valid and the seller's reclaim blocked.

---

## 7. Reorg interaction (superseded context; low-probability principal-loss window)

Sequentia anchoring couples DEEP reorgs: every Sequentia block references a Bitcoin header, and an anchor-final Sequentia block does not reorg unless Bitcoin reorgs below its anchor. This partly helps a cross-chain swap, because a deep Bitcoin reorg tends to unwind both legs together rather than one in isolation. But it is not a full guarantee, and the naive "mostly a friend" reading is wrong in one specific window.

The danger: `t` is revealed at TX_asset's 0-conf, exactly when the asset claim is maximally reversible, yet `t` is public the instant the claim is seen. Two Sequentia blocks can share the same Bitcoin anchor and be resolved by Sequentia's own finality (compare the finality-split condition), so a SHALLOW, same-anchor Sequentia reorg is possible and is not prevented by anchoring. A seller who claims BTC immediately after seeing `t` at 0-conf, before TX_asset is anchor-final, benefits if a shallow reorg then restores the asset to the seller: the seller keeps the asset and has taken the BTC, and the buyer loses both. The buyer cannot prevent this by construction, because their claim (and thus the reveal) has already happened; they can only choose not to rely on the asset until it is anchor-final.

So the residual is a low-probability principal-loss case, not zero. Mitigations, all of which reduce probability rather than eliminate it: gate "settled" on Bitcoin ANCHOR depth on BOTH legs (never on Sequentia confirmations alone, and never label anything final at 0-conf, a standing first principle); set `T_btc_refund` beyond that anchor depth with margin; and have the honest seller wait for anchor depth on the reveal before claiming BTC (a discipline the buyer cannot enforce, so the venue should encode it in the reference settler rather than leave it to seller goodwill). The venue surfaces anchor depth for both legs, as it does for every restricted market (2.6), and states this residual plainly.

---

## 8. Superseded wallet requirements

> Requirement text that remains in sections 8, 9 and 11 (including MUST and "normative") is historical and no longer applies.

Beyond the Part 1 wallet conformance in the main spec:

- **BIP340 Schnorr adaptor-signature primitives** in SWK: `adaptorSign(privkey, sighash, T) -> â`, `adaptorComplete(â, t) -> sig`, `adaptorExtract(sig, â) -> t`, and `adaptorVerify(pubkey, sighash, T, â)`. This is a NEW, un-vendored, security-critical primitive (section 1): the vendored `secp256k1-zkp` 0.11.0 exposes an ECDSA adaptor only, and the BIP340 enclave leg cannot use it, so this must be built in-house on the vendored `schnorrsig` and point/scalar operations, with correct BIP340 nonce parity and negation (the parity handling is what makes `adaptorExtract` actually recover `t`), and independently audited, OR obtained by upgrading to a `secp256k1-zkp` release shipping a `schnorr_adaptor` module. Expose it through lwk_wasm and (later) lwk_bindings, deterministic where the base signer is (0.4(4)). Conformance vectors: adaptor sign/complete/extract round-trip; `adaptorVerify` accepts a valid `â` and rejects a tampered one; and a completed adaptor signature verifies byte-identically to a normal BIP340 signature under the same key and message (so consensus cannot tell them apart).
- **`adaptorVerify` as the release gate (normative).** Per section 2.3, the seller MUST NOT create or release `b̂` until it has run `adaptorVerify(K_buyer, tx_pay_sighash, T, â)` to success AND confirmed TX_pay pays the agreed amount AND confirmed the buyer's BTC funding output is on-chain. Holding the TX_pay template is not sufficient; the seller must hold a verified `â` over a confirmed output.
- **Swap-aware effect display.** The enclave-spend signing rule (0.4(3)) still binds: the SELLER, when creating `b̂`, must recompute TX_asset's sighash from the transaction and prevouts and display what it spends (their asset out); the BUYER, before broadcasting, verifies TX_asset delivers to their own enclave. Neither party ever blind-signs a bare digest, and an adaptor signature is not an exception: it commits to a specific transaction just as a normal signature does.
- **Failed monitoring and refund assumptions.** The wallet could watch for the reveal and track both deadlines, but the flawed reservation could block reclaim without any visible claim (section 5).

---

## 9. Superseded acceptance criteria

1. A regtest end-to-end swap: buyer with testnet4 BTC and an eligible SeqPal ID acquires a restricted asset from a seller; a single secret couples the two legs; the buyer's asset claim reveals `t`; the seller claims BTC with the extracted `t`; both explorer transactions resolve, and eligibility was enforced at the claim cosign.
2. Proposed abort paths: buyer never requests a claim co-signature (buyer refunds BTC at `T_btc_refund`, seller reclaims the enclave UTXO after `T_resv`, no velocity consumed); ineligible buyer (claim co-sign returns 403, BTC refunds).
3. The proposed OA-SWAP expiry test covered only an unsigned claim. It missed the withheld co-signed claim in section 5.
4. Adaptor-signature conformance vectors pass, and a completed adaptor signature is byte-indistinguishable from a normal BIP340 signature to consensus.
5. Reorg behavior documented and, on regtest, a Bitcoin reorg that unwinds the BTC leg is shown to correlate with the Sequentia leg per anchoring; "settled" is gated on Bitcoin anchor depth.
6. Lightning hold-invoice rail (section 11) proven on regtest with SeqLN: the seller's secret doubles as the Schnorr scalar and the Lightning preimage; the seller settling the invoice reveals the secret and the buyer claims the asset before the reservation deadline; the abort path (seller never settles) times out the held Lightning payment and expires the reservation. The buyer-eligibility-lapse case (11.2) is exercised and its chosen mitigation is proven.

## 11. Superseded Lightning extension using the flawed reservation

> The [Swap HTLC](../README.md#swap-htlcs-a-restricted-asset-for-on-chain-btc) overturned the assumption in section 1 and below that a restricted asset can never sit in a hash-locked output. The README covers on-chain BTC only and provides no replacement for this Lightning extension.

A SeqDEX normally lets Lightning BTC buy unrestricted Sequentia assets through a submarine swap: the unrestricted asset sits in an on-chain HTLC that shares one hash with the Lightning payment, so paying the invoice reveals the preimage that unlocks the asset. That exact trick is unavailable for a restricted asset, for the same reason section 1 gives: the asset can never sit in a hash-locked output. The hold-invoice bridge below carries Lightning BTC instead, reusing the asset-leg primitive unchanged: the seller adaptor-signs their enclave user-half under point `T`, and the buyer completes it with the secret `t` (where `T = t*G`) and claims the asset before the reservation deadline (superseded section 6). What differs from the on-chain case is only how the secret is generated and revealed.

### 11.1 The hold-invoice bridge

Lightning today locks payments to a hash preimage, not to a curve point, so the discrete-log adaptor secret and the Lightning secret must be the same 32 bytes. Generate `t` as a valid secp256k1 scalar (`t < n`, overwhelmingly the default) and use it twice: as the Schnorr adaptor scalar (`T = t*G`) and as the Lightning preimage (`H = sha256(t)`). Lightning's payee reveals the secret, so here the SELLER generates `t` and reveals it by settling the payment. This flips the on-chain role assignment (there the buyer generates `t`), which changes the risk profile, as discussed in 11.2.

Flow:

1. Seller reserves the enclave UTXO (superseded OA-SWAP, section 6) for the exact TX_asset that delivers to the buyer, and gives the buyer the adaptor signature `b̂` for the seller's user-half under `T = t*G`. Handing `b̂` over early is safe in this direction, unlike the on-chain case, because the buyer does NOT hold `t` and cannot complete `b̂` until the seller settles (2.3's ordering hazard is a buyer-holds-`t` hazard, absent here).
2. Seller issues a Lightning HOLD invoice locked to `H = sha256(t)`.
3. Buyer pays the invoice; the payment is held in-flight along the route, not yet captured.
4. Seller settles the invoice by releasing `t`, capturing the BTC. The preimage `t` propagates back along the route to the buyer.
5. Buyer now knows `t`, completes `b̂`, requests the claim-time policy cosign for the reserved TX_asset (before the reservation deadline), assembles the witness, broadcasts, and receives the asset.

Timelock coordination mirrors section 5 with the roles flipped: the SELLER now holds the timing option (they choose when to settle within the hold window), so `T_resv` must sit safely after the latest the seller can settle the Lightning HTLC, with margin for the buyer to then claim on-chain: `T_resv > (Lightning HTLC timeout) + (buyer on-chain claim margin)`, expressed in Bitcoin anchor height (section 5). A hold invoice ties up channel liquidity and, if held near the HTLC timeout, risks a force-close, so bound the hold duration well inside the channel timeouts. SeqLN supports hold invoices (they already back the instant-swap buy path), so no new Lightning capability is required, only this coupling.

### 11.2 The Lightning-specific principal-loss risk (buyer eligibility lapse), and how to bound it

The seller-reveals direction has an exposure the on-chain buyer-reveals direction does not, and it must not be glossed. The seller captures the buyer's BTC by settling the invoice, and only AFTER that does the buyer claim the asset. If the buyer's eligibility lapses between paying the invoice and claiming (most plausibly a freeze, or a category expiry), the claim-time cosign 403s, and the buyer has lost the BTC (a settled Lightning payment cannot be clawed back) without receiving the asset. On-chain this cannot happen, because there the buyer claims first, so an ineligible buyer's claim simply fails before any BTC moves.

This is a real principal-loss case, not a timing race. Two ways to bound it, and the venue must choose and disclose one:

1. **Short window plus disclosure (no new openampd work).** Keep the interval between invoice payment and claim small, re-check the buyer's registration and eligibility immediately before the buyer pays (`GET /v1/users/{aid}` has three states: `404` unregistered, `{aid, pubkeys}` unauthenticated with `categories` and `frozen` omitted, or `{aid, pubkeys, categories, frozen}` with explicit `categories: []` and `frozen: false` when clean under the buyer's `openamp-challenge-v1`; an unauthenticated venue therefore checks public pass/fail eligibility via `GET /v1/eligibility` and the advisory preflight), and disclose on the market page that a Lightning purchase carries a small residual risk if the buyer is frozen in the window. Freezes are issuer or platform actions taken for cause and are rare, so the residual is low, but it is nonzero and the buyer bears it.
2. **Reservation pins recipient eligibility (an openampd choice).** Extend OA-SWAP so the reservation locks in the recipient's eligibility as validated at reserve time, and the claim-time cosign of the exact reserved TX_asset honors that validation rather than re-checking the recipient. This removes the buyer's exposure but weakens the "freeze is immediate and global" property for a reserved swap in flight, which is a genuine policy tradeoff for whoever owns openampd to decide. Flag it as an open question (section 12), do not assume it.

Until one is chosen, the honest default is option 1 with the risk stated plainly.

### 11.3 What was shared

Eligibility is enforced at the claim-time cosign regardless of rail (section 4): a Lightning-paying buyer must still be a registered, eligible SeqPal ID holder. Reorg exposure: the Lightning BTC leg settles off-chain, so it is not directly subject to a Bitcoin reorg, but the Sequentia asset claim is still anchored to Bitcoin, so the buyer must still gate "asset received" on Bitcoin anchor depth (section 7). This extension also depended on the flawed OA-SWAP latch (section 6). Its seller-held secret differs from the BTC payer's secret in the replacement design.

## 12. Retired implementation questions

The proposed rollout, fee funding, batching, deadline margins, resting orders and Lightning eligibility choices all assumed the superseded construction. Neither setup-time co-signing nor the latched reservation solves the withheld-claim problem.
