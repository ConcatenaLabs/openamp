# Deploying openampd to the Sequentia testnet box

Turnkey deploy of the OpenAMP policy server alongside the public testnet node.
`openampd` talks to the node over RPC only; it never touches consensus or the
node binary. Nothing here modifies the running chain.

Prerequisites on the box:
- The public testnet node running with `-con_any_asset_fees=1` and an RPC
  endpoint (the committee runtime already provides this).
- A funded wallet loaded on that node (the founder treasury, `treasury-clean`)
  to fund issuance and pay the ordinary-asset fees openampd attaches.
- Go (matches the laptop toolchain; install under `~/dev-tools/go` if absent).

## 1. Clone/pull and build (on the box)

```
cd /root/sequentia
git clone https://github.com/ConcatenaLabs/openamp.git   # first time
git clone https://github.com/ConcatenaLabs/opendamp.git  # first time; carries
                                                         # the OpenDAMP CMR pinning file
git -C opendamp pull
cd openamp && git pull
export PATH=$PATH:~/dev-tools/go/bin
go build -o openampd/openampd ./openampd/cmd/openampd
```

## 2. Secrets env file (box-only, never in git)

Write `/root/sequentia/openampd.env` (chmod 600):

```
OPENAMPD_RPC=http://127.0.0.1:<node-rpc-port>
OPENAMPD_RPCAUTH=<rpcuser>:<rpcpassword>       # or cookie:/root/.../.cookie
OPENAMPD_WALLET=treasury-clean
OPENAMPD_ISSUER_TOKEN=<long-random-token>       # gates the issuer API
# OPENAMPD_FEE_ASSET=<display hex>              # optional: pins the one asset openampd
                                                # pays fees in; leave it unset and each
                                                # transaction pays in the asset the
                                                # wallet rule picks
OPENAMPD_SIGNER=frost                           # policy-key backend; omit for `local`
OPENAMPD_DAMP_REGISTRY=/root/sequentia/opendamp/vectors/addresses.json
                                                # OpenDAMP CMR pinning file; omit to
                                                # answer 501 on every damp endpoint
OPENAMPD_ELECTRS_URL=http://127.0.0.1:3003      # explorer base URL (default shown);
                                                # prevout fallback without -txindex
OPENAMPD_TOKEN_TOOL=/root/.local/bin/token-covenants
                                                # the supply-cap tool; unset, issuance
                                                # and minting are refused
OPENAMPD_CAP_COLD_KEY=<x-only hex>              # default cold key of new supply caps,
                                                # made on the owner's machine, never here
```

The supply-cap tool is installed from a sequentia-contracts commit with no
checkout (`cargo install --locked --root /root/.local --git
https://github.com/ConcatenaLabs/sequentia-contracts --rev <commit>
token-covenants`). openampd makes its own supply-cap operator key on first
start, in `<datadir>/cap-operator.key` (0600); back it up with the data
directory. The cold key's words never reach the box: the cold key replaces a
lost or stolen operator key, with `token-covenants supply-cap build` (path
`rekey`) on the owner's machine, after which `POST /v1/issuer/supply-cap/rekey`
records the move. Assets issued before openampd held its tokens in supply caps
have their tokens moved in with `POST /v1/issuer/supply-cap`, and a
network-enforced asset's verifier-asset token with `POST /v1/issuer/verifier-token`.

openampd pays each transaction's fee in the asset the wallet rule picks:
among the assets the node accepts for fees (its `setfeeexchangerates`
whitelist), the one whose largest explicit coin in `OPENAMPD_WALLET` covers the
most fees at the node's rate. Keep that wallet funded in any accepted asset,
or several. `-feesats` in the unit is the fee's value in the node's reference
unit, so it buys the same in every asset. `OPENAMPD_FEE_ASSET`, when set, pins
one asset instead, and openampd refuses to start unless the node accepts it.

The unit passes only `OPENAMPD_RPC` and `OPENAMPD_WALLET` as flags; `openampd`
reads every other variable from the environment, so the env file is the only
place they need to be set. The two secrets, `OPENAMPD_RPCAUTH` and
`OPENAMPD_ISSUER_TOKEN`, must never be passed as `-rpcauth` or `-issuertoken`:
a command line is readable by every user on the machine. The public instance runs the FROST backend and has issued
network-enforced assets, which needs `OPENAMPD_SIGNER` and
`OPENAMPD_DAMP_REGISTRY`.

## 3. Install and start the service

The unit runs `deploy/openampd-loadwallet.sh` before every start: it loads
`OPENAMPD_WALLET` on the node, because a wallet loaded at runtime is dropped
whenever the node restarts.

```
cp deploy/openampd.service /etc/systemd/system/openampd.service
systemctl daemon-reload
systemctl enable --now openampd
systemctl status openampd
journalctl -u openampd -f
```

## 4. Expose behind Caddy (optional public API)

openampd listens on 127.0.0.1:8722. To expose the wallet-facing endpoints at
`https://sequentiatestnet.com/openamp/`, add to the Caddyfile:

```
handle_path /openamp/* {
    reverse_proxy 127.0.0.1:8722
}
```

Then `systemctl reload caddy`. Consider leaving the issuer endpoints
(`/v1/issuer/*`) internal-only or firewalled; they are already token-gated.

## 5. Issue the demo restricted asset (BONDX)

Register an issuer account and a holder, then issue. Example against the local
API (token from the env file):

```
# register issuer + first holder (returns AIDs)
curl -s localhost:8722/v1/users -d '{"pubkeys":["<issuer-xonly-hex>"]}'
curl -s localhost:8722/v1/users -d '{"pubkeys":["<holder-xonly-hex>"]}'

# issue 1,000,000 BONDX into the holder's enclave (clawback ON by default)
curl -s localhost:8722/v1/issuer/assets \
  -H "Authorization: Bearer $OPENAMPD_ISSUER_TOKEN" \
  -d '{"name":"OpenAMP Demo Bond","ticker":"BONDX","precision":8,
       "atoms":100000000000000,"holder_aid":"<holder-aid>",
       "issuer_aid":"<issuer-aid>","burn_allowed":true,
       "rules":{"fee_convert_atoms":100}}'
```

The response returns the asset id, the contract JSON, and its hash. Publish
the contract to the registry so wallets can verify the asset-to-policy binding
(§4 of the [design doc](../DESIGN.md)).
Transfers then go through `POST /v1/transfers` (fee convert/sponsor) or
`POST /v1/cosign` (self-paid), each requiring the holder's signature over the
returned sighashes; the full API and an end-to-end walkthrough are in the
top-level [README](../README.md).

## Per-transfer confidentiality

There are no confidential assets. Any transfer, burn or issuance may pass
`confidential: true`; it blinds that transaction only and marks nothing about
the asset. A later mint cannot be blinded: the supply cap counts it from the
explicit issuance on its own input. openampd derives the enclave blinding keys
itself and keeps them in an `openampd-watch` node wallet, so the enclave side
needs no node flag. The funding wallet must be able to produce blinded change
for its own fee-change outputs, which every Sequentia wallet can do per call
(`-blindedaddresses=1` is not required). The end-to-end flow is proven in
`feature_openamp_confidential.py` (node repo).

## 6. Redeploy

```
cd /root/sequentia && git -C opendamp pull && cd openamp && git pull
go build -o openampd/openampd ./openampd/cmd/openampd
cp deploy/openampd.service /etc/systemd/system/ && systemctl daemon-reload
systemctl restart openampd
```

A changed `opendamp/vectors/addresses.json` takes effect at that restart; it
pins the programs used for new issuance only, since every issued asset carries
its own program identities in its record.

## 7. State and backups

Stop the daemon before copying or restoring the data directory
(`/root/sequentia/openampd-data`). Keep `state.json`, `state.json.wal`,
`transparency.log` and the private key files together. Protect the backup
with the same permissions as the original directory.

Existing JSON stores open automatically. After the first write, `state.json`
is a checkpoint. Newer changes live in `state.json.wal` until the next
checkpoint at 1,024 entries or 4 MiB. Restoring just the JSON file can
lose approved transfers. On startup the daemon discards an incomplete
final frame or one with a bad payload checksum at EOF. A damaged length
checksum, a sequence gap or corruption before the final frame stops startup.
Preserve the files for inspection if this happens.

**Before downgrading**, ensure the current daemon has checkpointed all
writes, stop it cleanly, and verify that `state.json.wal` is empty.
An older binary that ignores `_wal` and `state.json.wal` can overwrite
`state.json` and lose up to 1,024 updates stored only in the WAL.

## Note on keys (testnet demo vs production)

`-demoissuer` holds the issuer and policy keys server-side so the box can issue
and co-sign autonomously. That is appropriate ONLY for the testnet demo. A
production issuer keeps the issuer key offline and runs the policy key behind
a FROST threshold (or MPC/HSM) backend; the `PolicySigner` interface in
`openampd/internal/server/signer.go` is the seam for that. The FROST 2-of-3
backend ships (`-signer frost`, `OPENAMPD_SIGNER=frost`) and is what the
public instance runs; its members share one host today, so it guards against
a signing-path bug rather than host compromise. See "Trust model" in the
top-level README.
