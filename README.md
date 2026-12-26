# umbrel-monero-datum

A solo-mining stratum server for Monero (XMR) with a dashboard, for umbrelOS 1.x and later and Umbrel 0.5.4. It mines on the block templates of the official Monero Node app. The app itself is `dwarner-monero-datum` in [dwarner5522/umbrel-app-store](https://github.com/dwarner5522/umbrel-app-store).

- `server/monero.py`: Keccak, addresses, monerod's RPC and block templates
- `server/stratum.py`: the stratum server
- `server/server.py`: the payout address and the dashboard

Python's standard library only, plus RandomX to check shares. Miners connect to `umbrel.local:3341`. The login only names the miner; for a fixed difficulty use the password `d=50000`.

## How it works

monerod is asked for a template that pays the saved address. Every miner gets its own version of the coinbase, so no work is repeated, and the app works out the block's tree root itself. For every template that result is compared with monerod's; if they differ, or the block has a version this app doesn't know (after a network upgrade), mining stops instead of wasting power.

A Monero coinbase doesn't show who it pays, so unlike the rest of the template, the payout can't be read back from it. It is your own monerod that puts your address in.

A found block is kept and sent again while monerod can't be reached.

## Test and release

```sh
RANDOMX_LIB=/path/to/librandomx.so python3 -m unittest discover -s tests
```

`tests/test_regtest.py` says how to also run everything with a real monerod, miner and wallets on a private chain.

Pushing a tag such as `v1.0.0-1` builds and pushes `ghcr.io/dwarner5522/umbrel-monero-datum` for amd64 and arm64, and prints the image reference for the app store's `docker-compose.yml`.
