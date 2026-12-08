# PQSB with a hardware-wallet co-signature: two regtest prototypes

> **Experimental.** Nothing here is part of `qsb2`: no file of `qsb2` and no lock script is changed. The hardware
> wallet is simulated in Python and its derivation has not been audited. Regtest only. 中文版：[README.zh.md](README.zh.md).

| File | Mode | Steps covered |
|---|---|---|
| [`hw_cosign_regtest.py`](hw_cosign_regtest.py) | SegWit PQSB (P2WSH with pins) | make the lock, spend |
| [`hw_cosign_legacy_regtest.py`](hw_cosign_legacy_regtest.py) | Legacy PQSB (bare script, four components) | make the lock, **deposit and funding**, spend |
| [`seedsigner_host.py`](seedsigner_host.py) | SegWit PQSB, device = **SeedSigner's code** | make the lock, spend; section 8 |

The Legacy prototype reuses `Stream`, the deterministic derivation, from the SegWit one.

## 1. The goal

Whoever holds a lock's secrets can pay its coin anywhere. The spend needs a search, the search needs the secrets, and a
hardware wallet's microcontroller is far too slow for it, so the secrets have to reach a computer at some point.

The prototypes split the work:

| Threat | Stopped by |
|---|---|
| A quantum computer (Shor) | The PQSB puzzle itself: a forger's chance per try is under the level's bound, 2^-80 at SegWit 80 and 2^-124 at Legacy 124 |
| A compromised host | An ordinary ECDSA signature by the hardware wallet, given only after the user confirms the destination and amount on the device |

## 2. Why the script does not change

Both modes already check an ordinary signature:

| Mode | The check | Digest signed | Operations |
|---|---|---|---|
| SegWit | `<key> OP_CHECKSIG` at the end of the script | BIP 143, script code after the last OP_CODESEPARATOR | **201** at every level, the limit |
| Legacy | `OP_DEPTH <57> OP_EQUALVERIFY <key> OP_CHECKSIGVERIFY` at the start | legacy, the whole script with separators stripped | 199 at level 124 |

SegWit has no room for another operation. Both prototypes therefore change only **who holds that key**: `qsb2` draws it
and stores it in `LOCK.json` with the secrets; here the device derives it from its seed and keeps it. Both prototypes
check that the script the host builds from public parts alone equals `qsb2`'s byte for byte: 1,985 bytes for SegWit,
9,987 for Legacy.

## 3. Roles and flow

### The device (the simulated hardware wallet)
- It holds only a seed. Every secret of a lock is derived **one way** from (seed, lock index) with an HMAC-SHA512 stream:
  - SegWit: the 79 secret scalars and the ordinary key.
  - Legacy: the four scalar vectors, the 206 list secrets, the co-signature key and the deposit key.
- The derivation follows `qsb2`'s `generate`: one cell per scalar, windows kept apart, and for Legacy, commitments that
  are neither strict DER signatures nor repeats.
- Because the derivation is one way, a quantum computer that recovers one signing key learns nothing of the seed or of
  any other secret.

### The flow

```
make the lock  device --(commitments + public key)--> host builds the script --> device registers sha256(script)
deposit        any wallet --> the device's P2WPKH deposit address                   (Legacy only)
fund           host builds the funding --> device checks it and signs              (Legacy only)
               SegWit: any wallet pays the P2WSH address directly
spend          user confirms destination and amount on the device --> device releases the secrets
               host searches --> returns the transaction without the ordinary signature
               device recomputes the digest, checks, signs --> broadcast
```

### What the device checks before it signs

| When | Checks |
|---|---|
| Funding (Legacy) | One input, the deposit. Output 0 is the **registered** lock script: the device receives the whole script and hashes it itself. Any other output goes to the change address the user confirmed. The fee is at most the one the user confirmed. |
| Spend | The script is registered. The outputs are exactly those the user confirmed. The key in the script is the device's own. The digest is recomputed by the device from the transaction, never taken from the host. |

## 4. Running them

From `implementation-app`, with Bitcoin Core's `bitcoind` and the `solver/` build:

```sh
export BITCOIN_BIN=/opt/homebrew/bin
python3 experiments/hw_cosign_regtest.py --test-limits --python   # SegWit, test limits: seconds
python3 experiments/hw_cosign_regtest.py --level 64               # SegWit at its real lengths
python3 experiments/hw_cosign_regtest.py --level 80
python3 experiments/hw_cosign_legacy_regtest.py --D 58            # Legacy at a low-work length: seconds
python3 experiments/hw_cosign_legacy_regtest.py                   # Legacy 124 at its real lengths (D = 56)
```

Each run starts a throwaway regtest node and removes it at the end.

## 5. Results (macOS, Apple Silicon, 2026-12-06)

### SegWit

| Case | Test limits | 64 | 80 |
|---|---|---|---|
| D. Honest spend, device-signed | consensus: yes; mempool: accepted; mined | same | same |
| A. Host signs with a key of its own instead of the device | consensus: no; mempool: refused | same | same |
| B. Host, holding the secrets, searches a spend to itself | found; device refuses | same | same (found after about 13.5 billion tries) |
| C. The device's signature of the honest spend put on the redirect | consensus: no; mempool: refused | same | same |
| Run time | seconds | about 7 s | about 4 min |
| Spend size | 1,061 vB | 1,061 vB | 1,060 vB |

### Legacy (level 124)

| Case | D = 58 | D = 56 (real) |
|---|---|---|
| F0. Honest funding, device-signed | consensus: yes; mempool: refused (`scriptpubkey`: a bare output is nonstandard anyway); 10,108 vB, fee 40,748 sats | same |
| F1. Host pays another lock with output 0 | device refuses | same |
| F2. Host sends the change to itself | device refuses | same |
| F3. Host leaves most of the deposit as fee | device refuses | same |
| F4. Host signs the funding with a key of its own | consensus: no | same |
| D. Honest spend, device co-signed | consensus: yes; mined with `generateblock` | same; search 29 to 50 s |
| A. Host co-signs the spend with a key of its own | consensus: no, failing at byte 38 of the script | same |
| B. Host searches a spend to itself | device refuses | same (found in 11 s) |
| C. The device's co-signature put on the redirect | consensus: no | same |

The Legacy spend is nonstandard too (`scriptsig-size`), so `generateblock` stands in for handing it to a miner. The
mempool refuses F4 for nonstandardness before any signature is checked; the consensus library's verdict is the one
that counts there.

## 6. Security compared

| Attacker | Ordinary P2WPKH | SegWit + device | Legacy + device |
|---|---|---|---|
| Quantum only, before the spend | safe while the key is unseen | safe: only the script's hash is on chain | the device key is public from the funding on, so it can be recovered early; it is not enough alone |
| Quantum only, during the spend | can be front-run | safe, by the PQSB bound | safe, by the PQSB bound |
| Compromised host only | lost (without a hardware wallet) | **safe** | **safe** |
| Quantum + compromised host | lost | lost, but both are needed within the minutes of the spend | lost; the quantum part can be done in advance, and only the host must be compromised when the secrets leave the device |
| secp256k1 broken classically (claimed, unconfirmed; see the note below), no host compromise | lost once the key is seen | safe, by the PQSB bound | safe, by the PQSB bound; the co-signature adds nothing |
| secp256k1 broken classically + compromised host | lost | lost from the moment the secrets leave the device for a spend: the host forges the device signature | lost, likewise |

Notes:
- **A weakened secp256k1.** On 2026-12-07 Bitcoin Core developers proposed a cryptography upgrade in response to a
  claimed, not yet confirmed, break of secp256k1 ([announcement](https://x.com/fanquake/status/2130074012592099826),
  [design](https://delvingbitcoin.org/t/design-for-a-bitcoin-cryptography-upgrade/3338)); it does not say whether the
  break is classical or quantum. The device's protection against a compromised host is an ordinary secp256k1
  signature, so it would be lost; the PQSB bound would not, since PQSB does not assume elliptic-curve discrete
  logarithms are hard (`docs/security.md`). The two rows above say what remains. The upgrade's hash-based signatures
  (SHRINCS) would be the lasting answer; PQSB is a stopgap under today's rules.
- **Grover.** In principle Grover's algorithm speeds the forger's search quadratically, from 2^80 to about 2^40
  iterations. The iterations run one after another, and fitting them into a window of about ten minutes is far beyond
  any foreseeable quantum hardware. The repository's docs leave this unquantified: this is an estimate, not a proof.
- **No key reuse.** Each lock has its own device key. If it is used anywhere else, or derived non-hardened under BIP 32
  with the xpub leaked, SegWit loses its advantage of keeping the key off chain until the spend.
- **Hiding the Legacy key.** A P2PKH-style check costs three more operations: 202 at level 124, over the limit; exactly
  201 at level 140, but the `OP_DEPTH` constant and the stack depths would have to be recomputed, which was not tried.
  It would only narrow the last row's window, so it is not recommended.

## 7. Limits and next steps

- **The device is simulated.** A real one needs firmware that does the following:
  - SegWit: the BIP 143 digest over the script after an OP_CODESEPARATOR, which the current Ledger and Trezor Bitcoin
    apps cannot do.
  - Legacy: the legacy digest, FindAndDelete rules included, and taking in a script of about 10 kB.

  Open devices are the easier start: forks of SeedSigner, Krux or Jade.
- **The device's screen.** It should show the lock's fingerprint, the destination, the amount, the change address and
  the fee. The prototypes stand in a "user agreed" argument for it.
- **The derivation.** The HMAC stream was written for the prototypes, is not audited, and is not aligned with BIP 32 or
  BIP 85.
- **The exchange format.** There is no PSBT-like format; host and device pass Python objects.
- **Secrets after release.** Once released, the secrets are in the host's memory in the clear, and they are more than
  the spend publishes: a spend shows the openings of 8 or 9 of the lock's scalars, while the released secrets give all
  79 or 88. From that moment the lock is protected only by the device's ordinary signature, whether or not the spend
  is mined, so each lock is single-use: never fund it again, and spend any coin left on it promptly. The coin still
  does not move without the device's signature. The combination of a quantum computer and a compromised host still
  stands, as in section 6.

## 8. On SeedSigner

The SegWit device now runs as SeedSigner code: a SeedSigner clone beside the PQSB clone, `../seedsigner` from the PQSB root (upstream 5f7bffd), documented in its
`docs/pqsb.md`.

* The device keeps no state: every request rebuilds the lock from the seed and (network, level, index), so the
  "registered script" of the Python prototype is no longer needed.
* Derivation (version 3) is HMAC from the BIP 39 seed, with no BIP 32 key on the way: a root from the seed, a per-lock
  value from the root and (net, level, index), then two independent HMAC branches: a scalar seed (released to the host
  for a confirmed spend) and a key seed (never released). Version 2 took the root from a BIP 32 hardened path; a
  quantum attacker who holds the wallet's root xpub can derive every child of it, hardened or not, so that was
  dropped. Version-3 locks differ from version-2 locks of the same mnemonic. The rule and check values are in
  SeedSigner's `docs/pqsb.md` and in the Jade fork's `docs/pqsb.md`. Experimental and unreviewed.
* Host and device exchange messages as UR `bytes` animated QR codes: `lock-request`, `spend-request` and
  `sign-request`, answered by `lock`, `secrets` and `signature`. The requests are JSON (`pqsb: 2`). Each response is
  **one static QR** of text, 124 to 169 characters; the secrets are the 32-byte scalar seed and the lock's parameters.
* The views are scanned from the main menu: select seed, then each output, then coin and fee (with a warning above
  10%), then "Secrets will leave" or Sign, then the QR.
* The secrets are computed inside the QR view, never passed as view arguments, which SeedSigner logs. A test checks
  the DEBUG log.

![The PQSB views on SeedSigner](img/seedsigner_pqsb_screens.png)

**Tests.** SeedSigner's suite runs 453 tests, all passing: the 411 it had and 42 new ones. The new tests check the
derivation against the six version 3 spec vectors; the script, address, separators, digest and signature against
`qsb2`; refusals of bad requests; and the flows, including going back from the warning, which releases nothing.

**End to end.** `seedsigner_host.py` is the host. Every message crosses SeedSigner's own QR encoder and `DecodeQR`;
only the camera, screen and buttons are left out. Run it from `implementation-app`:

```sh
BITCOIN_BIN=/opt/homebrew/bin DYLD_LIBRARY_PATH=/opt/homebrew/lib PYTHONPATH=../../../seedsigner/src \
    ../../../seedsigner/.venv/bin/python experiments/seedsigner_host.py --level 80
```

| Case | test limits | 64 | 80 |
|---|---|---|---|
| D. Honest spend, signed by SeedSigner | consensus: yes; mempool: accepted; mined | same | same |
| A. Host signs the last check itself | consensus: no | same | same |
| B. Host searches a redirect and sends its sign-request | the device shows the attacker's address; the user refuses | same | same |
| C. The device's signature on the redirect | consensus: no | same | same |
| Run time (derivation version 3) | seconds | 1 s (65,536 tries) | 41 s (0.81 billion tries) |

QR frames at SeedSigner's default medium density:

| Message | Size | Frames |
|---|---|---|
| lock-request (host's screen) | 86 B | 3 |
| **lock** (static text) | **124 chars** | **1** (was 9) |
| spend-request (host's screen) | 250 B | 9 |
| **secrets** (scalar seed, static text) | **129 chars** | **1** (was 87: 79 scalars as JSON) |
| sign-request (host's screen) | 304 B | 11 |
| **signature** (static text) | **169 chars** | **1** (was 9) |

Still open:

* Not run on a real device.
* Every device response is one frame. The host's requests still animate, 3 to 11 frames, on the host's large screen.
* With stateless signing, the sign screen is the only guard: the user must check the address there.
* Legacy is not ported.

## 9. On Jade

The SegWit device also runs as Jade firmware: a Jade clone beside the PQSB clone, `../jade` from the PQSB root, on a
local branch `pqsb` over upstream 661fa0f (15 commits at d16e44d, then one commit that changes only the documentation),
documented in its `docs/pqsb.md`. It has run only in Jade's QEMU emulator and in libjade (Jade built as a Linux
library), never on a device. Mainnet and Liquid are refused. `jade_host.py` and `jade_vectors.py`, the scripts used
below, are in this folder.

* The derivation is version 3, the same as SeedSigner's: HMAC from the BIP 39 seed, with no BIP 32 key on the way (see
  section 8 for the rule and why). Version 2 took the root from a BIP 32 hardened path, which a quantum attacker who
  holds the wallet's root xpub can derive from, and Jade lets a host read that xpub, so it was dropped. Version-3 locks
  differ from version-2 locks of the same mnemonic, and this firmware derives only version-3 locks.
* The same mnemonic (and passphrase), network, level and lock index give the same lock on Jade and on SeedSigner, as
  far as 8 fixed vectors show. The vectors were generated against SeedSigner commit dde14b1 (branch `pqsb-device` of
  github.com/jianmliu/seedsigner, a clean checkout). `jade_vectors.py` computes the four seeds (root, lock value,
  scalar seed, key seed) itself from the written specification, after reproducing the specification's six check
  values; for all 8 vectors, SeedSigner's `lock_roots` and `lock_seeds` gave the same four values. The scalars, key,
  script, address and digest come from SeedSigner's functions and are checked against `qsb2`. The firmware's selfcheck
  checks the same vectors.
* A wallet without a 64-byte BIP 39 seed in Jade's memory is refused on every PQSB message (`INTERNAL_ERROR`, "PQSB
  needs the wallet's BIP39 seed: restore the wallet from its recovery phrase"). These are a wallet that firmware older
  than 0.1.33 set up without a passphrase (Jade then kept only its master key), and, in debug builds only, a wallet
  set by `debug_set_mnemonic` with a 32-byte seed and the one `debug_handshake` stores. Every other way of loading a
  wallet gives the seed. Details are in Jade's `docs/pqsb.md`.
* Host and device talk over Jade's own USB (CBOR) messages, not QR codes: `pqsb_get_lock` returns the address, public
  key, fingerprint and the whole script; `pqsb_get_secrets` returns the 32-byte scalar seed; `pqsb_sign` returns
  DER + SIGHASH_ALL.
* Screens: each output with its full address, then "Spend From" (the lock's level, index and fingerprint), then coin
  and fee (with a warning above 10%), then, for the secrets, "Secrets for this lock will leave the device".

**The secrets, and why each lock is single-use.** The search needs every scalar, so for a spend the user confirms,
the device releases the lock's scalar seed, from which all 79 (or 88) scalars follow. A spend shows far less: one
opening per position (9, or 8 at levels 87 and 95) and the tags (SHA-256 of an opening) of the 4 (or 6) pinned
positions, and the level's bound is for a forger who has only that. So from the moment the seed leaves the device, the
lock is protected only by its ordinary ECDSA key, whether or not the spend is mined, and so is every coin at its
address. Never fund such a lock again, spend anything left on it promptly, and treat each lock as single-use. The seed
is not encrypted because its recipient is the host, which needs it in the clear to search. A `localtest` lock and the
`testnet` lock of the same level and index are the same lock (only the address prefix differs), so releasing one
releases the other.

**Setting up.** Jade's builder image is amd64 only, so on Apple Silicon everything in it runs under emulation (a clean
QEMU build took 4 to 9 minutes here). The full commands are in Jade's `docs/pqsb.md` under "Commands"; in short,
from the Jade checkout:

```sh
IMG=blockstream/jade_builder@sha256:cbf0aabee7513dc8cad8f1d69a5e00f5b73bcd0965a44254627c0de4bfc8c4f2  # Dockerfile.qemu
# the host's Python: Jade's pinned packages without their hashes, plus pytest (never pytest-timeout)
python3 -m venv .venv-pqsb
grep -hoE '^[A-Za-z0-9_.-]+==[^ ]+' requirements.txt pinserver/requirements.txt > /tmp/req-nohash.txt
.venv-pqsb/bin/pip install -r /tmp/req-nohash.txt pytest
# the image's Python, for libjade (case B)
docker run --rm --platform linux/amd64 -v $PWD:/jade $IMG /bin/bash -c "cd /jade && \
  grep -hoE '^[A-Za-z0-9_.-]+==[^ ]+' requirements.txt pinserver/requirements.txt > /tmp/req.txt && \
  pip install --target /jade/.pylibs-linux -r /tmp/req.txt pytest"
# QEMU: a --ci build, whose screens confirm themselves after 100 ms; then start it (a fresh device each start)
docker run --rm --platform linux/amd64 -v $PWD:/jade $IMG /bin/bash -c "cd /jade && \
  pushd /opt/esp/idf && . ./export.sh && popd && ./tools/switch_to.sh qemu --dev --ci --psram && \
  idf.py build && ./tools/fwprep.py build/jade.bin build"
docker run -d --rm --name jade_qemu --platform linux/amd64 -v $PWD:/jade \
  -p 127.0.0.1:30121:30121/tcp -p 127.0.0.1:30122:30122/tcp $IMG /bin/bash -c \
  "cd /jade && ./main/qemu/make_flash_img.sh && ./main/qemu/qemu_run.sh && sleep infinity"
# ... runs ...
docker stop jade_qemu
```

**Running `jade_host.py`.** It needs `bitcoind` (`BITCOIN_BIN` is the directory that holds it), the Jade venv above,
and the Jade checkout on `PYTHONPATH` for its `jadepy`. The reference code it loads imports `embit`; if the venv has
none, the script reads it from SeedSigner's venv (`../seedsigner/.venv` from the PQSB root, or `$SEEDSIGNER_SITE`).
From `implementation-app`:

```sh
J=../../../jade
BITCOIN_BIN=/opt/homebrew/bin PYTHONPATH=$J $J/.venv-pqsb/bin/python experiments/jade_host.py \
    --jade tcp:localhost:30121 --level 64          # or --test
```

* It starts a throwaway regtest node, replaces the device's wallet with the test mnemonic through
  `debug_set_mnemonic` (so a debug firmware is needed), builds the lock on the device, checks it, funds it, gets the
  secrets, searches, gets the signature and mines the spend.
* Because it replaces the wallet, it refuses any `--jade` other than a `tcp:` emulator address unless
  `--i-know-this-wipes-the-device-wallet` is given.
* Case B runs on its own, device only, on a libjade built with `--no-ci` (screens that wait for button events),
  inside the builder image. From the Jade checkout:

```sh
E=/path/to/PQSB/pqai-btc-everything/implementation-app/experiments
docker run --rm --platform linux/amd64 -v $PWD:/jade $IMG /bin/bash -c 'cd /jade && ./libjade/make_libjade.sh Debug --no-ci'
docker run --rm --platform linux/amd64 -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/jade/.pylibs-linux:/jade \
  -e LD_LIBRARY_PATH=/jade/build_linux/libjade -v $PWD:/jade -v $E:/exp:ro $IMG /bin/bash -c \
  'cd /jade && python /exp/jade_host.py --case-b-libjade --level 64'      # also --level 64 --test
docker run --rm --platform linux/amd64 -v $PWD:/jade $IMG /bin/bash -c 'cd /jade && ./libjade/make_libjade.sh Debug'
```

**Results** (2026-12-07; QEMU `--ci` firmware, version string `1.0.42-16-gd16e44db`, built from d16e44d with derivation
version 3; in Docker on the Mac, search on the Mac's GPU).

| Case | test limits | 64 |
|---|---|---|
| Honest spend, signed by Jade | mined | mined |
| A. Host signs the last check itself | refused | refused |
| B. Host asks Jade to pay the attacker (libjade `--no-ci`) | Jade shows the attacker's address; the user declines; no signature, no secrets | same |
| C. Jade's signature moved to the redirect | refused | refused |
| Searches (honest spend; redirect) | 4,096 tries, 0.1 s; 4,096 tries, 0.1 s | 65,536 tries, 0.1 s; 458,752 tries, 0.3 s |
| Txid of the mined spend (vsize 1,061) | `d347da75…a196a` | `8555c9a9…1cc4` |

Full txids: `d347da752f6c01f2d4be6cb9f644a38e6eeaf2521be40d0fcf5efd57a89a196a` (test limits) and
`8555c9a98f4cad88e7696062aa194ee7263abf591ecdc0162c3e409c4c591cc4` (level 64). Each regtest run uses a fresh chain, so
these txids exist only in those runs. At level 64 the lock was the fixed vector 0's (fingerprint 9286658b). Case B ran
on libjade `--no-ci` (display 320 x 170) at level 64 and at level 64 with `--test`, and passed both. On the same
firmware, `test_pqsb.py` passed 11 of 11 tests on QEMU and on libjade, and Jade's pytest suite passed (QEMU: 259
passed, 16 skipped; libjade: 275 passed).

**Level 80 was not re-run with version 3.** Its only full spend (42.8 s for the honest search, 2.87 billion tries;
txid `d6e4b3fbdc2b749781ead3b64cf14e311ba52e74ccc7c109c17816e929426adf`) was a version-2 run on an earlier firmware
build, so it says nothing about version 3 and is not a result of this firmware. Levels 72, 87, 88 and 95 have never run
end to end; 87 and 95 are covered by the fixed vectors and the selfcheck, 72 and 88 by the selfcheck's size and
structure checks only.

Limits, in short: Jade has run only in QEMU and libjade, never on a device; mainnet is refused; the derivation (version
3) and the message format are this prototype's own and not audited; wallets without a BIP 39 seed are refused, and
version-2 locks are not supported; each lock is single-use once its secrets are released; at the sign step the screen is
the only guard, and it does not show the outpoint, version, locktime or sequence. The full list is in Jade's
`docs/pqsb.md`.
