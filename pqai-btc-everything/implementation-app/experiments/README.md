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

Notes:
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
- **Secrets after release.** Once released, the secrets are in the host's memory in the clear. That is allowed by
  design: the spend publishes them on chain anyway, and the coin does not move without the device's signature. The
  combination of a quantum computer and a compromised host still stands, as in section 6.

## 8. On SeedSigner

The SegWit device now runs as SeedSigner code: a SeedSigner clone beside the PQSB clone, `../seedsigner` from the PQSB root (upstream 5f7bffd), documented in its
`docs/pqsb.md`.

* The device keeps no state: every request rebuilds the lock from the seed and (network, level, index), so the
  "registered script" of the Python prototype is no longer needed.
* Derivation is BIP 32 `m/83696968'/9000'/<net>'/<level>'/<index>'`, then two independent HMAC branches: a scalar seed
  (released to the host for a confirmed spend) and a key seed (never released). This is experimental and not
  a registered BIP 85 application.
* Host and device exchange messages as UR `bytes` animated QR codes: `lock-request`, `spend-request` and
  `sign-request`, answered by `lock`, `secrets` and `signature`. The requests are JSON (`pqsb: 2`). Each response is
  **one static QR** of text, 124 to 169 characters; the secrets are the 32-byte scalar seed and the lock's parameters.
* The views are scanned from the main menu: select seed, then each output, then coin and fee (with a warning above
  10%), then "Secrets will leave" or Sign, then the QR.
* The secrets are computed inside the QR view, never passed as view arguments, which SeedSigner logs. A test checks
  the DEBUG log.

![The PQSB views on SeedSigner](img/seedsigner_pqsb_screens.png)

**Tests.** SeedSigner's suite runs 446 tests, all passing: the 411 it had and 35 new ones. The new tests check the
script, address, separators, digest and signature against `qsb2`; refusals of bad requests; and the flows, including
going back from the warning, which releases nothing.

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
| Run time | seconds | 2 s | 21 s (a lucky search: 0.93 billion tries) |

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
