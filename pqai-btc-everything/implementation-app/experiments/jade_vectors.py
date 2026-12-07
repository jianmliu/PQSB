#!/usr/bin/env python3
"""Fixed test vectors for the Jade firmware port of the PQSB (SegWit variant) device-side signer, derivation version 3.

Writes <jade>/test_data/pqsb_vectors.json, <jade>/test_data/pqsb_addresses.json and <jade>/main/pqsb_vectors.inc.
The seeds of each lock (root32, lock32, scalar_seed, key_seed) come from this file's own implementation of derivation
version 3 (specified in the Jade checkout's docs/pqsb.md, section "Derivation (version 3)"; hashlib and hmac only),
checked first against that section's six check values. The SeedSigner Python implementation
(seedsigner/src/seedsigner/pqsb/{device,script}.py) must be at version 3: for every vector its lock_roots and
lock_seeds must give the same four values as this file. The scalars, key, script, address and digest come from its
functions, which are checked to read the version-3 stream labels at call time. Every vector is then checked
against qsb2 (this repository): the lock script must be rebuilt byte for byte by qsb2.p2wsh_pins.PinLock, and the
BIP 143 digest by qsb2.tx.Tx. The output line names the SeedSigner commit, whether its tree is dirty, and the SHA256
of each file loaded from it (each is read once, and the bytes hashed are the bytes run).

Deterministic: no randomness, fixed inputs, so re-running gives identical files.

    <seedsigner venv python> jade_vectors.py [--jade PATH_TO_JADE_CHECKOUT]

Needs embit (the seedsigner venv has it) and Python 3.12+. The seedsigner modules are loaded by file path in a small
package shim, so none of seedsigner's hardware imports run. Override the seedsigner checkout with $SEEDSIGNER_SRC.
"""
import argparse
import hashlib
import hmac
import importlib.util
import json
import os
import subprocess
import sys
import unicodedata

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)                                                   # implementation-app (has qsb2/)
WORKSPACE = os.path.abspath(os.path.join(APP, "..", "..", ".."))
SEEDSIGNER_SRC = os.environ.get("SEEDSIGNER_SRC") or os.path.join(WORKSPACE, "seedsigner", "src")
DEFAULT_JADE = os.path.join(WORKSPACE, "jade")

sys.path.insert(0, APP)
from qsb2 import p2wsh_pins, tx as qtx                                        # noqa: E402


LOADED = {}                                                                   # file name -> SHA256 of the bytes run


def _exec_file(name, path, **spec_kw):
    """Module `name` from the file at path, read once: the bytes hashed into LOADED are the bytes executed."""
    with open(path, "rb") as f:
        src = f.read()
    LOADED[os.path.basename(path)] = hashlib.sha256(src).hexdigest()
    spec = importlib.util.spec_from_file_location(name, path, **spec_kw)
    m = importlib.util.module_from_spec(spec)
    sys.modules[name] = m
    exec(compile(src, path, "exec"), m.__dict__)
    return m


def load_pqsb():
    """seedsigner.pqsb.{script,device} by file path, as a package named _pqsb_ref (no seedsigner/__init__ imports)."""
    d = os.path.join(SEEDSIGNER_SRC, "seedsigner", "pqsb")
    pkg = _exec_file("_pqsb_ref", os.path.join(d, "__init__.py"), submodule_search_locations=[d])
    out = []
    for name in ("script", "device"):                                          # script first: device imports it
        m = _exec_file(f"_pqsb_ref.{name}", os.path.join(d, name + ".py"))
        setattr(pkg, name, m)
        out.append(m)
    return out


def seedsigner_checkout():
    """'<HEAD> (clean)' or '<HEAD> (DIRTY)' of the SeedSigner checkout the modules were loaded from."""
    def git(*args):
        return subprocess.run(["git", "-C", SEEDSIGNER_SRC, *args], check=True, capture_output=True,
                              text=True).stdout
    try:
        head, dirty = git("rev-parse", "HEAD").strip(), bool(git("status", "--porcelain").strip())
    except (OSError, subprocess.CalledProcessError):
        return "(not a git checkout)"
    return f"{head} ({'DIRTY' if dirty else 'clean'})"


S, D = load_pqsb()
from embit import bech32, bip39                                               # noqa: E402
from embit.liquid.networks import NETWORKS as LIQUID_NETWORKS                 # noqa: E402
from embit.networks import NETWORKS                                           # noqa: E402
from embit.script import Script                                               # noqa: E402

TEST_MNEMONIC = ("fish inner face ginger orchard permit useful method fence kidney chuckle party favorite sunset "
                 "draw limb science crane oval letter slot invite sadness banana")        # jade/test_jade.py
PASSPHRASE = "pqsb-test"
JADE_TO_SS = {"localtest": "regtest", "testnet": "test"}
TXID = "ab" * 31 + "cd"                                  # display order; obviously synthetic
MAX_INDEX = (1 << 31) - 1


def check(cond, msg):
    """A gate that python -O does not skip."""
    if not cond:
        raise RuntimeError(msg)


# ---- derivation version 3, as specified in the Jade checkout's docs/pqsb.md (its reference code, adapted)
DERIVATION = 3
LABEL_ROOT, LABEL_LOCK = b"pqsb-segwit/v3/root", b"pqsb-segwit/v3/lock"
LABEL_SCALARS, LABEL_KEY = b"pqsb-segwit/v3/scalars", b"pqsb-segwit/v3/key"


def bip39_seed(mnemonic, passphrase=""):
    n = lambda s: unicodedata.normalize("NFKD", s).encode()                   # noqa: E731
    return hashlib.pbkdf2_hmac("sha512", n(mnemonic), b"mnemonic" + n(passphrase), 2048)


def lock_seeds_v3(seed, net, level_code, index):
    """(root32, lock32, scalar_seed, key_seed) of one lock from the 64-byte BIP 39 seed."""
    check(len(seed) == 64 and net in (0, 1) and 0 <= level_code < 1 << 32 and 0 <= index <= MAX_INDEX,
          "lock_seeds_v3: bad input")
    root32 = hmac.new(LABEL_ROOT, seed, hashlib.sha512).digest()[:32]
    msg = LABEL_LOCK + bytes([net]) + level_code.to_bytes(4, "big") + index.to_bytes(4, "big")
    lock32 = hmac.new(root32, msg, hashlib.sha256).digest()
    return (root32, lock32,
            hmac.new(lock32, LABEL_SCALARS, hashlib.sha256).digest(),
            hmac.new(lock32, LABEL_KEY, hashlib.sha256).digest())


# docs/pqsb.md, "Check values": (passphrase, net, level code, index, root32, lock32, scalar_seed, key_seed)
SPEC_CHECKS = [
    ("", 1, 80, 0, "a7bfbf80f8c89e1c55c9b284a5578460faacebe15bcb07e9b95e2cc58ee08dfd",
     "9198ce336be9a42aefb6064c573ec32af5ed8e37e4f370d11095dcbf0d095503",
     "ac0af6df97959ca28f755f81ee852299d8a8ee4a61eaa7a8b3952a1aeda3e73f",
     "123f721cc74e9ee0d53933ad59d17176787ce515a35a74baa0e67ee61ca24445"),
    ("", 1, 64, 1, "a7bfbf80f8c89e1c55c9b284a5578460faacebe15bcb07e9b95e2cc58ee08dfd",
     "cd4c59c79163086991d3c4eafa1fea62a6c89a794cee6ffdb8d380c0efec2756",
     "98fc8cd15cb77d4e4226558f4bb778a6432153e3c977736cad3644b9b9442dcb",
     "2fda6ceb0dc04a0e513e7ce1bc311d505ccf9edbe7c56fd4f6eab2105f192bb5"),
    ("", 1, 1080, 0, "a7bfbf80f8c89e1c55c9b284a5578460faacebe15bcb07e9b95e2cc58ee08dfd",
     "0576e6276cc81a569666e66aac5a59ae599f371f2151b9911a0fda5c109aeccd",
     "ff8fce86cc09c678d3bddbd4962ecf7a2cff3df99c7f18b5a139b5ac11cfe3df",
     "e5708b6e90f1eb949b9d6f789bc7e008a9b7c3aa6b429b3f1972f00207b6a475"),
    ("", 1, 95, 2147483647, "a7bfbf80f8c89e1c55c9b284a5578460faacebe15bcb07e9b95e2cc58ee08dfd",
     "4168388515fd417ff7662a4167cf783e686468eb6a3e6dd4db14f5402e586271",
     "196d16426d890ed7598eafc98321ca8a3f4c7f27802e837cd4cfbc7f07ed6967",
     "2658d12836b5da4d6c7e6da82398387cf54218c679a253badee5e633b30bb55c"),
    ("pqsb-test", 1, 80, 0, "509d015f44206065d7482f62e837273ffce05c9a8845ca5cb9d9b62084b53aa3",
     "e65d628120580edaa6e892dff4de951bfcba04aab63343f6ec5b2fb9174fb4ae",
     "f467fb41915b3e27a08fc7afdfbeb11d058ead9370aeddbeddac88e27fd3c59e",
     "37320f2c8459207339fc6569c7b4887fdc347cabd4d2ffd5092a7380763314a0"),
    ("", 0, 80, 0, "a7bfbf80f8c89e1c55c9b284a5578460faacebe15bcb07e9b95e2cc58ee08dfd",
     "9a944f6903682fbd137a19ca5483352ef31d7caef2bae1cec1957ea39b71c473",
     "b5ec1c81f249e02638e1ac8c9659c64f60e2002542921e299dc500545ff053c0",
     "6a9ced9c1f8e66a74ac974dc378cc2a508083050a5d628a195f2d5b7b9fb5d0e"),
]


def check_spec():
    """This file's derivation must give the six check values of docs/pqsb.md; its BIP 39 seed must be embit's."""
    for pp, net, lc, idx, *want in SPEC_CHECKS:
        seed = bip39_seed(TEST_MNEMONIC, pp)
        check(seed == bip39.mnemonic_to_seed(TEST_MNEMONIC, pp), "BIP 39 seed differs from embit's")
        got = [x.hex() for x in lock_seeds_v3(seed, net, lc, idx)]
        check(got == want, f"check value ({pp!r}, {net}, {lc}, {idx}) not reproduced: {got}")
    return len(SPEC_CHECKS)


def require_v3():
    """The loaded device.py must be at derivation version 3: its stream labels are the version-3 ones and it has
    lock_roots and lock_seeds (compared with this file for every vector). scalars_from_seed and key_from_seed must read
    the label constants at call time: their output must change when a constant does."""
    labels = (D.LABEL_SCALARS, D.LABEL_KEY)
    if labels != (LABEL_SCALARS, LABEL_KEY) or not hasattr(D, "lock_roots") or not hasattr(D, "lock_seeds"):
        raise RuntimeError(f"SeedSigner device.py is not at derivation version 3 (stream labels {labels}, lock_roots "
                           f"{'present' if hasattr(D, 'lock_roots') else 'missing'}): use a version-3 checkout")
    probe = bytes(range(32))
    scal, key = D.scalars_from_seed(probe, 64), D.key_from_seed(probe)
    D.LABEL_SCALARS, D.LABEL_KEY = b"pqsb-segwit/probe/scalars", b"pqsb-segwit/probe/key"
    try:
        check(D.scalars_from_seed(probe, 64) != scal, "scalars_from_seed does not read LABEL_SCALARS at call time")
        check(D.key_from_seed(probe) != key, "key_from_seed does not read LABEL_KEY at call time")
    finally:
        D.LABEL_SCALARS, D.LABEL_KEY = LABEL_SCALARS, LABEL_KEY
    check(D.scalars_from_seed(probe, 64) == scal and D.key_from_seed(probe) == key, "labels not restored")


AGREEMENT = {"lock_seeds": 0, "lock_roots": 0}                                 # vectors compared with device.py

# (mnemonic passphrase, jade network, level, index, test, number of outputs)
CASES = [
    ("", "localtest", 64, 0, False, 1),
    ("", "localtest", 80, 0, False, 2),
    ("", "localtest", 87, 1, False, 1),
    ("", "localtest", 95, MAX_INDEX, False, 1),
    ("", "localtest", 80, 0, True, 1),
    ("", "testnet", 80, 1, False, 1),
    (PASSPHRASE, "localtest", 64, 0, False, 8),
    (PASSPHRASE, "testnet", 87, MAX_INDEX, False, 2),
]


def output_addresses(ss_network, n):
    """n distinct synthetic P2WPKH addresses (hash160 bytes 0x11, 0x22, ...)."""
    return [Script(b"\x00\x14" + bytes([0x11 * (i + 1)]) * 20).address(NETWORKS[ss_network]) for i in range(n)]


def make_vector(passphrase, jade_net, level, index, test, nouts):
    ss_net = JADE_TO_SS[jade_net]
    seed = bip39_seed(TEST_MNEMONIC, passphrase)
    p = D.Params(ss_net, level, index, test)
    net, level_code = (0 if ss_net == "main" else 1), level + (1000 if test else 0)
    root32, lock32, scalar_seed, key_seed = lock_seeds_v3(seed, net, level_code, index)
    check(D.lock_roots(seed, p) == (root32, lock32), f"SeedSigner lock_roots disagrees: {p}")
    AGREEMENT["lock_roots"] += 1
    check(D.lock_seeds(seed, p) == (scalar_seed, key_seed), f"SeedSigner lock_seeds disagrees: {p}")
    AGREEMENT["lock_seeds"] += 1
    lock = D.Lock(p, scalar_seed, D.key_from_seed(key_seed))
    lengths, n, k = S.layout(level, test)
    check(len(lock.scalars) == n, "number of scalars differs from the layout")

    # the spend: one input (txid:1, 100000 sats), nouts outputs
    amount, vout, version, locktime, sequence = 100_000, 1, 2, 500_000, 0xFFFFFFFD
    addrs = output_addresses(ss_net, nouts)
    sats = [90_000] if nouts == 1 else [12_000 - 1_000 * i for i in range(nouts)]
    spks = [D.address_to_scriptpubkey(a).data for a in addrs]
    digest = S.bip143_digest(version, TXID, vout, sequence, list(zip(sats, spks)), locktime,
                             S.last_script_code(lock.script), amount)

    # ---- self-check against qsb2
    ref = p2wsh_pins.PinLock(lock.scalars, lock.key, lengths, k)               # runs check_setup
    check(ref.script == lock.script, "script differs from qsb2")
    check(ref.pub == lock.pub, "pubkey differs from qsb2")
    check(qtx.p2wsh_address(ss_net, ref.script) == lock.address, "address differs from qsb2")
    check([0] + S.separators_after(lock.script) == ref.codes, "codeseparator positions differ from qsb2")
    t = qtx.Tx(version, locktime)
    t.inputs.append(qtx.Input(TXID, vout, sequence))
    for v, spk in zip(sats, spks):
        t.outputs.append((v, spk))
    check(t.bip143_digest(0, S.last_script_code(lock.script), amount) == int.from_bytes(digest, "big"),
          "digest differs from qsb2")
    check(amount - sum(sats) >= 0 and all(v >= 330 for v in sats), "the spend breaks the output rules")

    return {
        "mnemonic": TEST_MNEMONIC, "passphrase": passphrase, "network": jade_net, "level": level, "index": index,
        "test": test,
        "derivation": DERIVATION,
        "root32": root32.hex(), "lock32": lock32.hex(), "scalar_seed": scalar_seed.hex(), "key_seed": key_seed.hex(),
        "pubkey": lock.pub.hex(),
        "scalars_sha256": hashlib.sha256(b"".join(s.to_bytes(32, "big") for s in lock.scalars)).hexdigest(),
        "script_sha256": hashlib.sha256(lock.script).hexdigest(), "script_len": len(lock.script),
        "fingerprint": lock.fingerprint, "address": lock.address,
        "spend": {"txid": TXID, "vout": vout, "amount": amount,
                  "outputs": [[v, a] for v, a in zip(sats, addrs)],
                  "version": version, "locktime": locktime, "sequence": sequence, "digest": digest.hex()},
    }


# ---- output addresses: what the device must accept for a spend's network (with the scriptPubKey) or reject
BECH32_CHARS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
BASE58_CHARS = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def spk_p2pkh(h): return b"\x76\xa9\x14" + h + b"\x88\xac"
def spk_p2sh(h): return b"\xa9\x14" + h + b"\x87"
def spk_witness(ver, prog): return bytes([0x50 + ver if ver else 0, len(prog)]) + prog


def addr_of(spk, net):
    return Script(spk).address(net)


def one_char_changed(a):
    """a with one character near its end replaced by the next one of its alphabet: the checksum no longer holds."""
    chars = BECH32_CHARS if "1" in a and a.split("1")[0] in ("bc", "tb", "bcrt") else BASE58_CHARS
    i = len(a) - 3
    return a[:i] + chars[(chars.index(a[i]) + 1) % len(chars)] + a[i + 1:]


BECH32, BECH32M = bech32.Encoding.BECH32, bech32.Encoding.BECH32M


def bech32_raw(hrp, ver, prog, encoding):
    """A witness address with the given checksum encoding, whether or not it is the right one for ver and prog."""
    return bech32.bech32_encode(encoding, hrp, [ver] + bech32.convertbits(prog, 8, 5))


def mixed_case(a):
    """a with its first letter after the separator in upper case (a bech32 string must be all one case)."""
    i = next(i for i in range(a.index("1") + 1, len(a)) if a[i].isalpha())
    return a[:i] + a[i].upper() + a[i + 1:]


def address_cases():
    """(jade network of the spend, what, address, expected scriptPubKey or None if it must be rejected)."""
    reg, tst, main = NETWORKS["regtest"], NETWORKS["test"], NETWORKS["main"]
    h20, h20b, h32, x32 = bytes([0x33]) * 20, bytes([0x44]) * 20, bytes([0x66]) * 32, bytes([0x77]) * 32
    p2pkh, p2sh = spk_p2pkh(h20), spk_p2sh(h20b)
    wpkh, wsh, tr = spk_witness(0, h20), spk_witness(0, h32), spk_witness(1, x32)
    reg_wpkh, reg_pkh = addr_of(wpkh, reg), addr_of(p2pkh, reg)
    return [
        ("localtest", "regtest P2PKH", reg_pkh, p2pkh),
        ("localtest", "regtest P2SH", addr_of(p2sh, reg), p2sh),
        ("localtest", "regtest P2WPKH", reg_wpkh, wpkh),
        ("localtest", "regtest P2WSH", addr_of(wsh, reg), wsh),
        ("localtest", "regtest P2TR (bech32m)", addr_of(tr, reg), tr),
        ("testnet", "testnet P2WPKH", addr_of(wpkh, tst), wpkh),
        ("testnet", "testnet P2TR (bech32m)", addr_of(tr, tst), tr),
        ("testnet", "testnet P2PKH (base58: the same string as on regtest)", addr_of(p2pkh, tst), p2pkh),
        ("testnet", "regtest P2SH on testnet (base58 prefixes are shared)", addr_of(p2sh, reg), p2sh),
        ("localtest", "mainnet P2PKH (base58)", addr_of(p2pkh, main), None),
        ("localtest", "mainnet P2SH (base58)", addr_of(p2sh, main), None),
        ("localtest", "mainnet P2WPKH (bech32)", addr_of(wpkh, main), None),
        ("localtest", "mainnet P2TR (bech32m)", addr_of(tr, main), None),
        ("testnet", "mainnet P2WPKH (bech32)", addr_of(wpkh, main), None),
        ("localtest", "testnet P2WPKH (bech32) on regtest", addr_of(wpkh, tst), None),
        ("localtest", "testnet P2TR (bech32m) on regtest", addr_of(tr, tst), None),
        ("testnet", "regtest P2WPKH (bech32) on testnet", reg_wpkh, None),
        ("localtest", "Liquid P2WPKH (bech32, ex)", addr_of(wpkh, LIQUID_NETWORKS["liquidv1"]), None),
        ("localtest", "Elements regtest P2WPKH (bech32, ert)", addr_of(wpkh, LIQUID_NETWORKS["elementsregtest"]), None),
        ("localtest", "Liquid P2SH (base58)", addr_of(p2sh, LIQUID_NETWORKS["liquidv1"]), None),
        ("localtest", "Elements regtest P2SH (base58)", addr_of(p2sh, LIQUID_NETWORKS["elementsregtest"]), None),
        ("testnet", "Liquid testnet P2SH (base58)", addr_of(p2sh, LIQUID_NETWORKS["liquidtestnet"]), None),
        ("localtest", "regtest P2WPKH, one character changed", one_char_changed(reg_wpkh), None),
        ("localtest", "regtest P2PKH, one character changed", one_char_changed(reg_pkh), None),
        ("localtest", "regtest P2WPKH in upper case", reg_wpkh.upper(), None),
        ("localtest", "regtest P2WPKH as a bitcoin: URI", "bitcoin:" + reg_wpkh, None),
        ("localtest", "regtest P2WPKH with a trailing space", reg_wpkh + " ", None),
        ("localtest", "regtest witness v2 (bech32m)", bech32.encode("bcrt", 2, list(h32)), None),
        ("localtest", "regtest witness v1 of 20 bytes", bech32.encode("bcrt", 1, list(h20)), None),
        ("localtest", "regtest witness v1 of 40 bytes", bech32.encode("bcrt", 1, list(h32 + h20[:8])), None),
        ("localtest", "the empty string", "", None),
        ("localtest", "99 characters", "bcrt1q" + "q" * 93, None),
        # regressions (added after review; appended so that the earlier cases keep their places)
        ("localtest", "regtest witness v0 of 21 bytes (bech32)", bech32_raw("bcrt", 0, h20 + b"\x33", BECH32), None),
        ("localtest", "regtest P2TR encoded as bech32", bech32_raw("bcrt", 1, x32, BECH32), None),
        ("localtest", "regtest P2WPKH encoded as bech32m", bech32_raw("bcrt", 0, h20, BECH32M), None),
        ("localtest", "regtest P2WPKH in mixed case", mixed_case(reg_wpkh), None),
        ("localtest", "regtest P2WPKH with a leading space", " " + reg_wpkh, None),
        ("testnet", "mainnet P2PKH (base58) on testnet", addr_of(p2pkh, main), None),
    ]


def make_addresses():
    """The address cases, each checked by the reference's own check_spend (a one-output spend-request)."""
    seed = bip39_seed(TEST_MNEMONIC, "")
    out = []
    for jade_net, what, address, spk in address_cases():
        check(address is not None and len(address) < 100, f"{what}: no address of under 100 characters")
        msg = {"type": "spend-request", "network": JADE_TO_SS[jade_net], "level": 64, "index": 0, "test": False,
               "outpoint": f"{TXID}:1", "amount": 100_000, "outputs": [[1_000, address]]}
        try:
            sp = D.check_spend(seed, msg)
            got = sp.outputs[0][2]
        except D.PQSBError as e:
            check(str(e).startswith("an address not of"), f"{what}: rejected for another reason: {e}")
            got = None
        check(got == spk, f"{what}: the reference gives {got.hex() if got else None}, "
                          f"expected {spk.hex() if spk else None}")
        check(spk is None or len(spk) <= 42, f"{what}: scriptPubKey over 42 bytes")
        out.append({"network": jade_net, "what": what, "address": address, "accepted": spk is not None,
                    "spk": spk.hex() if spk else ""})
    check(len({(a["network"], a["address"]) for a in out}) == len(out), "duplicate address cases")
    return out


# ---- C output
def c_str(s):
    return json.dumps(s)                                    # ASCII-only strings here: JSON quoting is valid C


def c_bytes(hexstr):
    b = bytes.fromhex(hexstr)
    return "{" + ", ".join(f"0x{x:02x}" for x in b) + "}"


HEADER = """\
/* GENERATED FILE - DO NOT EDIT.
 * Generated by PQSB/pqai-btc-everything/implementation-app/experiments/jade_vectors.py
 * Same content as test_data/pqsb_vectors.json. Byte fields are in the order of the JSON hex strings; txid is in
 * display order. `network` is the Jade network name (e.g. "localtest"). Derivation version 3: root32 and lock32 are
 * the lock's version-3 roots, from the 64-byte BIP39 seed. */
#ifndef PQSB_VECTORS_INC
#define PQSB_VECTORS_INC

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PQSB_VECTOR_MAX_OUTPUTS 8

typedef struct {
    uint64_t sats;
    const char* address;
} pqsb_vector_output_t;

typedef struct {
    uint8_t txid[32]; /* display order */
    uint32_t vout;
    uint64_t amount;
    size_t num_outputs;
    pqsb_vector_output_t outputs[PQSB_VECTOR_MAX_OUTPUTS];
    int32_t version;
    uint32_t locktime;
    uint32_t sequence;
    uint8_t digest[32];
} pqsb_vector_spend_t;

typedef struct {
    const char* mnemonic;
    const char* passphrase;
    const char* network; /* Jade network name */
    uint8_t level;
    uint32_t index;
    bool test;
    uint8_t derivation; /* the version of the derivation: 3 */
    uint8_t root32[32];
    uint8_t lock32[32];
    uint8_t scalar_seed[32];
    uint8_t key_seed[32];
    uint8_t pubkey[33];
    uint8_t scalars_sha256[32];
    uint8_t script_sha256[32];
    size_t script_len;
    uint8_t fingerprint[4];
    const char* address;
    pqsb_vector_spend_t spend;
} pqsb_vector_t;

static const pqsb_vector_t PQSB_VECTORS[] = {
"""


def write_inc(vectors, addresses, path):
    out = [HEADER]
    for v in vectors:
        sp = v["spend"]
        outs = ", ".join("{%d, %s}" % (a, c_str(b)) for a, b in sp["outputs"])
        out.append(f"""\
    {{
        .mnemonic = {c_str(v['mnemonic'])},
        .passphrase = {c_str(v['passphrase'])},
        .network = {c_str(v['network'])},
        .level = {v['level']},
        .index = {v['index']}u,
        .test = {'true' if v['test'] else 'false'},
        .derivation = {v['derivation']},
        .root32 = {c_bytes(v['root32'])},
        .lock32 = {c_bytes(v['lock32'])},
        .scalar_seed = {c_bytes(v['scalar_seed'])},
        .key_seed = {c_bytes(v['key_seed'])},
        .pubkey = {c_bytes(v['pubkey'])},
        .scalars_sha256 = {c_bytes(v['scalars_sha256'])},
        .script_sha256 = {c_bytes(v['script_sha256'])},
        .script_len = {v['script_len']},
        .fingerprint = {c_bytes(v['fingerprint'])},
        .address = {c_str(v['address'])},
        .spend = {{
            .txid = {c_bytes(sp['txid'])},
            .vout = {sp['vout']}u,
            .amount = {sp['amount']}ull,
            .num_outputs = {len(sp['outputs'])},
            .outputs = {{{outs}}},
            .version = {sp['version']},
            .locktime = {sp['locktime']}u,
            .sequence = {sp['sequence']}u,
            .digest = {c_bytes(sp['digest'])},
        }},
    }},
""")
    out.append("};\n\n#define PQSB_NUM_VECTORS (sizeof(PQSB_VECTORS) / sizeof(PQSB_VECTORS[0]))\n\n")
    out.append(write_addresses_inc(addresses))
    out.append("#endif /* PQSB_VECTORS_INC */\n")
    with open(path, "w", newline="\n") as f:
        f.write("".join(out))


ADDRESSES_HEADER = """\
/* Output addresses for a spend on `network` (also in test_data/pqsb_addresses.json, same generator): an accepted
 * address with its scriptPubKey, or one that must be rejected (spk_len 0). Each was run through the reference's
 * check_spend. */
#define PQSB_VECTOR_MAX_SPK 42

typedef struct {
    const char* network; /* Jade network name of the spend */
    const char* what;
    const char* address;
    bool accepted;
    uint8_t spk[PQSB_VECTOR_MAX_SPK];
    size_t spk_len;
} pqsb_vector_address_t;

static const pqsb_vector_address_t PQSB_ADDRESSES[] = {
"""


def write_addresses_inc(addresses):
    out = [ADDRESSES_HEADER]
    for a in addresses:
        spk = c_bytes(a["spk"]) if a["spk"] else "{0}"
        out.append(f"""\
    {{
        .network = {c_str(a['network'])},
        .what = {c_str(a['what'])},
        .address = {c_str(a['address'])},
        .accepted = {'true' if a['accepted'] else 'false'},
        .spk = {spk},
        .spk_len = {len(a['spk']) // 2},
    }},
""")
    out.append("};\n\n#define PQSB_NUM_ADDRESSES (sizeof(PQSB_ADDRESSES) / sizeof(PQSB_ADDRESSES[0]))\n\n")
    return "".join(out)


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--jade", default=DEFAULT_JADE, help="Jade checkout (default: the sibling checkout)")
    a = ap.parse_args()
    checkout = seedsigner_checkout()
    nspec = check_spec()
    require_v3()
    vectors = [make_vector(*c) for c in CASES]
    for v in vectors:
        if v["level"] in (64, 80):
            check(v["script_len"] == 1985, f"script_len {v['script_len']} at level {v['level']}, expected 1985")
    check(AGREEMENT == {"lock_roots": len(vectors), "lock_seeds": len(vectors)},
          f"not every vector was compared with SeedSigner: {AGREEMENT}")
    addresses = make_addresses()
    json_path = os.path.join(a.jade, "test_data", "pqsb_vectors.json")
    addresses_path = os.path.join(a.jade, "test_data", "pqsb_addresses.json")
    inc_path = os.path.join(a.jade, "main", "pqsb_vectors.inc")
    os.makedirs(os.path.dirname(json_path), exist_ok=True)
    with open(json_path, "w", newline="\n") as f:
        json.dump(vectors, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(addresses_path, "w", newline="\n") as f:
        json.dump(addresses, f, indent=2, sort_keys=True)
        f.write("\n")
    write_inc(vectors, addresses, inc_path)
    print(f"derivation {DERIVATION}: {nspec} check values reproduced; SeedSigner lock_roots and lock_seeds agree for "
          f"{AGREEMENT['lock_roots']} and {AGREEMENT['lock_seeds']} of {len(vectors)} vectors. SeedSigner checkout at "
          f"{checkout}, sha256 " + ", ".join(f"{k} {h}" for k, h in sorted(LOADED.items())))
    print(f"{len(vectors)} vectors, all checked against qsb2, and {len(addresses)} address cases, checked by the "
          f"reference's check_spend -> test_data/pqsb_vectors.json, test_data/pqsb_addresses.json and "
          f"main/pqsb_vectors.inc of {os.path.basename(os.path.abspath(a.jade))}")

if __name__ == "__main__":
    main()
