"""Experiment: the host side of SegWit PQSB with the lock's ordinary key on a Blockstream Jade, run end to end on regtest.

The device is the Jade firmware's PQSB port (branch pqsb of the jade clone beside the PQSB clone), reached through
jadepy's pqsb_get_lock, pqsb_get_secrets and pqsb_sign. Typically the QEMU emulator built with --ci, whose screens
confirm themselves, stands in for the device. EXPERIMENTAL and regtest only: the script asks for the 'localtest'
network and nothing else (the device refuses mainnet; testnet is not offered here). It replaces the device's wallet
with a test mnemonic (debug_set_mnemonic), so --jade must be a tcp: emulator address unless
--i-know-this-wipes-the-device-wallet is given. Before funding, the lock's form is checked against qsb2's rebuild, and
its public key, address and fingerprint against the Jade checkout's fixed vectors (test_data/pqsb_vectors.json) when
they have this lock; the binding check is the full rebuild from the secrets.

The flow is seedsigner_host.py's with the QR transfer replaced by jadepy calls. Cases (each prints PASS or FAIL; any
FAIL makes the exit status 1):
  normal  lock -> the script cross-checked -> funded -> secrets -> search -> device signs -> consensus library and
          testmempoolaccept accept -> broadcast, mined, gettxout shows the coin spent
  A       the host never asks the device to sign and signs the last check with a key of its own -> both reject
          (control: the same transaction with the device's signature is accepted)
  C       the device's signature for outputs X put on a searched spend with outputs Y -> both reject
          (controls: the device's signature for X is accepted on X; the same Y transaction with the device's own
          signature for Y is accepted. The second asks the device to sign Y, so C needs a device that confirms its
          own screens, a --ci build; one waiting for a person blocks there until jadepy's timeout)
  B       (--case-b-libjade) device-only, on a libjade built with --no-ci, without bitcoind: the host asks the device
          to sign (and to release the secrets for) a spend to the attacker's address; the user, who sees that address
          on the output screen, rejects there; the device answers CBOR_RPC_USER_CANCELLED with no result

Run from implementation-app with the Jade checkout's venv (Python 3.12; how to make it: "Python on the host" in the
Jade checkout's docs/pqsb.md) and the checkout on PYTHONPATH (for its jadepy). BITCOIN_BIN is the directory holding
bitcoind:
    J=../../../jade
    BITCOIN_BIN=/opt/homebrew/bin PYTHONPATH=$J $J/.venv-pqsb/bin/python experiments/jade_host.py \
        --jade tcp:localhost:30121 [--level 64] [--index 0] [--test] [--cases normal,A,C]
Case B runs inside Jade's builder image (libjade is a Linux x86-64 library), after build_linux was made with
./libjade/make_libjade.sh Debug --no-ci and with the image's Python packages in .pylibs-linux ("Python inside the
image" in docs/pqsb.md). From the Jade checkout, with IMG the builder image of its Dockerfile.qemu and E this folder:
    docker run --rm --platform linux/amd64 -e PYTHONDONTWRITEBYTECODE=1 -e PYTHONPATH=/jade/.pylibs-linux:/jade \
        -e LD_LIBRARY_PATH=/jade/build_linux/libjade -v $PWD:/jade -v $E:/exp:ro $IMG /bin/bash -c \
        'cd /jade && python /exp/jade_host.py --case-b-libjade [--level 64] [--index 0] [--test] [--screens DIR]'

The host gets the lock's scalars from the 32-byte scalar_seed with SeedSigner's reference rule
(seedsigner.pqsb.device.scalars_from_seed), loaded by file path as experiments/jade_vectors.py does. That checkout must
be at derivation version 3, the device's; at start-up the function must give the scalars of the Jade checkout's first
fixed vector. That module
imports embit; if the interpreter has none, the SeedSigner venv's site-packages is appended to the end of sys.path
(read only; $SEEDSIGNER_SITE overrides its location).

The secrets: pqsb_get_secrets returns the lock's 32-byte scalar seed, from which every scalar follows. A spend shows
far less (one opening per position, 8 or 9, and the tags of the pinned positions), and the level's bound is for a
forger who has only that. So once the seed has left the device the lock is protected only by its ordinary ECDSA key,
whether or not the spend is mined, and so is every coin at its address: treat each lock as single-use, never fund it
again and spend anything left on it promptly. The seed is not encrypted because this host, its recipient, needs it to
search.
"""
SECRETS_NOTE = ('Each lock is single-use: once pqsb_get_secrets has released its scalar seed, the lock is protected only '
                'by its ordinary ECDSA key, whether or not the spend is mined. Never fund it again; spend anything left '
                'on it promptly.')
import argparse
import glob
import hashlib
import importlib.util
import json
import os
import shutil
import socket
import sys
import time
import traceback

sys.dont_write_bytecode = True                     # leave no __pycache__ in either checkout

HERE = os.path.dirname(os.path.abspath(__file__))
APP = os.path.dirname(HERE)                        # implementation-app (has qsb2/)
WORKSPACE = os.path.abspath(os.path.join(APP, '..', '..', '..'))
SEEDSIGNER_SRC = os.environ.get('SEEDSIGNER_SRC') or os.path.join(WORKSPACE, 'seedsigner', 'src')

NETWORK = 'localtest'                              # Jade's name for regtest; the only network this script uses
# test_jade.py's mnemonic, also that of the Jade PQSB vectors: a well-known test mnemonic, regtest only
MNEMONIC = ('fish inner face ginger orchard permit useful method fence kidney chuckle party favorite sunset '
            'draw limb science crane oval letter slot invite sadness banana')
FAILED = []


def report(case, ok, detail):
    print(f'{"PASS" if ok else "FAIL"} {case}: {detail}', flush=True)
    if not ok: FAILED.append(case)
    return ok


# ---------------------------------------------------------------- the regtest flow (QEMU or any Jade over serial/TCP)
def load_reference():
    """seedsigner.pqsb.{script,device} by file path as package _pqsb_ref (no seedsigner/__init__ imports)."""
    try:
        import embit                                                           # noqa: F401
    except ImportError:
        site = os.environ.get('SEEDSIGNER_SITE') or next(iter(glob.glob(
            os.path.join(WORKSPACE, 'seedsigner', '.venv', 'lib', 'python3*', 'site-packages'))), None)
        if not site: raise SystemExit('embit not found: set SEEDSIGNER_SITE to a site-packages that has it')
        sys.path.append(site)
    d = os.path.join(SEEDSIGNER_SRC, 'seedsigner', 'pqsb')
    spec = importlib.util.spec_from_file_location('_pqsb_ref', os.path.join(d, '__init__.py'),
                                                  submodule_search_locations=[d])
    pkg = importlib.util.module_from_spec(spec)
    sys.modules['_pqsb_ref'] = pkg
    spec.loader.exec_module(pkg)
    out = []
    for name in ('script', 'device'):                                          # script first: device imports it
        sub = importlib.util.spec_from_file_location(f'_pqsb_ref.{name}', os.path.join(d, name + '.py'))
        m = importlib.util.module_from_spec(sub)
        sys.modules[f'_pqsb_ref.{name}'] = m
        sub.loader.exec_module(m)
        setattr(pkg, name, m)
        out.append(m)
    use_v3_labels(*out)
    return out


# The device's derivation is version 3 (Jade's docs/pqsb.md): its scalar seed gives the scalars through the stream
# labelled 'pqsb-segwit/v3/scalars'
V3_LABEL_SCALARS, V3_LABEL_KEY = b'pqsb-segwit/v3/scalars', b'pqsb-segwit/v3/key'


def use_v3_labels(S, D):
    """Require the loaded device.py to be at derivation version 3, then check that scalars_from_seed honours its label:
    it must read the constant at call time, and it must give the scalars of the Jade checkout's first fixed vector
    (derivation 3) from that vector's seed."""
    labels = (D.LABEL_SCALARS, D.LABEL_KEY)
    if labels != (V3_LABEL_SCALARS, V3_LABEL_KEY):
        raise SystemExit(f'SeedSigner device.py is not at derivation version 3 (stream labels {labels}): use a '
                         'version-3 checkout')
    probe = bytes(range(32))
    before = D.scalars_from_seed(probe, 64)
    D.LABEL_SCALARS = b'pqsb-segwit/probe/scalars'
    try:
        if D.scalars_from_seed(probe, 64) == before:
            raise SystemExit('SeedSigner scalars_from_seed does not read LABEL_SCALARS at call time')
    finally:
        D.LABEL_SCALARS = V3_LABEL_SCALARS
    import jadepy
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(jadepy.__file__))), 'test_data',
                        'pqsb_vectors.json')
    with open(path) as f: v = json.load(f)[0]
    if v.get('derivation') != 3: raise SystemExit(f'{path}: the fixed vectors are not of derivation 3')
    scalars = D.scalars_from_seed(bytes.fromhex(v['scalar_seed']), v['level'], v['test'])
    got = hashlib.sha256(b''.join(x.to_bytes(32, 'big') for x in scalars)).hexdigest()
    if got != v['scalars_sha256']:
        raise SystemExit(f"SeedSigner scalars_from_seed does not give the first fixed vector's scalars ({path})")
    print("host scalars: SeedSigner device.py at version 3; known answer of the first fixed vector "
          "(test_data/pqsb_vectors.json) PASS", flush=True)


def free_port():
    with socket.socket() as s:
        s.bind(('127.0.0.1', 0))
        return s.getsockname()[1]


class Spend:
    """What the normal flow builds, shared by the cases: node, device, lock, coin, the honest spend and its signature."""


def lock_cross_check(qsb2, lock_msg, level, test):
    """Before funding, a check of form only: qsb2 rebuilds the script from the commitments the device's script carries
    and the device's public key, at qsb2's lengths and pins for this level; it must come out byte for byte the same,
    and give the device's address and fingerprint. The commitments and the key are both the device's word here; what
    binds the lock to the device's secrets is the full rebuild from the scalars after pqsb_get_secrets."""
    p2wsh_pins, tx = qsb2
    script, pub = lock_msg['script'], lock_msg['pubkey']
    limits, n, k = p2wsh_pins.LEVELS[level]
    if test: limits = (59,) * len(limits)
    pushed = []
    for j in range(n):
        if script[21 * j] != 20: return 'the script does not start with the commitments'
        pushed.append(script[21 * j + 1:21 * j + 21])
    if p2wsh_pins.script_of(pushed[::-1], pub, limits, k) != script: return 'qsb2 rebuilds a different script'
    if tx.p2wsh_address('regtest', script) != lock_msg['address']: return 'the script does not give the address'
    if hashlib.sha256(script).digest()[:4] != lock_msg['fingerprint']: return 'the script does not give the fingerprint'
    return None


def vector_check(lock_msg, a):
    """The host knows this harness's mnemonic: where the Jade checkout's fixed vectors (test_data/pqsb_vectors.json,
    from the SeedSigner reference) have this lock, its public key, address and fingerprint must be theirs. None when
    they agree, the reason when not, 'skip' when there is no vector for it, ('nofile', path, why) when the vectors
    cannot be read."""
    import jadepy
    path = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(jadepy.__file__))), 'test_data',
                        'pqsb_vectors.json')
    try:
        with open(path) as f: vectors = json.load(f)
    except (OSError, ValueError) as e:
        return ('nofile', path, f'{type(e).__name__}: {e}')
    v = next((v for v in vectors if v['mnemonic'] == MNEMONIC and not v['passphrase'] and v['network'] == NETWORK
              and (v['level'], v['index'], v['test']) == (a.level, a.index, a.test)), None)
    if v is None: return 'skip'
    if bytes.fromhex(v['pubkey']) != lock_msg['pubkey']: return 'the public key is not the vector\'s'
    if v['address'] != lock_msg['address']: return 'the address is not the vector\'s'
    if bytes.fromhex(v['fingerprint']) != lock_msg['fingerprint']: return 'the fingerprint is not the vector\'s'
    return None


def check_lock_against_vector(lock_msg, a):
    bad = vector_check(lock_msg, a)
    if bad == 'skip':
        print('note: no fixed vector for this mnemonic, level, index and test; the vector check is skipped', flush=True)
        return True
    if isinstance(bad, tuple):
        print(f'note: the fixed vectors could not be read from {bad[1]} ({bad[2]}); the vector check is skipped',
              flush=True)
        return True
    return report('lock vs fixed vector', bad is None, bad or 'public key, address and fingerprint are those of '
                  'pqsb_vectors.json (the SeedSigner reference, independent of the device)')


def prepare(s, a):
    """Fills s; the caller stops s.node and disconnects s.jade whatever happens here."""
    sys.path.insert(0, APP)
    sys.path.insert(0, HERE)
    from qsb2 import check, p2wsh_pins, tx as qtx
    from hw_cosign_regtest import HostLock, search_spend
    from jadepy import JadeAPI
    S, D = load_reference()

    s.check, s.qtx, s.search_spend, s.a = check, qtx, search_spend, a
    s.base = dict(network=NETWORK, level=a.level, index=a.index, test=a.test)
    # Bind the node before its startup runs: Node.__init__ can fail (or be interrupted) after it has made the datadir
    # and spawned bitcoind, and the caller's cleanup must still find them
    s.node = check.Node.__new__(check.Node)
    s.node.__init__(port=a.rpcport or free_port())
    jade = JadeAPI.create_serial(device=a.jade, timeout=600)
    jade.connect()
    s.jade = jade
    info = s.jade.get_version_info()
    print(f'device: {info["BOARD_TYPE"]} {info["JADE_VERSION"]}; bitcoind on rpc port {s.node.port}, '
          f'datadir {s.node.dir}', flush=True)
    assert s.jade.set_mnemonic(MNEMONIC) is True

    # 1. The lock, from the device's public answer; cross-checked before any coin is sent to it
    lk = s.lock_msg = s.jade.pqsb_get_lock(NETWORK, a.level, a.index, test=a.test)
    print(f'lock {lk["fingerprint"].hex()}: level {a.level}{" (test)" if a.test else ""}, #{a.index}, '
          f'{lk["address"]}, pubkey {lk["pubkey"].hex()}, script {len(lk["script"]):,} bytes', flush=True)
    bad = lock_cross_check((p2wsh_pins, qtx), lk, a.level, a.test)
    ok = report('lock form check', bad is None, bad or "qsb2's rebuild from the device's commitments and public key "
                'at this level\'s lengths and pins is the device script; address and fingerprint match (binding '
                'check: the rebuild from the secrets, below)')
    if not (check_lock_against_vector(lk, a) and ok):
        raise SystemExit('refusing to fund a lock that does not check')

    # 2. Fund it from the node's wallet
    s.fid = s.node.call('sendtoaddress', lk['address'], 0.001)
    s.fund_hex = s.node.call('gettransaction', s.fid)['hex']
    fund = qtx.parse_tx(bytes.fromhex(s.fund_hex))
    spk = qtx.script_of_address(lk['address'], 'regtest')
    s.vout = next(i for i, (_, o) in enumerate(fund.outputs) if o == spk)
    s.amount = fund.outputs[s.vout][0]
    s.node.call('generatetoaddress', 1, s.node.addr)
    print(f'funded: {s.fid}:{s.vout}, {s.amount:,} sats', flush=True)

    # 3. The secrets for the honest spend: the user confirms its outputs on the device
    s.value = s.amount - 2_000
    s.honest_to = s.node.call('getnewaddress')
    s.coin = dict(txid=bytes.fromhex(s.fid), vout=s.vout, amount=s.amount)
    seed = s.jade.pqsb_get_secrets(NETWORK, a.level, a.index, outputs=[dict(sats=s.value, address=s.honest_to)],
                                   test=a.test, **s.coin)
    scalars = D.scalars_from_seed(seed, a.level, a.test)
    del seed
    lengths, _, k = S.layout(a.level, a.test)
    s.lock = HostLock(scalars, lk['pubkey'], lengths, k)
    same = s.lock.script == lk['script']
    if not report('secrets give the lock', same, 'the scalars rebuild the device script byte for byte' if same else
                  'the script rebuilt from the scalars and public key differs from the device script'):
        raise SystemExit('the secrets do not give the lock')

    # 4. The search, then the device's signature
    s.tx, tries, secs = search(s, s.honest_to)
    print(f'host search (honest spend): {tries:,} tries, {secs:.1f} s (qsb2 expects about '
          f'{s.lock.owner_tries():,.0f})', flush=True)
    s.search_times = [(tries, secs)]
    s.sig = device_sign(s, s.tx, s.honest_to)
    s.tx.inputs[0].witness[0] = s.sig


def search(s, to_addr):
    t0 = time.time()
    tx, tries = s.search_spend(s.lock, s.fid, s.vout, s.amount, s.qtx.script_of_address(to_addr, 'regtest'),
                               s.value, False)
    return tx, tries, time.time() - t0


def device_sign(s, tx, to_addr):
    return s.jade.pqsb_sign(NETWORK, s.a.level, s.a.index, outputs=[dict(sats=s.value, address=to_addr)],
                            version=tx.version, locktime=tx.locktime, sequence=tx.inputs[0].sequence,
                            test=s.a.test, **s.coin)


def with_sig(s, tx, sig):
    t = s.qtx.parse_tx(tx.serialize())
    t.inputs[0].witness[0] = sig
    return t


def verdict(s, tx):
    """(consensus library, testmempoolaccept allowed, its text) for tx. A missing verifier is None: not a pass."""
    raw = tx.serialize().hex()
    c = s.check.consensus(raw, s.fund_hex, s.vout)
    r = s.node.call('testmempoolaccept', [raw])[0]
    return c, r['allowed'], s.check.verdict(r)


def accepted(v): return v[0] is True and v[1] is True
def rejected(v): return v[0] is False and v[1] is False


def case_a(s):
    """A: the host signs the last check itself, with a random key, never asking the device."""
    from qsb2 import ecc
    key = 1 + int.from_bytes(os.urandom(32), 'big') % (ecc.N - 1)
    z = s.tx.bip143_digest(0, s.lock.script[s.lock.codes[-1]:], s.amount)
    forged = with_sig(s, s.tx, ecc.der(*ecc.sign(key, z)))
    v, ctl = verdict(s, forged), verdict(s, s.tx)
    report('case A (host signs with its own key)', rejected(v) and accepted(ctl),
           f'forged: consensus {v[0]}, mempool {v[2]}; control (same tx, device signature): consensus {ctl[0]}, '
           f'mempool {ctl[2]}')


def case_c(s):
    """C: the device's signature for outputs X (the honest spend) put on a searched spend with outputs Y.
    The second control asks the device to sign Y itself: it needs a device that confirms its own screens (QEMU or
    libjade built with --ci); a device waiting for a person blocks there until jadepy's timeout."""
    x = verdict(s, s.tx)                                         # control: the signature for X is good on X
    if not report('case C: the device signature is valid on its own outputs X', accepted(x),
                  f'consensus {x[0]}, mempool {x[2]}'):
        return
    evil_to = s.node.call('getnewaddress')
    evil, tries, secs = search(s, evil_to)
    s.search_times.append((tries, secs))
    print(f'host search (redirect to {evil_to}): {tries:,} tries, {secs:.1f} s', flush=True)
    moved = with_sig(s, evil, s.sig)
    own = with_sig(s, evil, device_sign(s, evil, evil_to))      # control: the device signs Y itself
    v, ctl = verdict(s, moved), verdict(s, own)
    report("case C (device's signature moved to other outputs)", rejected(v) and accepted(ctl),
           f'moved: consensus {v[0]}, mempool {v[2]}; control (same Y tx, device signature for Y): consensus {ctl[0]},'
           f' mempool {ctl[2]}')


def case_normal(s):
    v = verdict(s, s.tx)
    if not report('normal spend: consensus and mempool', accepted(v), f'consensus {v[0]}, mempool {v[2]}'):
        return
    txid = s.node.call('sendrawtransaction', s.tx.serialize().hex())
    s.node.call('generatetoaddress', 1, s.node.addr)
    conf = s.node.call('getrawtransaction', txid, True, s.node.call('getbestblockhash')).get('confirmations')
    unspent = s.node.call('gettxout', s.fid, s.vout, True)
    report('normal spend: mined', txid == s.tx.txid() and conf == 1 and unspent is None,
           f'txid {txid}, confirmations {conf}, gettxout {s.fid}:{s.vout} -> {unspent}, vsize {s.tx.vsize():,}')


def run_regtest(a):
    cases = {c.strip() for c in a.cases.split(',') if c.strip()}
    if not cases: raise SystemExit('no case selected: give --cases with some of normal, A, C')
    if cases - {'normal', 'A', 'C'}: raise SystemExit(f'unknown cases: {cases - {"normal", "A", "C"}}')
    s = Spend()                               # before the try: whatever prepare() got to is cleaned up below
    try:
        prepare(s, a)
        for name, fn in (('A', case_a), ('C', case_c), ('normal', case_normal)):   # normal last: it spends the coin
            if name in cases:
                try: fn(s)
                except Exception as e: report(f'case {name}', False, f'{type(e).__name__}: {e}')
        print('search times: ' + ', '.join(f'{t:,} tries in {x:.1f} s' for t, x in s.search_times), flush=True)
    finally:
        jade, node = getattr(s, 'jade', None), getattr(s, 'node', None)
        if jade is not None:
            try: jade.disconnect()
            except Exception as e: print(f'note: disconnecting the device: {e}', flush=True)
        if node is not None: stop_node(node)


def stop_node(node):
    """Stop a qsb2.check.Node, also one whose __init__ did not finish. Node.stop() needs node.proc (its RPC 'stop'
    tolerates a missing port, cookie or wallet, but its fallback kill does not tolerate a missing proc) and removes
    node.dir; __init__ makes the datadir first and spawns bitcoind second, so either may be missing here."""
    proc, d = getattr(node, 'proc', None), getattr(node, 'dir', None)
    if proc is not None:
        try:
            node.stop()
        except BaseException as e:                     # e.g. a second Ctrl-C: still kill the process
            print(f'note: stopping bitcoind: {type(e).__name__}: {e}', flush=True)
        if proc.poll() is None:
            proc.kill()
            proc.wait()
    if d:
        shutil.rmtree(d, ignore_errors=True)
    print(f'bitcoind stopped: {proc is None or proc.poll() is not None}; datadir {d} removed: '
          f'{d is None or not os.path.exists(d)}', flush=True)


# ---------------------------------------------------------------- case B: device only, libjade built with --no-ci
def run_case_b(a):
    import jadepy.jade as jademod
    from jadepy.jade import JadeAPI
    import wallycore as wally
    import test_pqsb as T                     # the Jade checkout's screen driver and checks (on PYTHONPATH)

    class Recorder(T.Screens):
        """Screens that also keeps each frame shown before a key press."""
        def save(self, frame, name):
            self.frames[name] = frame
            super().save(frame, name)

    jademod.DEFAULT_LIBJADE_TIMEOUT = 120     # screens wait for button events
    if a.screens: os.makedirs(a.screens, exist_ok=True)
    honest = wally.addr_segwit_from_bytes(b'\x00\x14' + b'\x11' * 20, 'bcrt', 0)
    attacker = wally.addr_segwit_from_bytes(b'\x00\x14' + b'\xee' * 20, 'bcrt', 0)
    base = dict(network=NETWORK, level=a.level, index=a.index, test=a.test)
    coin = dict(txid=bytes.fromhex('ab' * 31 + 'cd'), vout=0, amount=100_000)       # a synthetic coin: no chain
    spend = lambda to: dict(base, outputs=[dict(sats=98_000, address=to)], **coin)
    signp = lambda to: dict(spend(to), version=2, locktime=0, sequence=0xfffffffd)
    # keys (as in test_pqsb.py's reject driver): lock = info, address; spend = one screen an output ('>' selected; 'left', 'click' rejects),
    # Spend From, coin and fee (tick selected); the secrets' final warning (default No)
    with JadeAPI.create_libjade() as jade:
        s = Recorder(jade, a.screens)
        s.frames = {}
        print(f'device: libjade {jade.get_version_info()["JADE_VERSION"]}', flush=True)
        r = s.run('debug_set_mnemonic', {'mnemonic': MNEMONIC}, ['click'], 'set_mnemonic')
        assert r.get('result') is True, r
        lock = s.run('pqsb_get_lock', base, ['click', 'click'], 'lock')['result']
        print(f'lock {lock["fingerprint"].hex()}: level {a.level}{" (test)" if a.test else ""}, #{a.index}, '
              f'{lock["address"]}', flush=True)

        ok = check_lock_against_vector(lock, a)

        def cancelled(r, name):
            try:
                T.expect_cancelled(r, name)
                return True
            except AssertionError as e:
                print(f'  {name}: {e}', flush=True)
                return False

        # Screen 0 of a one-output spend is the output screen ('Output 1/1': amount and full address): the spend
        # screens start with one screen an output (test_pqsb.py, run_reject_tests: its key-sequence comment, and its
        # 'secrets-reject-output1' case rejecting with 'left', 'click' at screen 0). Frames are recorded before each
        # key, named '<request>-<screen index>-before-<key>'.
        for method, params in (('pqsb_sign', signp), ('pqsb_get_secrets', spend)):
            name = f'B-{method}-attacker'
            ok &= cancelled(s.run(method, params(attacker), ['left', 'click'], name), name)   # the user rejects
        # Controls. The honest sign, accepted (output, Spend From, coin and fee), is signed over the host's digest.
        p = signp(honest)
        r = s.run('pqsb_sign', p, ['click', 'click', 'click'], 'B-pqsb_sign-honest')
        try:
            T.check_sig(r.get('result'), lock['pubkey'], T.host_digest(lock['pubkey'], p))
        except AssertionError as e:
            print(f'  control: {e}'); ok = False
        # The honest secrets request, rejected on its output screen too (no secrets leave), for its frame
        ok &= cancelled(s.run('pqsb_get_secrets', spend(honest), ['left', 'click'], 'B-pqsb_get_secrets-honest'),
                        'B-pqsb_get_secrets-honest')
        # At the same screen (index 0, the output screen) the attacker's request looks different from the honest
        # one: the address is the only difference between the two requests
        differ = {m: s.frames[f'B-{m}-attacker-0-before-left'] != s.frames[f'B-{m}-honest-0-before-'
                                                                            f'{"click" if m == "pqsb_sign" else "left"}']
                  for m in ('pqsb_sign', 'pqsb_get_secrets')}
        same = s.frames['B-pqsb_sign-attacker-0-before-left'] == s.frames['B-pqsb_get_secrets-attacker-0-before-left']
        print(f'  output screen of the attacker request: the same for pqsb_sign and pqsb_get_secrets: {same}',
              flush=True)
        report('case B (host substitutes its address; the user rejects on the output screen)',
               ok and all(differ.values()),
               f'pqsb_sign and pqsb_get_secrets to {attacker}: CBOR_RPC_USER_CANCELLED, no result; control: the '
               f'same sign to {honest} accepted, signature verifies; output screen (index 0) attacker vs honest '
               f'differs: {differ}')
        assert jade.get_version_info()['JADE_VERSION']


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0], epilog=SECRETS_NOTE)
    ap.add_argument('--jade', default='tcp:localhost:30121',
                    help='tcp:host:port of the QEMU emulator (default %(default)s). The script REPLACES the wallet '
                         'with a test mnemonic (debug_set_mnemonic), so any other target is refused without '
                         '--i-know-this-wipes-the-device-wallet')
    ap.add_argument('--i-know-this-wipes-the-device-wallet', dest='wipe_ok', action='store_true',
                    help='allow a --jade that is not a tcp: emulator address (a real, debug-firmware device)')
    ap.add_argument('--level', type=int, default=64)
    ap.add_argument('--index', type=int, default=0)
    ap.add_argument('--test', action='store_true', help='test limits: 59 bytes everywhere, regtest only, no security')
    ap.add_argument('--cases', default='normal,A,C',
                    help='regtest cases to run, of normal, A, C (at least one). C asks the device to sign the '
                         'redirect as a control, so it needs a device that confirms itself (a --ci build)')
    ap.add_argument('--rpcport', type=int, default=0, help="the regtest node's RPC port (default: a free one)")
    ap.add_argument('--case-b-libjade', action='store_true',
                    help='only case B, on an in-process libjade built with --no-ci (no bitcoind)')
    ap.add_argument('--screens', default=None, help='case B: save each screen before a key press (PPM) here')
    a = ap.parse_args()
    if not a.case_b_libjade and not a.jade.startswith('tcp:') and not a.wipe_ok:
        ap.error(f'--jade {a.jade} is not a tcp: emulator address, and this script replaces the wallet on the device: '
                 'add --i-know-this-wipes-the-device-wallet to go on')
    print(f'network: regtest ({NETWORK}) only', flush=True)
    try:
        if a.case_b_libjade: run_case_b(a)
        else: run_regtest(a)
    except KeyboardInterrupt:                          # the cleanup in run_regtest's finally has run by now
        report('run', False, 'interrupted')
    except (Exception, SystemExit) as e:
        if not isinstance(e, SystemExit): traceback.print_exc()
        report('run', False, f'{type(e).__name__}: {e}')
    if FAILED:
        print(f'FAILED: {FAILED}', flush=True)
        sys.exit(1)
    print('ALL PASSED', flush=True)


if __name__ == '__main__':
    main()
