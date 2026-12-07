"""Experiment: Legacy PQSB with its co-signature key held by a (simulated) hardware wallet. Not part of qsb2.

Legacy PQSB's script already checks an ordinary co-signature first: OP_DEPTH <items> OP_EQUALVERIFY <pub>
OP_CHECKSIGVERIFY, over the legacy digest of the whole script (separators stripped). The script is left as qsb2 builds
it; what changes is who holds what, as in hw_cosign_regtest.py:

  * The device derives, per lock index, the four scalar vectors, the K list secrets and the co-signature key from
    its seed (the rules of legacy_four.Lock.generate, drawn from an HMAC stream).
  * Making a lock, it exports only the commitments (SHA1 of each scalar's opening, HASH160(SHA256(x)) of each list
    secret) and the public key; the host builds the script from them alone, and the device registers its hash.
  * Spending, the user confirms destination and amount on the device, which then releases the secrets; the host
    searches and returns the scriptSig without the co-signature. The device recomputes the digest, checks the outputs
    and the script, signs, and the co-signature goes on top.

The script is a bare output, so the device's public key is on chain from the funding on (see the closing note).

Run from implementation-app:  BITCOIN_BIN=/opt/homebrew/bin python3 experiments/hw_cosign_legacy_regtest.py [--level 124] [--D 58]
"""
import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from qsb2 import check, ecc, legacy as ls, legacy_four as lf, model, predicate as pr   # noqa: E402
from qsb2.cli import legacy_build_spend, parse_funding, _scriptsig_stack, _lengths     # noqa: E402
from qsb2.script import hash160, push, strip_separators, is_strict_der                  # noqa: E402
from qsb2.tx import Tx, Input, segwit_address, parse_tx                                  # noqa: E402

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from hw_cosign_regtest import Stream                                                     # noqa: E402

N = ecc.N


def public_lock(D, t, scoms, coms, pub):
    """A legacy_four.Lock with no secret: only what the script is built from."""
    lk = object.__new__(lf.Lock)
    lk.D, lk.t = tuple(D), tuple(t)
    lk.Ns = tuple(len(v) for v in scoms)
    lk.scoms, lk.coms, lk.K = [list(v) for v in scoms], list(coms), len(coms)
    lk.J, lk.pub = ls.dummy_signatures(lk.K), pub
    lk.build()
    return lk


class Device:
    def __init__(self, seed):
        self._seed, self._registered, self._confirmed = seed, {}, None

    def _derive(self, index, D, K, Ns):
        st = Stream(self._seed, b'pqsb-legacy/%d' % index)
        L = pr.bounds(max(D))[1]
        lo, hi = L + 1, (N - 1) // 2 - L
        seen, vectors = set(), []
        for n in Ns:
            width = (hi - lo + 1) // n
            assert width - 2 * L - 1 >= 1 << 200
            cells = list(range(n)); st.shuffle(cells)
            v = []
            for c in cells:
                while True:
                    s = lo + c * width + st.below(width - 2 * L - 1)
                    h = hashlib.sha1(ecc.der(pr.r, s)).digest()
                    if not is_strict_der(h) and h not in seen: break
                seen.add(h); v.append(s)
            vectors.append(v)
        xs = []
        while len(xs) < K:
            x = st.bytes(32); c = hash160(hashlib.sha256(x).digest())
            if not is_strict_der(c) and c not in seen: xs.append(x); seen.add(c)
        return vectors, xs, 1 + st.below(N - 1)

    def public_parts(self, index, D, K, Ns):
        vectors, xs, key = self._derive(index, D, K, Ns)
        scoms = [[hashlib.sha1(ecc.der(pr.r, s)).digest() for s in v] for v in vectors]
        coms = [hash160(hashlib.sha256(x).digest()) for x in xs]
        return scoms, coms, ecc.compress(ecc.mul(key))

    def register(self, index, script):
        self._registered[index] = hashlib.sha256(script).digest()

    # ---- the funding: a P2WPKH deposit key of the device, which pays only the registered lock
    def _deposit_key(self, index):
        return 1 + Stream(self._seed, b'pqsb-legacy-deposit/%d' % index).below(N - 1)

    def deposit_address(self, index, network):
        return segwit_address(network, 0, hash160(ecc.compress(ecc.mul(self._deposit_key(index)))))

    def sign_funding(self, index, tx, prev_amount, script, change_spk, max_fee, user_ok=True):
        """Signs the funding only if it spends one input, pays the registered lock with output 0, sends the rest to the
        change address the user confirmed (or none), and pays at most the fee the user confirmed. The device sees the
        whole lock script and hashes it itself: the host cannot swap the output for another script."""
        if not user_ok: raise PermissionError('the user refused on the device')
        if self._registered.get(index) != hashlib.sha256(script).digest(): raise PermissionError('unknown script')
        if len(tx.inputs) != 1: raise PermissionError('one input, the deposit')
        if not tx.outputs or tx.outputs[0][1] != script: raise PermissionError('output 0 does not pay the registered lock')
        if any(spk != change_spk for _, spk in tx.outputs[1:]): raise PermissionError('change goes to an address the user did not confirm')
        fee = prev_amount - sum(v for v, _ in tx.outputs)
        if not 0 <= fee <= max_fee: raise PermissionError(f'fee {fee:,} sats is over the {max_fee:,} the user confirmed')
        key = self._deposit_key(index)
        pub = ecc.compress(ecc.mul(key))
        code = b'\x76\xa9\x14' + hash160(pub) + b'\x88\xac'      # P2WPKH's script code, as cli.cmd_legacy_fundtx
        return [ecc.der(*ecc.sign(key, tx.bip143_digest(0, code, prev_amount))), pub]

    def confirm_and_export(self, index, D, K, Ns, outputs):
        self._confirmed = (index, list(outputs))         # what the user saw and accepted on the screen
        vectors, xs, _ = self._derive(index, D, K, Ns)
        return vectors, xs

    def cosign(self, index, D, K, Ns, tx, script):
        if self._registered.get(index) != hashlib.sha256(script).digest(): raise PermissionError('unknown script')
        ci, outs = self._confirmed
        if ci != index or tx.outputs != outs: raise PermissionError('outputs differ from what the user confirmed')
        _, _, key = self._derive(index, D, K, Ns)
        z = tx.legacy_digest(0, strip_separators(script))
        return ecc.der(*ecc.sign(key, z))


class HostLock(lf.Lock):
    """legacy_four.Lock on the host, built with the device's public key and no private key. script_sig returns the
    scriptSig without the co-signature, the last item, which the device adds."""

    def __init__(self, D, t, scalars, xs, pub):
        self._hw_pub = pub
        super().__init__(D, t, scalars, xs, 1)            # key 1 only for the base __init__; build() puts the device's key
        self.key = None

    def build(self):
        self.pub = self._hw_pub
        super().build()

    def script_sig(self, tx, sol):
        self.key = 1
        try: full = super().script_sig(tx, sol)
        finally: self.key = None
        tail = push(ecc.der(*ecc.sign(1, tx.legacy_digest(0, strip_separators(self.script)))))
        assert full.endswith(tail)
        return full[:-len(tail)]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--level', type=int, default=124)
    ap.add_argument('--D', type=int, nargs='+', help='lengths: 58 for a fast run at low work, omit for the real ones')
    ap.add_argument('--python', action='store_true')
    a = ap.parse_args()

    d0, t, K, Ns = lf.LEVELS[a.level]
    D = _lengths(a.D, 4) if a.D else d0
    dev = Device(os.urandom(32)); idx = 0

    scoms, coms, pub = dev.public_parts(idx, D, K, Ns)
    pl = public_lock(D, t, scoms, coms, pub)
    script = pl.script
    dev.register(idx, script)
    print(f'lock: level {a.level}, D={D}, {len(script):,} bytes, {pl.ops()} ops; built from public parts only')

    node = check.Node()
    try:
        # 0. Deposit: any wallet pays the device's P2WPKH deposit address (here the node's wallet)
        dep_addr = dev.deposit_address(idx, 'regtest')
        did = node.call('sendtoaddress', dep_addr, 0.021)
        dep = parse_tx(bytes.fromhex(node.call('gettransaction', did)['hex']))
        dep_spk = node.spk(dep_addr)
        dvout = next(i for i, (_, s) in enumerate(dep.outputs) if s == dep_spk)
        dep_amt = dep.outputs[dvout][0]
        node.call('generatetoaddress', 1, node.addr)
        print(f'deposit: {dep_addr[:22]}… got {dep_amt:,} sats from an ordinary wallet')

        # 1. Funding: the host builds it, the device checks it pays the registered lock and signs
        change_spk, max_fee = node.spk(node.call('getnewaddress')), 50_000      # confirmed by the user on the device
        fee = 4 * (len(script) + 200)                                          # about 4 sat/vB
        value = dep_amt - fee - 50_000

        def funding(outs):
            f = Tx(2, 0); f.inputs.append(Input(did, dvout, 0xfffffffd)); f.outputs = outs
            return f

        def mempool(f): return check.verdict(node.call('testmempoolaccept', [f.serialize().hex()])[0])
        good_f = funding([(value, script), (50_000, change_spk)])

        # negatives of the funding
        swap = public_lock(D, t, *dev.public_parts(idx + 1, D, K, Ns)[:2], pub).script   # another lock: the host's
        for label, bad, sig_by in [
                ('F1. host pays another script', funding([(value, swap), (50_000, change_spk)]), 'device'),
                ('F2. host sends the change to itself', funding([(value, script), (50_000, node.spk(node.call('getnewaddress')))]), 'device'),
                ('F3. host leaves most of the deposit as fee', funding([(value // 4, script)]), 'device'),
                ('F4. host signs with a key of its own', funding([(value, script), (50_000, change_spk)]), 'host')]:
            if sig_by == 'device':
                try:                                   # the host hands the device the registered script, and a tx that may not pay it
                    dev.sign_funding(idx, bad, dep_amt, script, change_spk, max_fee); print(f'  {label}: device signed!')
                except PermissionError as e:
                    print(f'  {label}: device refuses: {e}')
            else:
                k = 777; kp = ecc.compress(ecc.mul(k)); code = b'\x76\xa9\x14' + hash160(kp) + b'\x88\xac'
                bad.inputs[0].witness = [ecc.der(*ecc.sign(k, bad.bip143_digest(0, code, dep_amt))), kp]
                c = check.consensus(bad.serialize().hex(), dep.serialize().hex(), dvout)
                print(f'  {label}: consensus {c}; mempool {mempool(bad)}')

        good_f.inputs[0].witness = dev.sign_funding(idx, good_f, dep_amt, script, change_spk, max_fee)
        fund_hex = good_f.serialize().hex()
        c = check.consensus(fund_hex, dep.serialize().hex(), dvout)
        print(f'  F0. device-signed funding: consensus {c}; mempool {mempool(good_f)} (bare output: nonstandard); '
              f'{good_f.vsize():,} vB, fee {fee:,}')
        node.call('generateblock', node.addr, [fund_hex])
        fid, vout, amt = parse_funding(bytes.fromhex(fund_hex), script)
        print(f'funded {fid[:16]}…:{vout}, {amt:,} sats (bare script: the device key is public from here on)')

        how = 'python' if a.python else None
        good_out = [(amt - 20_000, node.spk(node.call('getnewaddress')))]
        vectors, xs = dev.confirm_and_export(idx, D, K, Ns, good_out)
        lock = HostLock(D, t, vectors, xs, pub)
        assert lock.script == script, 'the host rebuilt another script'
        quiet = lambda *_: None
        tx, _ = legacy_build_spend(lock, (fid, vout), good_out, log=quiet, how=how)
        print(f'host search: {tx.search_figures["seconds"]:.1f} s')
        body = tx.inputs[0].script_sig                   # without the co-signature

        def verdicts(t_, label):
            raw = t_.serialize().hex()
            m = model.run(script, _scriptsig_stack(t_), t_, 0)[1]
            c = check.consensus(raw, fund_hex, vout)
            mp = check.verdict(node.call('testmempoolaccept', [raw])[0])
            print(f'  {label:<54} model: {m:<26} consensus: {c}  mempool: {mp}')
            return raw, c

        # A. the host without the device: a co-signature of its own key
        fake = ecc.der(*ecc.sign(12345, tx.legacy_digest(0, strip_separators(script))))
        tx.inputs[0].script_sig = body + push(fake)
        verdicts(tx, 'A. no device: co-signature from another key')

        # B. the compromised host searches a spend to itself
        evil_out = [(amt - 20_000, node.spk(node.call('getnewaddress')))]
        evil, _ = legacy_build_spend(lock, (fid, vout), evil_out, log=quiet, how=how)
        try:
            dev.cosign(idx, D, K, Ns, evil, script); print('  B. device signed the redirect!')
        except PermissionError as e:
            print(f'  B. redirect found by the host ({evil.search_figures["seconds"]:.1f} s); device refuses: {e}')

        # C. the device's co-signature of the good spend put on the redirect
        good_sig = dev.cosign(idx, D, K, Ns, tx, script)
        evil.inputs[0].script_sig = evil.inputs[0].script_sig + push(good_sig)
        verdicts(evil, "C. redirect with the device's co-signature of the good tx")

        # D. the honest spend
        tx.inputs[0].script_sig = body + push(good_sig)
        raw, c = verdicts(tx, 'D. honest spend, device co-signed')
        blk = node.call('generateblock', node.addr, [raw])
        conf = node.call('getrawtransaction', tx.txid(), True, blk['hash'])['confirmations']
        print(f'mined with generateblock: {conf == 1}, txid {tx.txid()}, {len(raw) // 2:,} bytes')
        print(f'note: the device key {pub.hex()[:16]}… was in the funding output, public since block '
              f'{node.call("getblockcount") - 1}')
    finally:
        node.stop()


if __name__ == '__main__':
    main()
