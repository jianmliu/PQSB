"""Experiment: SegWit PQSB with its ordinary key held by a (simulated) hardware wallet. Not part of qsb2.

SegWit PQSB's script already ends with `<ordinary key> OP_CHECKSIG`, and every level is at 201 operations, the limit,
so no check can be added. The script is left byte for byte as qsb2 builds it; what changes is who holds what:

  * The device holds a seed. From it, per lock index, it derives the ordinary key and the N secret scalars
    (the same cell layout as p2wsh.Lock.generate, drawn from an HMAC stream instead of the OS).
  * Making a lock, the device exports only public parts: the N commitments HASH160(opening) and the public key.
    The host builds the script from them (p2wsh_pins.script_of) and the device registers the script's hash.
  * Spending, the user confirms the destination and amount on the device; only then it exports the scalars, and the
    host runs the search. The host returns the found transaction; the device recomputes the last digest itself,
    checks the outputs are the confirmed ones and the script is the registered one, and signs.

Run from implementation-app:  BITCOIN_BIN=/opt/homebrew/bin python3 experiments/hw_cosign_regtest.py [--level 64]
"""
import argparse
import hashlib
import hmac
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from qsb2 import check, ecc, model, p2wsh, p2wsh_pins, predicate as pr, solver   # noqa: E402
from qsb2.script import hash160, push, OP_CHECKSIG                                # noqa: E402
from qsb2.tx import Tx, Input, parse_tx, p2wsh_address, script_of_address          # noqa: E402

N = ecc.N


class Stream:
    """A deterministic random stream: HMAC-SHA512(seed, label || counter)."""

    def __init__(self, seed, label):
        self.seed, self.label, self.ctr, self.buf = seed, label, 0, b''

    def bytes(self, n):
        while len(self.buf) < n:
            self.buf += hmac.new(self.seed, self.label + self.ctr.to_bytes(8, 'big'), hashlib.sha512).digest()
            self.ctr += 1
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def below(self, m):                                   # uniform in [0, m) by rejection
        k = (m.bit_length() + 7) // 8 + 8
        lim = (1 << (8 * k)) // m * m
        while True:
            v = int.from_bytes(self.bytes(k), 'big')
            if v < lim: return v % m

    def shuffle(self, xs):
        for i in range(len(xs) - 1, 0, -1):
            j = self.below(i + 1); xs[i], xs[j] = xs[j], xs[i]


class Device:
    """The simulated hardware wallet. Its seed never leaves; nor do the scalars, until a spend is confirmed."""

    def __init__(self, seed):
        self._seed, self._registered = seed, {}

    def _derive(self, index, limits, n):
        st = Stream(self._seed, b'pqsb/%d' % index)
        L = pr.bounds(max(limits))[1]                     # as p2wsh.Lock.generate
        lo, hi = L + 1, (N - 1) // 2 - L
        width = (hi - lo + 1) // n
        spread = width - 2 * L - 1
        assert spread >= 1 << 200
        cells = list(range(n)); st.shuffle(cells)
        scalars = [lo + c * width + st.below(spread) for c in cells]
        key = 1 + st.below(N - 1)
        return scalars, key

    def public_lock(self, index, limits, n):
        """What the host gets to build a lock: the commitments and the public key. No scalar."""
        scalars, key = self._derive(index, limits, n)
        coms = [hash160(ecc.der(pr.r, s)) for s in scalars]
        return coms, ecc.compress(ecc.mul(key))

    def register(self, index, script):
        self._registered[index] = hashlib.sha256(script).digest()

    def confirm_and_export(self, index, limits, n, to_spk, value, user_ok=True):
        """The user sees the destination and amount on the screen; on yes the device remembers them and releases the
        scalars for the search."""
        if not user_ok: raise PermissionError('the user refused on the device')
        self._confirmed = (index, to_spk, value)
        return self._derive(index, limits, n)[0]

    def sign_last(self, index, limits, n, tx, amount, script, codes):
        """Signs the last digest only for the confirmed destination and the registered script. The digest is
        recomputed here from the transaction, not taken from the host."""
        if self._registered.get(index) != hashlib.sha256(script).digest(): raise PermissionError('unknown script')
        ci, spk, value = self._confirmed
        if ci != index or tx.outputs != [(value, spk)]: raise PermissionError('outputs differ from what the user confirmed')
        _, key = self._derive(index, limits, n)
        if not script.endswith(push(ecc.compress(ecc.mul(key))) + bytes([OP_CHECKSIG])): raise PermissionError('not my key')
        z = tx.bip143_digest(0, script[codes[-1]:], amount)
        return ecc.der(*ecc.sign(key, z))


class HostLock(p2wsh_pins.PinLock):
    """PinLock on the host: built from the device's public key, with no private key. The search never needs it; the
    witness gets a placeholder at the bottom, which the device's signature replaces."""

    def __init__(self, scalars, pub, limits, k):
        self._hw_pub = pub
        super().__init__(scalars, 1, limits, k)          # key 1 only to get through the base __init__; build() overrides
        self.key = None

    def build(self):
        self.pub = self._hw_pub
        super().build()

    def witness(self, tx, amount, sol):
        self.key = 1                                      # placeholder signature, replaced below by the device's
        try: w = super().witness(tx, amount, sol)
        finally: self.key = None
        w[0] = b''
        return w


def search_spend(lock, fid, vout, amount, to_spk, value, python):
    tx = Tx(2, 0); tx.inputs.append(Input(fid, vout)); tx.outputs.append((value, to_spk))
    if python: sol, tries = lock.search(tx, amount)
    else: sol, tries, _ = solver.search(lock, tx, amount, solver.default_solver())
    tx.inputs[0].witness = lock.witness(tx, amount, sol)
    return tx, tries


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--level', type=int, default=64)
    ap.add_argument('--test-limits', action='store_true', help='59 bytes everywhere: fast, almost no security')
    ap.add_argument('--python', action='store_true')
    a = ap.parse_args()

    limits, n, k = p2wsh_pins.LEVELS[a.level]
    if a.test_limits: limits = (59,) * len(limits)
    dev = Device(os.urandom(32)); idx = 0

    # 1. Make the lock from public parts only
    coms, pub = dev.public_lock(idx, limits, n)
    script = p2wsh_pins.script_of(coms, pub, limits, k)
    dev.register(idx, script)
    ref = p2wsh_pins.PinLock.level(a.level, test=a.test_limits)
    print(f'lock: level {a.level}, {n} commitments, {len(limits)} positions, {k} pins; script {len(script):,} bytes '
          f'(qsb2\'s own: {len(ref.script):,}); ops {p2wsh.count_ops(script)}; host holds no secret yet')

    node = check.Node()
    try:
        addr = p2wsh_address('regtest', script)
        fid = node.call('sendtoaddress', addr, 0.001)
        fund_hex = node.call('gettransaction', fid)['hex']
        fund = parse_tx(bytes.fromhex(fund_hex))
        spk = b'\x00\x20' + hashlib.sha256(script).digest()
        vout = next(i for i, (_, s) in enumerate(fund.outputs) if s == spk)
        amount = fund.outputs[vout][0]
        node.call('generatetoaddress', 1, node.addr)
        print(f'funded {addr[:20]}…  {amount:,} sats')

        good_to = script_of_address(node.call('getnewaddress'), 'regtest')
        value = amount - 2_000

        # 2. The user confirms on the device; the scalars go to the host for the search
        scalars = dev.confirm_and_export(idx, limits, n, good_to, value)
        lock = HostLock(scalars, pub, limits, k)
        assert lock.script == script
        tx, tries = search_spend(lock, fid, vout, amount, good_to, value, a.python)
        print(f'host search: {tries:,} tries')

        def verdicts(t, label):
            raw = t.serialize().hex()
            m = model.run(script, t.inputs[0].witness[:-1], t, 0, amount, legacy=False)[1]
            c = check.consensus(raw, fund_hex, vout)
            mp = check.verdict(node.call('testmempoolaccept', [raw])[0])
            print(f'  {label:<52} model: {m:<28} consensus: {c}  mempool: {mp}')
            return raw, c

        # 3. Negative: the host broadcasts without the device, signing the last digest with a key of its own
        forged = Tx(tx.version, tx.locktime); forged.inputs.append(Input(fid, vout, tx.inputs[0].sequence, witness=list(tx.inputs[0].witness)))
        forged.outputs = list(tx.outputs)
        forged.inputs[0].witness[0] = ecc.der(*ecc.sign(12345, tx.bip143_digest(0, script[lock.codes[-1]:], amount)))
        verdicts(forged, 'A. no device: last signature from another key')

        # 4. Negative: the compromised host, holding the scalars, searches a spend to itself
        evil_to = script_of_address(node.call('getnewaddress'), 'regtest')
        evil, t2 = search_spend(lock, fid, vout, amount, evil_to, value, a.python)
        try:
            dev.sign_last(idx, limits, n, evil, amount, script, lock.codes); print('  B. device signed the redirect!')
        except PermissionError as e:
            print(f'  B. redirect found by the host ({t2:,} tries); device refuses: {e}')
        good_sig = dev.sign_last(idx, limits, n, tx, amount, script, lock.codes)
        evil.inputs[0].witness[0] = good_sig
        verdicts(evil, 'C. redirect with the device\'s signature of the good tx')

        # 5. The honest spend
        tx.inputs[0].witness[0] = good_sig
        raw, c = verdicts(tx, 'D. honest spend, device-signed')
        node.call('sendrawtransaction', raw); node.call('generatetoaddress', 1, node.addr)
        conf = node.call('getrawtransaction', tx.txid(), True, node.call('getbestblockhash'))['confirmations']
        print(f'mined: {conf == 1}, txid {tx.txid()}, vsize {tx.vsize():,}')
    finally:
        node.stop()


if __name__ == '__main__':
    main()
