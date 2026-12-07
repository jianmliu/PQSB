"""Experiment: the host side of SegWit PQSB with the lock's ordinary key on a SeedSigner, run end to end on regtest.

The device is SeedSigner's own code (seedsigner.pqsb, in the seedsigner clone beside the PQSB clone), reached the way the device reaches it: each
message is encoded as UR bytes QR parts and decoded by SeedSigner's DecodeQR, in both directions. Only the camera,
the screen and the button presses are left out; the views' flows are tested in seedsigner/tests/test_flows_pqsb.py.

Run with SeedSigner's venv, from implementation-app:
    BITCOIN_BIN=/opt/homebrew/bin DYLD_LIBRARY_PATH=/opt/homebrew/lib \
        ../../../seedsigner/.venv/bin/python experiments/seedsigner_host.py [--level 64] [--test-limits --python]
"""
import argparse
import hashlib
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
sys.path.insert(0, HERE)

from qsb2 import check, ecc, model                                       # noqa: E402
from qsb2.tx import parse_tx, p2wsh_address, script_of_address           # noqa: E402
from hw_cosign_regtest import HostLock, search_spend                      # noqa: E402

from seedsigner.models.decode_qr import DecodeQR                          # noqa: E402
from seedsigner.models.encode_qr import GenericStaticQrEncoder, UrBytesQrEncoder  # noqa: E402
from seedsigner.models.seed import Seed                                   # noqa: E402
from seedsigner.models.settings import SettingsConstants                  # noqa: E402
from seedsigner.pqsb import device as D, script as S                      # noqa: E402

MNEMONIC = "abandon " * 11 + "about"          # a well-known test mnemonic: regtest only


def qr_transfer(msg: dict, label: str, stats: list) -> dict:
    """msg shown as it is shown (a host's request as UR bytes parts at SeedSigner's default medium density, a
    device's response as one static QR) and read back by SeedSigner's decoder, as a camera would."""
    data = D.encode(msg)
    if msg['type'] in D.TEXT_TYPES:
        enc = GenericStaticQrEncoder(data=data.decode())
    else:
        enc = UrBytesQrEncoder(data=data, qr_density=SettingsConstants.DENSITY__MEDIUM)
    dec = DecodeQR()
    shown = 0
    while not dec.is_complete:
        dec.add_data(enc.next_part()); shown += 1
        if shown > 20 * enc.seq_len() + 20: raise RuntimeError('QR transfer did not complete')
    assert dec.is_pqsb
    stats.append((label, len(data), enc.seq_len(), shown))
    return dec.get_pqsb_message()


class SeedSignerDevice:
    """SeedSigner's pqsb functions behind its QR codec. approve(sp) stands for the user at the screens: it sees the
    outputs and fee that the views show, and says yes or no."""

    def __init__(self, seed_bytes, stats, approve):
        self.seed, self.stats, self.approve = seed_bytes, stats, approve

    def handle(self, req: dict) -> dict:
        msg = qr_transfer(req, f'host -> device: {req["type"]}', self.stats)
        if msg['type'] == 'lock-request':
            resp = D.lock_response(self.seed, msg)
        else:
            sp = D.check_spend(self.seed, msg)
            if not self.approve(sp): raise PermissionError(f'user refused on the device: {[a for _, a, _ in sp.outputs]}')
            resp = D.secrets_response(sp) if msg['type'] == 'spend-request' else D.sign_response(sp, msg)
        return qr_transfer(resp, f'device -> host: {resp["type"]}', self.stats)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('--level', type=int, default=64)
    ap.add_argument('--index', type=int, default=0)
    ap.add_argument('--test-limits', action='store_true')
    ap.add_argument('--python', action='store_true')
    a = ap.parse_args()

    stats = []
    seed = Seed(MNEMONIC.split()).seed_bytes
    node = check.Node()
    try:
        honest_to = node.call('getnewaddress')
        evil_to = node.call('getnewaddress')
        approve = lambda sp: all(addr == honest_to for _, addr, _ in sp.outputs)    # the user pays only honest_to
        dev = SeedSignerDevice(seed, stats, approve)
        base = dict(network='regtest', level=a.level, index=a.index, test=a.test_limits)

        # 1. The lock: from the device's public answer only
        lock_msg = dev.handle(dict(base, type='lock-request', pqsb=1))
        print(f'lock {lock_msg["fingerprint"]}: level {a.level}, #{a.index}, {lock_msg["address"]}')

        # 2. Fund it from the node's wallet
        fid = node.call('sendtoaddress', lock_msg['address'], 0.001)
        fund_hex = node.call('gettransaction', fid)['hex']
        fund = parse_tx(bytes.fromhex(fund_hex))
        spk = script_of_address(lock_msg['address'], 'regtest')
        vout = next(i for i, (_, s) in enumerate(fund.outputs) if s == spk)
        amount = fund.outputs[vout][0]
        node.call('generatetoaddress', 1, node.addr)

        # 3. Spend request: the user confirms on the device, which releases the secrets
        value = amount - 2_000
        spend = dict(base, type='spend-request', pqsb=1, outpoint=f'{fid}:{vout}', amount=amount, outputs=[[value, honest_to]])
        sec = dev.handle(spend)
        scalars = D.scalars_from_seed(bytes.fromhex(sec['scalar_seed']), a.level, a.test_limits)   # 32 bytes in
        lengths, n, k = S.layout(a.level, a.test_limits)
        lock = HostLock(scalars, bytes.fromhex(lock_msg['pub']), lengths, k)
        assert p2wsh_address('regtest', lock.script) == lock_msg['address'], 'the secrets do not give the lock'
        assert hashlib.sha256(lock.script).hexdigest()[:8] == lock_msg['fingerprint']

        # 4. Search, then the sign request
        honest_spk = script_of_address(honest_to, 'regtest')
        tx, tries = search_spend(lock, fid, vout, amount, honest_spk, value, a.python)
        print(f'host search: {tries:,} tries')
        sign = dict(spend, type='sign-request', version=tx.version, locktime=tx.locktime, sequence=tx.inputs[0].sequence)
        sig = bytes.fromhex(dev.handle(sign)['sig'])

        def verdict(t, label):
            raw = t.serialize().hex()
            m = model.run(lock.script, t.inputs[0].witness[:-1], t, 0, amount, legacy=False)[1]
            c = check.consensus(raw, fund_hex, vout)
            mp = check.verdict(node.call('testmempoolaccept', [raw])[0])
            print(f'  {label:<50} model: {m:<22} consensus: {c}  mempool: {mp}')
            return raw

        # negatives
        own = list(tx.inputs[0].witness)
        tx.inputs[0].witness[0] = ecc.der(*ecc.sign(4242, tx.bip143_digest(0, S.last_script_code(lock.script), amount)))
        verdict(tx, 'A. host signs the last check itself')
        evil, _ = search_spend(lock, fid, vout, amount, script_of_address(evil_to, 'regtest'), value, a.python)
        evil_sign = dict(sign, outputs=[[value, evil_to]], locktime=evil.locktime, sequence=evil.inputs[0].sequence)
        try:
            dev.handle(evil_sign); print('  B. device signed the redirect!')
        except PermissionError as e:
            print(f'  B. redirect searched by the host; the device shows {evil_to[:16]}… and the user refuses')
        evil.inputs[0].witness[0] = sig
        verdict(evil, "C. redirect with the device's signature")

        # D. honest
        tx.inputs[0].witness = own
        tx.inputs[0].witness[0] = sig
        raw = verdict(tx, 'D. honest spend, signed by SeedSigner')
        node.call('sendrawtransaction', raw); node.call('generatetoaddress', 1, node.addr)
        conf = node.call('getrawtransaction', tx.txid(), True, node.call('getbestblockhash'))['confirmations']
        print(f'mined: {conf == 1}, txid {tx.txid()}, vsize {tx.vsize():,}')
        print('QR transfers (requests: UR bytes at medium density, the default; responses: one static QR):')
        for label, size, parts, shown in stats:
            print(f'  {label:<32} {size:>5,} bytes  {parts:>3} parts  {shown:>3} frames read')
    finally:
        node.stop()


if __name__ == '__main__':
    main()
