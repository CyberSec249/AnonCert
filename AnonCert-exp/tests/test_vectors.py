"""Check FROST and ECVRF against the official RFC test vectors, plus keccak."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from acx.crypto import ec, ecvrf, frost  # noqa: E402
from acx.crypto.hashes import keccak256  # noqa: E402


def test_keccak():
    assert keccak256(b"").hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert keccak256(b"abc").hex() == "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"


def test_ecvrf_rfc9381_example10():
    sk = int("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721", 16)
    pk = ec.mul_base(sk)
    assert ec.encode(pk).hex() == "0360fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6"
    alpha = b"sample"
    H = ecvrf.encode_to_curve(ec.encode(pk), alpha)
    assert ec.encode(H).hex() == "0272a877532e9ac193aff4401234266f59900a4a9e3fc3cfc6a4b7e467a15d06d4"
    k = ecvrf._nonce_rfc6979(sk, ec.encode(H))
    assert k == int("0d90591273453d2dc67312d39914e3a93e194ab47a58cd598886897076986f77", 16)
    pi = ecvrf.prove(sk, alpha)
    expected_pi = ("035b5c726e8c0e2c488a107c600578ee75cb702343c153cb1eb8dec77f4b5071b4a53f0a46f018bc2"
                   "c56e58d383f2305e0975972c26feea0eb122fe7893c15af376b33edf7de17c6ea056d4d82de6bc02f")
    assert pi.hex() == expected_pi
    beta = ecvrf.verify(pk, alpha, pi)
    assert beta.hex() == "a3ad7b0ef73d8fc6655053ea22f9bede8c743f08bbed3d38821f0e16474b505e"
    assert ecvrf.verify(pk, b"other", pi) is None


def test_frost_rfc9591_p256():
    s = int("8ba9bba2e0fd8c4767154d35a0b7562244a4aaf6f36c8fb8735fa48b301bd8de", 16)
    a1 = int("80f25e6c0709353e46bfbe882a11bdbb1f8097e46340eb8673b7e14556e6c3a4", 16)
    group_pk, shares, pubs = frost.trusted_dealer_keygen(3, 2, secret=s, coeffs=[a1])
    assert ec.encode(group_pk).hex() == "023a309ad94e9fe8a7ba45dfc58f38bf091959d3c99cfbd02b4dc00585ec45ab70"
    msg = bytes.fromhex("74657374")
    rnd = {
        1: ("ec4c891c85fee802a9d757a67d1252e7f4e5efb8a538991ac18fbd0e06fb6fd3",
            "9334e29d09061223f69a09421715a347e4e6deba77444c8f42b0c833f80f4ef9"),
        3: ("c0451c5a0a5480d6c1f860e5db7d655233dca2669fd90ff048454b8ce983367b",
            "2ba5f7793ae700e40e78937a82f407dd35e847e33d1e607b5c7eb6ed2a8ed799"),
    }
    nonces, clist = {}, []
    for i, (hr, br) in rnd.items():
        n, c = frost.commit(shares[i], i, bytes.fromhex(hr), bytes.fromhex(br))
        nonces[i] = n
        clist.append(c)
    bfs = frost.binding_factors(group_pk, clist, msg)
    assert bfs[1] == int("7925f0d4693f204e6e59233e92227c7124664a99739d2c06b81cf64ddf90559e", 16)
    ss = {i: frost.sign_share(i, shares[i], group_pk, nonces[i], msg, clist) for i in rnd}
    assert ss[1] == int("400308eaed7a2ddee02a265abe6a1cfe04d946ee8720768899619cfabe7a3aeb", 16)
    assert ss[3] == int("561da3c179edbb0502d941bb3e3ace3c37d122aaa46fb54499f15f3a3331de44", 16)
    for i in rnd:
        assert frost.verify_share(i, pubs[i], ss[i], clist, group_pk, msg)
    sig = frost.aggregate(clist, msg, group_pk, ss)
    assert sig.hex() == ("026d8d434874f87bdb7bc0dfd239b2c00639044f9dcb195e9a04426f70bfa4b70d"
                         "9620acac6767e8e3e3036815fca4eb3a3caa69992b902bcd3352fc34f1ac192f")
    assert frost.verify(group_pk, msg, sig)
    assert not frost.verify(group_pk, b"tampered", sig)


def test_frost_dkg_roundtrip():
    group_pk, shares, pubs = frost.run_dkg(4, 2)
    msg = b"dkg message"
    signers = [1, 4]
    nonces, clist = {}, []
    for i in signers:
        n, c = frost.commit(shares[i], i)
        nonces[i], _ = n, clist.append(c)
    ss = {i: frost.sign_share(i, shares[i], group_pk, nonces[i], msg, clist) for i in signers}
    sig = frost.aggregate(clist, msg, group_pk, ss)
    assert frost.verify(group_pk, msg, sig)


if __name__ == "__main__":
    for name, fn in list(globals().items()):
        if name.startswith("test_"):
            fn()
            print("ok", name)
    print("EC backend:", ec.backend())
