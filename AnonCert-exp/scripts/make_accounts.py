"""Create the keystores used by the experiments.

    python scripts/make_accounts.py --sdk ~/python-sdk --password anoncert123 --cas 16 --nodes 4

Writes <sdk>/bin/accounts/{admin,ca1..caN,node1..nodeM}.keystore with python-sdk's
vendored eth_account (same format as ``console3.py newaccount``). Existing
keystores are kept, so the script can be re-run safely.
"""
import argparse
import json
import os
import sys


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--sdk", default=os.path.expanduser("~/python-sdk"))
    ap.add_argument("--password", default="anoncert123")
    ap.add_argument("--cas", type=int, default=16)
    ap.add_argument("--nodes", type=int, default=4)
    a = ap.parse_args()
    sdk = os.path.abspath(os.path.expanduser(a.sdk))
    sys.path.insert(0, sdk)
    from eth_account.account import Account  # python-sdk's vendored copy

    out = os.path.join(sdk, "bin", "accounts")
    os.makedirs(out, exist_ok=True)
    names = ["admin"] + [f"ca{i}" for i in range(1, a.cas + 1)] + [f"node{i}" for i in range(1, a.nodes + 1)]
    for name in names:
        path = os.path.join(out, f"{name}.keystore")
        if os.path.exists(path):
            print(f"  keep   {name:7s} {json.load(open(path)).get('address')}")
            continue
        acct = Account.create(name)
        key = getattr(acct, "key", None) or getattr(acct, "privateKey")
        ks = Account.encrypt(key, a.password)
        with open(path, "w") as f:
            json.dump(ks, f)
        print(f"  create {name:7s} 0x{ks['address']}")
    print(f"{len(names)} accounts in {out}")


if __name__ == "__main__":
    main()
