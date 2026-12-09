"""Point python-sdk's client_config.py at the FISCO BCOS 3.x C SDK (absolute paths, group0, ECDSA)."""
import os
import re
import sys

sdk = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.expanduser("~/python-sdk"))
path = os.path.join(sdk, "client_config.py")
src = open(path, encoding="utf-8").read()

settings = {
    "bcos3_lib_path": os.path.join(sdk, "bcos3sdklib"),
    "bcos3_config_file": os.path.join(sdk, "bcos3sdklib", "bcos3_sdk_config.ini"),
    "group": "group0",
    "crypto_type": "ECDSA",
    "account_keyfile_path": os.path.join(sdk, "bin", "accounts"),
}
for key, val in settings.items():
    pat = re.compile(rf"^(\s*){key}\s*=.*$", re.M)
    line = f'{key} = "{val}"'
    if pat.search(src):
        src = pat.sub(lambda m: m.group(1) + line, src, count=1)
    else:
        print(f"  note: {key} not found in client_config.py; it is set at run time by acx/chain/fisco.py")
open(path, "w", encoding="utf-8").write(src)
print(f"patched {path}")
