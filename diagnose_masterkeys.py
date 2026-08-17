#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Diagnose which USER DPAPI master keys a given Windows password unlocks.

Useful when the decryptor reports "Failed to decrypt USER master key":
run this against the USER Protect folder to distinguish a wrong password
from a wrong SID / an older master key needing an older password.

Usage:
  .\\.venv\\Scripts\\python.exe diagnose_masterkeys.py ^
      --user-protect "C:\\path\\Protect\\S-1-5-21-...-1001" ^
      [--password "pw"]     # else hidden prompt
"""

import os
import sys
import getpass
import argparse

from impacket.dpapi import MasterKeyFile, MasterKey, deriveKeysFromUser


def try_decrypt(path, key):
    try:
        with open(path, "rb") as f:
            data = f.read()
        mkf = MasterKeyFile(data)
        hdr = len(mkf)
        mkl = mkf["MasterKeyLen"]
        if mkl == 0:
            return None
        mk = MasterKey(data[hdr:hdr + mkl])
        mk.decrypt(key)
        return mk.decryptedKey
    except Exception:
        return None


def main():
    ap = argparse.ArgumentParser(description="Test a Windows password against DPAPI master keys")
    ap.add_argument("--user-protect", required=True,
                    help="Path to the user's Protect folder (Protect\\<SID>)")
    ap.add_argument("--password", default=None, help="Password to test (else hidden prompt)")
    args = ap.parse_args()

    sid = os.path.basename(os.path.normpath(args.user_protect))
    if not os.path.isdir(args.user_protect):
        print(f"[ERR] not found: {args.user_protect}")
        sys.exit(2)

    password = args.password or getpass.getpass("[?] Windows password da provare: ")
    candidates = deriveKeysFromUser(sid, password)
    print(f"[*] SID: {sid}")
    print(f"[*] candidati derivati: {len(candidates)}")

    unlocked = []
    for fn in sorted(os.listdir(args.user_protect)):
        fp = os.path.join(args.user_protect, fn)
        if not os.path.isfile(fp) or fn.lower() in ("preferred", "credhist"):
            continue
        hit = None
        for i, c in enumerate(candidates, 1):
            if try_decrypt(fp, c):
                hit = i
                break
        if hit:
            unlocked.append(fn)
            print(f"    [OK] {fn}  (candidato #{hit})")
        else:
            print(f"    [--] {fn}  (non sbloccata)")

    print(f"\n[+] {len(unlocked)} master key sbloccate con questa password.")
    if not unlocked:
        print("[-] Nessuna master key sbloccata -> password errata (o account Microsoft/PIN).")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[*] interrotto.")
    except Exception as e:
        print(f"[ERR] {e}")
        import traceback
        traceback.print_exc()