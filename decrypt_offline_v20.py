#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Offline decryptor for Chromium-family (Brave / Chrome) v10/v20 passwords
after a crash or on a copied/disc image.

Requires (offline copies from the OLD system):
  * 'Local State'  and  'Login Data'   (from the browser profile)
  * SYSTEM and SECURITY registry hives  (C:\\Windows\\System32\\config)
  * the DPAPI 'Protect' folder containing:
      - S-1-5-18  (SYSTEM master keys)   -> C:\\Windows\\System32\\Microsoft\\Protect
      - S-1-5-21-...  (user master keys) -> C:\\Users\\<user>\\AppData\\Roaming\\Microsoft\\Protect\\<SID>
  * the OLD Windows account password (asked via hidden input)

Usage:
  .\\.venv\\Scripts\\python.exe decrypt_offline_v20.py \
      --local-state "C:\\path\\Local State" \
      --login-data "C:\\path\\Login Data" \
      --system-hive "C:\\path\\SYSTEM" \
      --security-hive "C:\\path\\SECURITY" \
      --system-protect "C:\\path\\Protect\\S-1-5-18" \
      --user-protect  "C:\\path\\Protect\\S-1-5-21-...-1001" \
      --out decrypted.csv

The Windows password is read from getpass (hidden) unless --password is given.
"""

import os
import sys
import re
import json
import base64
import uuid
import sqlite3
import shutil
import getpass
import argparse
import csv
from datetime import datetime

from Cryptodome.Cipher import AES
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from impacket.dpapi import MasterKeyFile, MasterKey, DPAPI_BLOB, deriveKeysFromUser
from impacket.examples.secretsdump import LocalOperations, LSASecrets

# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------

def bin_to_string(g):
    return str(uuid.UUID(bytes_le=bytes(g)))


def find_master_key(protect_dir, guid_lower):
    """Search a Protect tree for a master key file by GUID (any depth)."""
    for root, _dirs, files in os.walk(protect_dir):
        for fn in files:
            if fn.lower() == guid_lower:
                return os.path.join(root, fn)
    return None


def load_master_key(path, key, label):
    """Parse a DPAPI master key file and decrypt its protected blob with `key`.
    Returns decryptedKey bytes, or None."""
    with open(path, "rb") as f:
        data = f.read()
    mkf = MasterKeyFile(data)
    hdr = len(mkf)
    mkl = mkf["MasterKeyLen"]
    if mkl == 0:
        print(f"[WARN] {label}: MasterKeyLen is 0, skipping.")
        return None
    mk = MasterKey(data[hdr:hdr + mkl])
    mk.decrypt(key)
    return mk.decryptedKey


# ---------------------------------------------------------------------------
# v20 app-bound key extraction (Chrome 137+ / Brave modern)
#
# After the double DPAPI unwrap we do NOT get the AES key directly. We get a
# structured blob:
#   [header_len(4)][header][content_len(4)][flag(1)][...]
# where the flag selects the wrapping algorithm of the real 32-byte AES key:
#   flag 1 -> AES-256-GCM  with a key hardcoded in elevation_service
#   flag 2 -> ChaCha20-Poly1305 with a key hardcoded in elevation_service
#   flag 3 -> AES key wrapped by CNG (DPAPI-NG / KSP 'Google Chromekey1'):
#             NOT recoverable fully offline (needs the old machine/live CNG).
# ---------------------------------------------------------------------------

_V20_HARDCODED = {
    1: ("aes_gcm", bytes.fromhex(
        "B31C6E241AC846728DA9C1FAC4936651CFFB944D143AB816276BCC6DA0284787")),
    2: ("chacha", bytes.fromhex(
        "E98F37D7F4E1FA433D19304DC2258042090E2D1D7EEA7670D41F738D08729660")),
}


def parse_key_blob(blob_data: bytes):
    """Mirror of decrypt_chrome_v20_cookie.py parse_key_blob."""
    import io
    import struct
    buffer = io.BytesIO(blob_data)
    out = {}
    header_len = struct.unpack("<I", buffer.read(4))[0]
    out["header"] = buffer.read(header_len)
    content_len = struct.unpack("<I", buffer.read(4))[0]
    assert header_len + content_len + 8 == len(blob_data), \
        f"bad blob sizes: header={header_len} content={content_len} total={len(blob_data)}"
    out["flag"] = buffer.read(1)[0]
    if out["flag"] in (1, 2):
        out["iv"] = buffer.read(12)
        out["ciphertext"] = buffer.read(32)
        out["tag"] = buffer.read(16)
    elif out["flag"] == 3:
        out["encrypted_aes_key"] = buffer.read(32)
        out["iv"] = buffer.read(12)
        out["ciphertext"] = buffer.read(32)
        out["tag"] = buffer.read(16)
    else:
        raise ValueError(f"Unsupported flag: {out['flag']}")
    return out


def extract_v20_aes_key(plaintext: bytes):
    """Turn the double-DPAPI plaintext into the real 32-byte AES key (or None).

    Brave (and some Chromium builds) store the 32-byte AES key directly:
        [header_len(4)][path][content_len(4)][key(32)]
    Chrome 137+ wraps it in a flag blob:
        [header_len(4)][path][flag(1)][iv(12)][ct(32)][tag(16)]
    We try the direct form first, then fall back to the flag-blob form.
    """
    print(f"[*] double-DPAPI payload: {len(plaintext)} bytes -> {plaintext.hex()}")

    # --- Direct form: [len][path][content_len][key] ---
    if len(plaintext) >= 8:
        import struct
        hl = struct.unpack("<I", plaintext[:4])[0]
        if 4 + hl + 4 <= len(plaintext):
            cl = struct.unpack("<I", plaintext[4 + hl: 8 + hl])[0]
            content = plaintext[8 + hl: 8 + hl + cl]
            if len(content) == 32:
                print(f"[+] v20 AES key recovered directly (32 bytes): {content.hex()}")
                return content

    # --- Chrome-style flag blob fallback ---
    try:
        parsed = parse_key_blob(plaintext)
    except Exception as e:
        print(f"[ERR] payload is neither a direct 32-byte key nor a parseable "
              f"flag blob: {e}")
        return None
    flag = parsed["flag"]
    print(f"[*] v20 key-blob flag: {flag}  (1=AES-GCM, 2=ChaCha20, 3=CNG)")
    if flag == 3:
        print("[ERR] v20 key is wrapped with CNG/KSP (flag=3) — not decryptable fully "
              "offline. Needs the old machine's CNG key storage or live elevation service.")
        return None
    iv, ct, tag = parsed["iv"], parsed["ciphertext"], parsed["tag"]
    attempts = [
        ("aes-gcm", AESGCM(_V20_HARDCODED[1][1])),
        ("chacha20", ChaCha20Poly1305(_V20_HARDCODED[2][1])),
    ]
    for kind, cipher in attempts:
        try:
            aes_key = cipher.decrypt(iv, ct + tag, None)
            print(f"[+] v20 real AES key recovered via {kind}: {len(aes_key)} bytes "
                  f"({aes_key.hex()})")
            if len(aes_key) != 32:
                print(f"[WARN] expected 32-byte AES key, got {len(aes_key)} bytes.")
            return aes_key
        except Exception:
            continue
    print("[ERR] v20 hardcoded-key unwrap failed with both AES-GCM and ChaCha20.")
    return None


# ---------------------------------------------------------------------------
# DPAPI_SYSTEM extraction from offline SECURITY hive
# ---------------------------------------------------------------------------

def get_dpapi_system_keys(system_hive, security_hive):
    """Returns (machine_key, user_key) from the offline DPAPI_SYSTEM LSA secret."""
    if not os.path.isfile(system_hive):
        raise FileNotFoundError(f"SYSTEM hive not found: {system_hive}")
    if not os.path.isfile(security_hive):
        raise FileNotFoundError(f"SECURITY hive not found: {security_hive}")

    local_ops = LocalOperations(system_hive)
    boot_key = local_ops.getBootKey()
    print(f"[*] Boot key extracted: {boot_key.hex()}")

    dpapi = {"machine": None, "user": None}

    def cb(key, secret):
        if hasattr(key, "decode"):
            key = key.decode("utf-8", errors="ignore")
        if key == "DPAPI_SYSTEM" and len(secret) >= 44:
            # Layout: [4B version][20B machine][20B user]
            dpapi["machine"] = secret[4:24]
            dpapi["user"] = secret[24:44]
            print(f"[+] DPAPI_SYSTEM found: machine={dpapi['machine'].hex()[:16]}... "
                  f"user={dpapi['user'].hex()[:16]}...")

    lsa = LSASecrets(security_hive, boot_key, None, isRemote=False, history=False)
    if hasattr(lsa, "_LSASecrets__printSecret"):
        lsa._LSASecrets__printSecret = cb
    lsa.dumpSecrets()

    if dpapi["user"] is None or dpapi["machine"] is None:
        raise RuntimeError("DPAPI_SYSTEM secret not found in SECURITY hive.")
    return dpapi["machine"], dpapi["user"]


# ---------------------------------------------------------------------------
# v10 key (single user-DPAPI wrap)
# ---------------------------------------------------------------------------

def get_secret_key_v10(local_state_path, user_protect_dir, user_password, user_sid):
    with open(local_state_path, "r", encoding="utf-8") as f:
        local_state = json.loads(f.read())
    encrypted_key = base64.b64decode(local_state["os_crypt"]["encrypted_key"])
    blob_raw = encrypted_key[5:]  # strip 'DPAPI' prefix
    print(f"[*] v10 encrypted key blob: {len(blob_raw)} bytes")

    blob = DPAPI_BLOB(blob_raw)
    guid = bin_to_string(blob["GuidMasterKey"]).lower()
    print(f"[*] v10 needs user master key: {guid}")

    mkm = find_master_key(user_protect_dir, guid)
    if not mkm:
        print(f"[ERR] v10 master key {guid} not found in {user_protect_dir}")
        return None

    candidates = deriveKeysFromUser(user_sid, user_password)
    decrypted_mk = None
    for i, cand in enumerate(candidates, 1):
        try:
            decrypted_mk = load_master_key(mkm, cand, f"v10 cand #{i}")
            if decrypted_mk:
                print(f"[+] v10 user master key decrypted (candidate #{i})")
                break
        except Exception as e:
            print(f"    cand #{i} failed: {e}")
    if not decrypted_mk:
        print("[ERR] v10: could not decrypt user master key (wrong password?).")
        return None

    aes = blob.decrypt(decrypted_mk)
    if aes:
        print(f"[+] v10 AES key recovered ({len(aes)} bytes)")
        return aes
    print("[ERR] v10: failed to decrypt the key blob.")
    return None


# ---------------------------------------------------------------------------
# v20 key (double-wrapped DPAPI: SYSTEM then USER)
# ---------------------------------------------------------------------------

def get_secret_key_v20(local_state_path, system_hive, security_hive,
                       system_protect_dir, user_protect_dir,
                       user_password, user_sid):
    # (1) DPAPI_SYSTEM
    machine_key, user_key = get_dpapi_system_keys(system_hive, security_hive)

    # (2) read app_bound key
    with open(local_state_path, "r", encoding="utf-8") as f:
        local_state = json.load(f)
    abek_b64 = local_state["os_crypt"].get("app_bound_encrypted_key")
    if not abek_b64:
        print("[ERR] 'app_bound_encrypted_key' not found in Local State.")
        return None
    abek = base64.b64decode(abek_b64)
    if abek[:4] != b"APPB":
        print(f"[ERR] unexpected ABE magic {abek[:4]!r}")
        return None
    outer_raw = abek[4:]
    print(f"[*] app_bound_encrypted_key: {len(abek)} bytes -> DPAPI blob {len(outer_raw)} bytes")

    # (3) outer SYSTEM blob
    outer = DPAPI_BLOB(outer_raw)
    sys_guid = bin_to_string(outer["GuidMasterKey"]).lower()
    print(f"[*] outer blob needs SYSTEM master key: {sys_guid}")

    # (4) decrypt SYSTEM master key (located in S-1-5-18 tree; for Brave the
    #     referenced key lives under S-1-5-18\\User\\ and is protected with the
    #     DPAPI_SYSTEM USER key -- confirmed against the target data).
    sys_mkm = find_master_key(system_protect_dir, sys_guid)
    if not sys_mkm:
        print(f"[ERR] SYSTEM master key {sys_guid} not found under {system_protect_dir}")
        return None
    print(f"[*] found SYSTEM master key: {sys_mkm}")

    # try USER key first (validated on the target), fall back to MACHINE key
    system_mk = load_master_key(sys_mkm, user_key, "SYSTEM(userkey)")
    if not system_mk:
        print("[-] user-key failed, trying machine-key...")
        system_mk = load_master_key(sys_mkm, machine_key, "SYSTEM(machinekey)")
    if not system_mk:
        print("[ERR] could not decrypt SYSTEM master key.")
        return None
    print(f"[+] SYSTEM master key decrypted: {system_mk.hex()[:16]}...")

    # (5) unwrap outer blob -> inner USER blob
    inner_raw = outer.decrypt(system_mk, entropy=None)
    if not inner_raw:
        print("[ERR] outer blob decryption failed.")
        return None
    print(f"[*] outer blob decrypted -> inner blob {len(inner_raw)} bytes")

    inner = DPAPI_BLOB(inner_raw)
    user_guid = bin_to_string(inner["GuidMasterKey"]).lower()
    desc = inner["Description"]
    print(f"[*] inner blob needs USER master key: {user_guid}")
    print(f"[*] inner blob Description: {desc!r}")

    # (6) find + decrypt USER master key with password-derived keys
    user_mkm = find_master_key(user_protect_dir, user_guid)
    if not user_mkm:
        print(f"[ERR] USER master key {user_guid} not found under {user_protect_dir}")
        return None
    print(f"[*] found USER master key: {user_mkm}")

    candidates = deriveKeysFromUser(user_sid, user_password)
    user_mk = None
    for i, cand in enumerate(candidates, 1):
        try:
            user_mk = load_master_key(user_mkm, cand, f"USER cand #{i}")
            if user_mk:
                print(f"[+] USER master key decrypted (candidate #{i})")
                break
        except Exception as e:
            print(f"    cand #{i} failed: {e}")
    if not user_mk:
            # Diagnostic: how many master keys in the folder does this password unlock?
            n_ok = 0
            total = 0
            for fn in os.listdir(user_protect_dir):
                fp = os.path.join(user_protect_dir, fn)
                if not os.path.isfile(fp) or fn.lower() in ("preferred", "credhist"):
                    continue
                total += 1
                for c in candidates:
                    try:
                        if load_master_key(fp, c, "diag"):
                            n_ok += 1
                            break
                    except Exception:
                        continue
            print("[ERR] Failed to decrypt USER master key. Wrong Windows password?")
            print(f"[*]   (diagnostics: the entered password unlocks {n_ok} master keys out of {total} "
                  f"for the user folder)")
            return None

    # (7) unwrap inner blob -> v20 AES key (try plausible entropies)
    entropies = [None]
    if desc:
        entropies += [desc, desc.rstrip(b"\x00")]
        if desc.endswith(b"\x00\x00"):
            entropies.append(desc[:-2])
    for name in ("Brave \x00", "chrome\x00"):
        entropies.append(name.encode("utf-16-le"))

    aes_payload = None
    for ent in entropies:
        try:
            aes_payload = inner.decrypt(user_mk, entropy=ent)
            if aes_payload:
                print(f"[+] inner blob decrypted (entropy={ent!r}) -> {len(aes_payload)}B payload")
                break
        except Exception:
            continue
    if not aes_payload:
        print("[ERR] inner blob decrypted but no valid payload extracted (check entropy).")
        return None

    # The user-DPAPI plaintext is a Chrome/Brave app-bound wrapper; extract the
    # real 32-byte AES key (flag 1/2 recoverable offline).
    return extract_v20_aes_key(aes_payload)


# ---------------------------------------------------------------------------
# password decryption
# ---------------------------------------------------------------------------

def decrypt_password(ciphertext, secret_key):
    prefix = ciphertext[:3]
    if prefix not in (b"v10", b"v11", b"v20"):
        return f"[unknown prefix: {prefix.hex()}]"
    iv = ciphertext[3:15]
    enc = ciphertext[15:-16]
    try:
        cipher = AES.new(secret_key, AES.MODE_GCM, iv)
        return cipher.decrypt(enc).decode("utf-8", errors="replace")
    except Exception as e:
        return f"[decryption error: {e}]"


def _clean_name(realm):
    """Strip scheme prefix and trailing slash from a signon_realm for 'name'."""
    if not isinstance(realm, str):
        return realm
    s = realm.strip()
    for prefix in ("https://", "http://", "ftp://"):
        if s.lower().startswith(prefix):
            s = s[len(prefix):]
            break
    return s.rstrip("/")


# ---------------------------------------------------------------------------
# main
# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description="Offline Brave/Chrome password decryptor")
    ap.add_argument("--local-state", required=True)
    ap.add_argument("--login-data", required=True)
    ap.add_argument("--system-hive", required=True)
    ap.add_argument("--security-hive", required=True)
    ap.add_argument("--system-protect", required=True)
    ap.add_argument("--user-protect", required=True)
    ap.add_argument("--sid", default=None, help="user SID (default: from --user-protect basename)")
    ap.add_argument("--password", default=None, help="Windows password (else hidden getpass)")
    ap.add_argument("--out", default=None)
    args = ap.parse_args()

    for p in (args.local_state, args.login_data, args.system_hive,
              args.security_hive, args.system_protect, args.user_protect):
        if not os.path.exists(p):
            print(f"[ERR] not found: {p}")
            sys.exit(2)

    user_sid = args.sid or os.path.basename(os.path.normpath(args.user_protect))
    print(f"[*] USER SID: {user_sid}")
    password = args.password or getpass.getpass("[?] Windows password: ")

    # version scan
    tmp = "Loginvault_scan_tmp.db"
    shutil.copy2(args.login_data, tmp)
    conn = sqlite3.connect(tmp)
    cur = conn.cursor()
    from collections import Counter
    counts = Counter()
    for (b,) in cur.execute("SELECT password_value FROM logins"):
        if b:
            counts[bytes(b[:3])] += 1
    conn.close()
    os.remove(tmp)
    print("[*] encryption version distribution:", dict(counts))
    has_v10 = bool(counts.get(b"v10") or counts.get(b"v11"))
    has_v20 = bool(counts.get(b"v20"))

    secret_v10 = get_secret_key_v10(args.local_state, args.user_protect,
                                     password, user_sid) if has_v10 else None
    secret_v20 = get_secret_key_v20(args.local_state, args.system_hive,
                                     args.security_hive, args.system_protect,
                                     args.user_protect, password, user_sid) if has_v20 else None

    if not secret_v10 and not secret_v20:
        print("[ERR] no keys recovered. Cannot decrypt.")
        sys.exit(1)

    if secret_v10:
        print(f"[*] v10 key: {secret_v10.hex()}")
    if secret_v20:
        print(f"[*] v20 key: {secret_v20.hex()}")

    # Self-check: try to decrypt one real v20 login blob to confirm the key is right.
    if secret_v20:
        tmpc = "Loginvault_check_tmp.db"
        shutil.copy2(args.login_data, tmpc)
        c2 = sqlite3.connect(tmpc)
        blob = None
        for (b,) in c2.execute("SELECT password_value FROM logins WHERE password_value IS NOT NULL"):
            if bytes(b[:3]) == b"v20":
                blob = bytes(b)
                break
        c2.close()
        os.remove(tmpc)
        if blob:
            pw = decrypt_password(blob, secret_v20)
            clean = not pw.startswith("[")
            print(f"[*] self-check v20: {'OK -> ' + pw if clean else 'FAILED -> ' + pw}")
            if not clean:
                print("[ERR] v20 key failed to decrypt a real entry — wrong key/material.")
                sys.exit(1)
        else:
            print("[WARN] no v20 login blob found to self-check.")

    out = args.out or f"{datetime.now().strftime('%Y%m%d-%H%M%S')}_decrypted.csv"
    import_path = os.path.join(os.path.dirname(os.path.abspath(out)) or ".", "Import_Password.csv")
    tmp2 = "Loginvault_tmp.db"
    shutil.copy2(args.login_data, tmp2)
    conn = sqlite3.connect(tmp2)
    cur = conn.cursor()
    cols = [d[0] for d in cur.execute("SELECT * FROM logins").description]
    pwd_idx = cols.index("password_value")
    written = 0
    with open(out, "w", newline="", encoding="utf-8") as fh, \
         open(import_path, "w", newline="", encoding="utf-8") as fh2:
        w = csv.writer(fh, delimiter=";")
        w2 = csv.writer(fh2, delimiter=",")
        w.writerow(cols)  # first CSV: all Login Data columns
        w2.writerow(["name", "url", "username", "password", "note"])
        for row in cur.execute("SELECT * FROM logins"):
            pval = row[pwd_idx]
            if not pval:
                continue
            prefix = bytes(pval[:3])
            if prefix in (b"v10", b"v11"):
                key = secret_v10
            elif prefix == b"v20":
                key = secret_v20
            else:
                key = None
            if key is None:
                pw = f"[no key for {prefix.decode(errors='replace')}]"
            else:
                pw = decrypt_password(bytes(pval), key)

            # First CSV: all columns, password decrypted, BLOBs as text.
            out_row = list(row)
            out_row[pwd_idx] = pw
            out_row = [v.decode("utf-8", "replace") if isinstance(v, bytes) else v
                       for v in out_row]
            w.writerow(out_row)

            # Import CSV: name=signon_realm, url=origin_url,
            # username=username_value, password=decrypted, note=date_password_modified.
            w2.writerow([
                _clean_name(row[cols.index("signon_realm")]),
                row[cols.index("origin_url")],
                row[cols.index("username_value")],
                pw,
                row[cols.index("date_password_modified")],
            ])
            written += 1
    cur.close()
    conn.close()
    os.remove(tmp2)
    print(f"[+] Done! {written} entries -> {out}")
    print(f"[+] Import file -> {import_path}")


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n[*] interrupted.")
    except Exception as e:
        print(f"[ERR] {e}")
        import traceback
        traceback.print_exc()
