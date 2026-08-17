# Brave / Chrome Password Decrypt (offline, v20)


The function enables the **decryption of saved passwords** that have been stored
by either a **Brave** or **Chrome** browser on an **external disk** in the 'Login Data'
file. The software operates in offline mode. Rather than running it against
a live browser, it functions with files copied from any machine. This enables
the recovery of passwords **existing on another PC** (or an old one, a crash victim,
or a disk image), provided the necessary registry hives, DPAPI master keys and
the account password are also available.

Use cases:

- recover your own saved passwords after a **crash / Windows reinstall**,
- port your old browser passwords when the original machine is gone,
- forensic recovery from a **disk image / copied profile** (authorised only).

Supports the modern **v20 (App-Bound Encryption)** scheme and the older
**v10** scheme, for both Chrome and Brave on Windows.

> **⚠️ IMPORTANT.** Use this **only on your own data / with explicit
> authorisation**. Recovering other people's passwords without consent is
> illegal in most jurisdictions. This project exists for forensic recovery and
> security research.

## Logical workflow (why these steps)

Browser passwords are **never stored in clear text**. What ends up on disk is an
encrypted blob; to get the password back you must reconstruct the key the
browser used. The steps below follow exactly how Chrome/Brave encrypts, in
reverse.

1. **Split by version.** Each row's `password_value` starts with a version tag
   (`v10`/`v20`). Modern profiles are almost all `v20`. The version decides
   which decryption path to use.
2. **Recover the storage key.** The browser keeps a master key in `Local State`,
   itself encrypted so that only the logged-in Windows user (and, for v20, the
   system) can unwrap it. This is why we need so many inputs:

   - **`SYSTEM` + `SECURITY` hives** → extract `DPAPI_SYSTEM`, the secret that
     protects the OS-level key. (The boot key comes from `SYSTEM`; the
     `DPAPI_SYSTEM` LSA secret it decrypts lives in `SECURITY` — both are
     required.)
   - **`Protect\S-1-5-18`** → the SYSTEM master key used for the outer v20 layer.
   - **`Protect\<SID>`** → the user master key, unlocked with the account
     password (`v20` inner layer; and the whole `v10` chain).
   - **The account password** → derives the keys that decrypt the user master key.
3. **Unwrap the layers.** For v20, the master key blob is *double-wrapped*:
   SYSTEM DPAPI → USER DPAPI. We unwrap them in that order to obtain the inner
   key blob. That blob carries a small header (a validation path such as
   `C:\Program Files\BraveSoftware\Brave-Browser`) followed by a length-prefixed
   **content** field:

   - if the content is **exactly 32 bytes**, it *is* the final AES-256 key in
     clear text (this is the common Brave case, and the one verified here);
   - otherwise the first content byte is a **flag** selecting a further layer to
     unwrap — an app-bound key derived with a hardcoded AES/ChaCha20 key on some
     Chrome builds, or a CNG/KSP-wrapped key on Chrome 137+ (see Troubleshooting).

   Because the final step is validated by the GCM tag (step 4), a wrong guess
   here can't silently produce garbage — it fails loudly.
4. **Decrypt each password.** Each `v20` row is AES-256-GCM encrypted with that
   key. We authenticate the GCM tag on the first real row as a **proof of
   correctness** before writing the output files.
5. **Write output.** Two files: one with all `Login Data` columns (password
   decrypted), one import-ready CSV for a password manager. Import this file in Brave!

In short: *recover the key the browser uses → use it to decrypt every stored row*.
Each input file exists because one of these crypto layers is bound to a different
secret (the machine, the OS, or the user account).

## Requirements

- Windows (needed for the registry/DPAPI material; the script itself is pure
  Python and can run from anywhere you can supply the input files)
- Python 3.8+ with a virtual environment

## Install

```bash
python -m venv .venv
.\.venv\Scripts\activate
pip install -r requirements.txt
```

## Inputs (and their default locations)

You must supply **copies taken from the OLD system** that created the profile.

### Browser files (Brave)

| File            | Default path on the old machine                                                                |
| --------------- | ---------------------------------------------------------------------------------------------- |
| `Local State` | `C:\Users\<USERNAME>\AppData\Local\BraveSoftware\Brave-Browser\User Data\Local State`        |
| `Login Data`  | `C:\Users\<USERNAME>\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data` |

### Browser files (Chrome)

| File            | Default path on the old machine                                                  |
| --------------- | -------------------------------------------------------------------------------- |
| `Local State` | `C:\Users\<USERNAME>\AppData\Local\Google\Chrome\User Data\Local State`        |
| `Login Data`  | `C:\Users\<USERNAME>\AppData\Local\Google\Chrome\User Data\Default\Login Data` |

### System registry hives

| File              | Default path on the old machine         |
| ----------------- | --------------------------------------- |
| `SYSTEM` hive   | `C:\Windows\System32\config\SYSTEM`   |
| `SECURITY` hive | `C:\Windows\System32\config\SECURITY` |

> Copy these **while the old system is offline** (e.g. from a live-boot disk or a
> disk image) because Windows locks them while running.

### DPAPI master-key folders

| Folder         | Default path on the old machine                                       |
| -------------- | --------------------------------------------------------------------- |
| SYSTEM Protect | `C:\Windows\System32\Microsoft\Protect\S-1-5-18\`                   |
| USER Protect   | `C:\Users\<USERNAME>\AppData\Roaming\Microsoft\Protect\<USER_SID>\` |

The SYSTEM master keys usually sit one level deeper, in a `User\` subfolder
(e.g. `...\Protect\S-1-5-18\User\<GUID>`). Copy the whole `S-1-5-18\` folder so
that subfolder comes along; the script looks inside it automatically.

`<USER_SID>` is the account SID (e.g. `S-1-5-21-…-1001`). The script derives the
SID automatically from the `--user-protect` folder name.

### Account password

The Windows **password of the OLD account** (`<USERNAME>` above). It is read
**hidden** at the terminal; you can also pass it with `--password` (be careful
with special characters in `cmd.exe`).

> **Note.** This assumes a **local account** whose login password is the DPAPI
> password. For a **Microsoft-account** sign-in, the DPAPI password is not the
> PIN or the online password — extract the real one with a tool such as
> `MadPassExt` and pass that instead.

## Usage

```bash
.\.venv\Scripts\python.exe decrypt_offline_v20.py ^
  --local-state    "Local State" ^
  --login-data     "Login Data" ^
  --system-hive    "C:\path\to\SYSTEM" ^
  --security-hive  "C:\path\to\SECURITY" ^
  --system-protect "C:\path\to\Protect\S-1-5-18" ^
  --user-protect   "C:\path\to\Protect\S-1-5-21-...-1001"
```

You will then be asked for the account password (hidden, it could fail). To avoid a prompt:

```bash
... ^ --password "your_password"
```

### Arguments

| Argument             | Required | Description                                             |
| -------------------- | -------- | ------------------------------------------------------- |
| `--local-state`    | ✅       | Path to the browser `Local State` file                |
| `--login-data`     | ✅       | Path to the browser `Login Data` file                 |
| `--system-hive`    | ✅       | Path to the `SYSTEM` registry hive                    |
| `--security-hive`  | ✅       | Path to the `SECURITY` registry hive                  |
| `--system-protect` | ✅       | Path to `Protect\S-1-5-18\`                           |
| `--user-protect`   | ✅       | Path to `Protect\<SID>\`                              |
| `--password`       | ❌       | Old account password (else hidden prompt)               |
| `--sid`            | ❌       | User SID override (default:`--user-protect` basename) |
| `--out`            | ❌       | Output CSV name (default:`<timestamp>_decrypted.csv`) |

## Output

Two files are written in the working directory:

1. **`<timestamp>_decrypted.csv`** — **all** columns of the `logins` table, with
   `password_value` decrypted. Semicolon-separated.
2. **`Import_Password.csv`** — import-ready, comma-separated, with header
   `name,url,username,password,note` where:
   - `name` = `signon_realm` (with `https://`,`http://`,`ftp://` and trailing `/` removed)
   - `url` = `origin_url`
   - `username` = `username_value`
   - `password` = the decrypted password
   - `note` = `date_password_modified`

Expected output on success (v20 key recovered directly from a 32-byte content):

```
[+] USER master key decrypted (candidate #1)
[+] inner blob decrypted (entropy=None) -> 85B payload
[+] v20 AES key recovered directly (32 bytes): 60 04 b1 …
[*] self-check v20: OK -> …
[+] Done! 341 entries -> 20260817-…_decrypted.csv
[+] Import file -> …\Import_Password.csv
```

## Troubleshooting

| Symptom                                                     | Cause / fix                                                                                                                                                                                    |
| ----------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `ModuleNotFoundError: impacket`                           | Run with the**venv** python, not the global one.                                                                                                                                         |
| `[ERR] Failed to decrypt USER master key. (sblocca 0 …)` | Wrong password, or wrong SID.                                                                                                                                                                  |
| `(sblocca N master key …)` but `0107…` not unlocked   | That master key needs an**older** password (account password changed). DPAPI keeps old master keys; try previous passwords.                                                              |
| `[ERR] Unsupported flag: N` on the inner content          | The content wasn't a raw 32-byte key and hit a code path this build doesn't handle. If the content length is exactly 32, use it directly as the AES-256 key; otherwise see the CNG note below. |
| `[ERR] v20 key is wrapped with CNG/KSP (flag=3)`          | Chrome 137+ CNG variant — not fully decryptable offline.                                                                                                                                      |
| Wrong password characters in `--password`                 | Shell-special chars (`&`,`%`,`!`,`^`,`                                                                                                                                                 |

## License

MIT — see [LICENSE](LICENSE).
