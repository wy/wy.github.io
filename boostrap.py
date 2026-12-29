#!/usr/bin/env python3
"""Vault Notes • single-file launcher for macOS and Windows.

Mac: python3 vault_notes.py (Python 3.9+ and Homebrew OpenSSL 3.5+).
Windows: py -3.15 vault_notes.py (full Python 3.15 with Tcl/Tk).
Only use a trusted copy. An attacker who replaces this readable launcher
could capture the app password. The vault retains its separate passphrase.
The app never extracts the editor to disk. OS memory and backup behavior
are outside this guarantee. Quit the app to end the unlocked code session.
"""
import os
import sys

if __name__ == "__main__" and not sys.flags.isolated:
    args = [sys.executable, "-IB", os.path.abspath(__file__)]
    if sys.platform == "win32":
        # execv on Windows needs quoting even for a single filename with spaces.
        args = ['"' + arg + '"' for arg in args]
    os.execv(sys.executable, args)

sys.dont_write_bytecode = True

import base64
import ctypes as C
import hashlib
import hmac
from pathlib import Path
import secrets
import struct
import tempfile
import zlib
from contextlib import contextmanager
from functools import lru_cache

if sys.platform == "darwin":
    import resource
    import fcntl

FILE_MAGIC = b"VNOTEAP1"
FILE_HEADER = struct.Struct(">8s32s12sQ")
KEM_BYTES, TAG = 1568, 16
MAX_MANIFEST = 128 * 1024
BAD = "Incorrect app password or damaged application."
VERSION_HASH = "72a0181b947daefd97ef07383ebf69be2f2edb2fbdaeb2757626c5ca215fc885"
PACKED_HASH = "a6ffb77552271e890c819e1647a9dd1552dad7c62f4de74d0fb671a98dc7ffab"
PACKED_SIZE = 25691


class VaultError(Exception):
    pass


def check(ok):
    if not ok:
        raise VaultError("OpenSSL operation failed. Check ML-KEM-1024 and scrypt support.")


# Bind only the public OpenSSL EVP functions used by this format.
P, I, Z, U = C.c_void_p, C.c_int, C.c_size_t, C.c_uint64


class Param(C.Structure):
    _fields_ = [("key", C.c_char_p), ("type", C.c_uint), ("data", P),
                ("size", Z), ("returned", Z)]


def load_crypto():
    if sys.platform == "darwin":
        names = [prefix + "/opt/openssl@3/lib/libcrypto.3.dylib"
                 for prefix in ("/opt/homebrew", "/usr/local")]
    elif sys.platform == "win32":
        # Only use absolute paths within the selected CPython distribution.
        # Never search the current directory or the user's PATH for a DLL.
        import _ssl
        roots = (Path(_ssl.__file__).resolve().parent, Path(sys.base_prefix) / "DLLs",
                 Path(sys.base_prefix))
        names = [str(root / filename) for root in roots
                 for filename in ("libcrypto-3.dll", "libcrypto-3-x64.dll",
                                  "libcrypto-3-arm64.dll") if (root / filename).is_file()]
    elif sys.platform.startswith("linux"):
        names = ["libcrypto.so.3"]
    else:
        raise VaultError("This editor supports macOS and Windows.")
    for name in names:
        try:
            lib = C.CDLL(name)
            lib.OpenSSL_version_num.restype = C.c_ulong
            if lib.OpenSSL_version_num() < 0x30500000:
                continue

            def bind(symbol, result, *args):
                fn = getattr(lib, symbol)
                fn.restype, fn.argtypes = result, args

            bind("EVP_PBE_scrypt", I, P, Z, P, Z, U, U, U, U, P, Z)
            bind("EVP_PKEY_CTX_new_from_name", P, P, C.c_char_p, P)
            bind("EVP_PKEY_CTX_new_from_pkey", P, P, P, P)
            bind("EVP_PKEY_CTX_free", None, P)
            bind("EVP_PKEY_free", None, P)
            bind("EVP_PKEY_keygen_init", I, P)
            bind("EVP_PKEY_CTX_set_params", I, P, P)
            bind("EVP_PKEY_keygen", I, P, C.POINTER(P))
            bind("OSSL_PARAM_construct_octet_string", Param, C.c_char_p, P, Z)
            bind("EVP_PKEY_get_octet_string_param", I, P, C.c_char_p, P, Z, C.POINTER(Z))
            bind("EVP_PKEY_encapsulate_init", I, P, P)
            bind("EVP_PKEY_decapsulate_init", I, P, P)
            bind("EVP_PKEY_encapsulate", I, P, P, C.POINTER(Z), P, C.POINTER(Z))
            bind("EVP_PKEY_decapsulate", I, P, P, C.POINTER(Z), P, Z)
            bind("EVP_CIPHER_CTX_new", P)
            bind("EVP_CIPHER_CTX_free", None, P)
            bind("EVP_aes_256_gcm", P)
            bind("EVP_CipherInit_ex", I, P, P, P, P, P, I)
            bind("EVP_CipherUpdate", I, P, P, C.POINTER(I), P, I)
            bind("EVP_CipherFinal_ex", I, P, P, C.POINTER(I))
            bind("EVP_CIPHER_CTX_ctrl", I, P, I, I, P)
            return lib
        except (OSError, AttributeError):
            continue
    if sys.platform == "win32":
        raise VaultError("Install full 64-bit Python 3.15 from python.org with Tcl/Tk and OpenSSL 3.5+.")
    raise VaultError("Requires OpenSSL 3.5+ with ML-KEM. On macOS run: brew install openssl@3")


def derive(secret, salt):
    if not secret:
        raise VaultError("The secret cannot be empty.")
    password = secret.encode("utf-8")
    result = C.create_string_buffer(64)
    # scrypt N=2^17, r=8, p=1 uses approximately 128 MiB.
    check(ssl.EVP_PBE_scrypt(password, len(password), salt, len(salt),
                             1 << 17, 8, 1, 256 << 20, result, 64) == 1)
    return result.raw[:32], result.raw[32:]


@contextmanager
def kem_key(seed):
    check(len(seed) == 64)
    ctx = ssl.EVP_PKEY_CTX_new_from_name(None, b"ML-KEM-1024", None)
    check(ctx)
    key = P()
    try:
        check(ssl.EVP_PKEY_keygen_init(ctx) == 1)
        buf = C.create_string_buffer(seed, 64)
        params = (Param * 2)()
        params[0] = ssl.OSSL_PARAM_construct_octet_string(b"seed", buf, 64)
        check(ssl.EVP_PKEY_CTX_set_params(ctx, params) == 1)
        check(ssl.EVP_PKEY_keygen(ctx, C.byref(key)) == 1)
        # Fail closed if a provider ignored the seed needed for recovery.
        actual, size = C.create_string_buffer(64), Z()
        check(ssl.EVP_PKEY_get_octet_string_param(key, b"seed", actual, 64,
                                                   C.byref(size)) == 1)
        check(size.value == 64 and hmac.compare_digest(actual.raw, seed))
        yield key
    finally:
        ssl.EVP_PKEY_free(key)
        ssl.EVP_PKEY_CTX_free(ctx)


def file_key(key, master, index, capsule=None, domain=FILE_MAGIC):
    ctx = ssl.EVP_PKEY_CTX_new_from_pkey(None, key, None)
    check(ctx)
    shared, length = C.create_string_buffer(32), Z(32)
    try:
        if capsule is None:
            ct, n = C.create_string_buffer(KEM_BYTES), Z(KEM_BYTES)
            check(ssl.EVP_PKEY_encapsulate_init(ctx, None) == 1)
            check(ssl.EVP_PKEY_encapsulate(ctx, ct, C.byref(n), shared,
                                           C.byref(length)) == 1)
            check(n.value == KEM_BYTES)
            capsule = ct.raw
        else:
            check(len(capsule) == KEM_BYTES)
            check(ssl.EVP_PKEY_decapsulate_init(ctx, None) == 1)
            check(ssl.EVP_PKEY_decapsulate(ctx, shared, C.byref(length),
                                           capsule, len(capsule)) == 1)
        check(length.value == 32)
        info = domain + b"/file/" + index.to_bytes(8, "big") + capsule + shared.raw
        return capsule, hmac.digest(master, info, "sha256")
    finally:
        ssl.EVP_PKEY_CTX_free(ctx)


def gcm(key, nonce, aad, data, decrypt=False):
    """One AEAD record. Never return plaintext before verifying its tag."""
    check(len(key) == 32 and len(nonce) == 12 and len(data) <= MAX_MANIFEST)
    if decrypt:
        if len(data) < TAG:
            raise VaultError(BAD)
        data, tag = data[:-TAG], data[-TAG:]
    ctx = ssl.EVP_CIPHER_CTX_new()
    check(ctx)
    try:
        out, n = C.create_string_buffer(len(data) + 32), I()
        check(ssl.EVP_CipherInit_ex(ctx, ssl.EVP_aes_256_gcm(), None,
                                     key, nonce, int(not decrypt)) == 1)
        check(ssl.EVP_CipherUpdate(ctx, None, C.byref(n), aad, len(aad)) == 1)
        check(ssl.EVP_CipherUpdate(ctx, out, C.byref(n), data, len(data)) == 1)
        check(n.value == len(data))
        if decrypt:
            check(ssl.EVP_CIPHER_CTX_ctrl(ctx, 0x11, TAG, tag) == 1)  # SET_TAG
        if ssl.EVP_CipherFinal_ex(ctx, C.byref(out, len(data)), C.byref(n)) != 1:
            raise VaultError(BAD)
        check(n.value == 0)
        if decrypt:
            return out[:len(data)]
        mac = C.create_string_buffer(TAG)
        check(ssl.EVP_CIPHER_CTX_ctrl(ctx, 0x10, TAG, mac) == 1)  # GET_TAG
        return out[:len(data)] + mac.raw
    finally:
        ssl.EVP_CIPHER_CTX_free(ctx)


def same_text(a, b):
    return hmac.compare_digest(a.encode(), b.encode())


def winfun(dll, name, result, *argtypes):
    fn = getattr(C.WinDLL(dll, use_last_error=True), name)
    fn.argtypes, fn.restype = argtypes, result
    return fn


class Obj(C.c_void_p):
    pass


class Size(C.Structure):
    _fields_ = [("w", C.c_double), ("h", C.c_double)]


class Rect(C.Structure):
    _fields_ = [("x", C.c_double), ("y", C.c_double), ("w", C.c_double), ("h", C.c_double)]


Long = C.c_long


def bridge():
    global appkit, objc, callptr, cls, sel
    appkit = C.CDLL("/System/Library/Frameworks/AppKit.framework/AppKit")
    objc = C.CDLL("/usr/lib/libobjc.A.dylib")
    callptr = C.cast(objc.objc_msgSend, P).value

    def bind(name, ret, *types):
        fn = getattr(objc, name)
        fn.argtypes, fn.restype = types, ret
        return fn

    cls = bind("objc_getClass", Obj, C.c_char_p)
    sel = bind("sel_registerName", P, C.c_char_p)
    bind("objc_allocateClassPair", Obj, Obj, C.c_char_p, Z)
    bind("objc_registerClassPair", None, Obj)
    bind("class_addMethod", C.c_bool, Obj, P, P, C.c_char_p)


@lru_cache(None)
def signature(ret, types):
    return C.CFUNCTYPE(ret, Obj, P, *types)(callptr)


def send(target, method, *args, ret=Obj):
    if isinstance(target, str):
        target = cls(target.encode())
    values = []
    for arg in args:
        if isinstance(arg, str):
            if "\0" in arg:
                raise VaultError("Null characters are unsupported.")
            arg = send("NSString", "stringWithUTF8String:", C.c_char_p(arg.encode()))
        elif arg is None:
            arg = Obj()
        elif isinstance(arg, bool):
            arg = C.c_bool(arg)
        elif isinstance(arg, int):
            arg = Long(arg)
        elif isinstance(arg, float):
            arg = C.c_double(arg)
        values.append(arg)
    fn = signature(ret, tuple(type(a) for a in values))
    return fn(target, sel(method.encode()), *values)


def put(target, method, *args):
    send(target, method, *args, ret=None)


def string(obj):
    if not obj:
        return ""
    # NSString can contain embedded NULs. Never use strlen for note content.
    n = send(obj, "lengthOfBytesUsingEncoding:", 4, ret=Z)
    ptr = send(obj, "UTF8String", ret=P)
    if not ptr and n:
        raise VaultError("Could not convert text to UTF-8.")
    raw = C.string_at(ptr, n) if n else b""
    if b"\0" in raw:
        raise VaultError("The text contains a null character. Remove it before saving.")
    return raw.decode("utf-8")


def create(kind, *args, method="init"):
    return send(send(send(kind, "alloc"), method, *args), "autorelease")


def font(size):
    return send("NSFont", "systemFontOfSize:", float(size))


def alert(title, description, choices=("OK",), accessory=None, first=None):
    a = create("NSAlert")
    put(a, "setMessageText:", title)
    put(a, "setInformativeText:", description)
    put(a, "setAlertStyle:", 1)
    for title in choices:
        send(a, "addButtonWithTitle:", title)
    window = send(a, "window")
    put(window, "setRestorable:", False)
    if accessory:
        put(a, "setAccessoryView:", accessory)
        put(window, "setInitialFirstResponder:", first)
    return send(a, "runModal", ret=Long) - 1000


def mac_password(setup):
    title = "Set an app password" if setup else "Unlock Vault Notes"
    message = ("Choose a separate password of 20 or more characters. This encrypts the "
               "editor in this Python file. Keep the password safe. Your vault stays unchanged."
               if setup else "Enter the app password. You’ll unlock your vault separately.")
    height = 84 if setup else 38
    panel = create("NSView", Rect(0, 0, 340, height), method="initWithFrame:")
    fields = []
    for i in range(2 if setup else 1):
        field = create("NSSecureTextField", Rect(0, height - 34 - 42*i, 340, 30),
                       method="initWithFrame:")
        put(field, "setPlaceholderString:", "Repeat app password" if i else "App password")
        put(field, "setFont:", font(15))
        put(panel, "addSubview:", field)
        fields.append(field)
    if setup:
        put(fields[0], "setNextKeyView:", fields[1])
    try:
        if alert(title, message, ("Encrypt app" if setup else "Unlock", "Cancel"),
                 panel, fields[0]) != 0:
            return None
        answer = string(send(fields[0], "stringValue"))
        if setup and not same_text(answer, string(send(fields[1], "stringValue"))):
            raise VaultError("The two app passwords did not match.")
        return answer
    finally:
        for field in fields:
            put(field, "setStringValue:", "")


def windows_password(setup):
    import tkinter as tk
    from tkinter import simpledialog

    class PrivateRoot(tk.Tk):
        def readprofile(self, *args):
            pass

    class PasswordDialog(simpledialog.Dialog):
        def body(self, area):
            message = ("Choose a separate app password of 20 or more characters. "
                       "This encrypts the editor in this Python file. Keep the password safe. "
                       "Your vault stays unchanged." if setup else
                       "Enter the app password. You’ll unlock your vault separately.")
            tk.Label(area, text=message, justify="left", wraplength=370,
                     font=("Segoe UI", 11)).pack(fill="x", padx=15, pady=12)
            self.fields = []
            for i in range(2 if setup else 1):
                tk.Label(area, text="Repeat app password" if i else "App password",
                         anchor="w", font=("Segoe UI", 10)).pack(fill="x", padx=15)
                entry = tk.Entry(area, exportselection=False, show="*", font=("Segoe UI", 12))
                entry.pack(fill="x", padx=15, ipady=5, pady=(3, 10))
                for seq in ("<<Copy>>", "<<Cut>>", "<Control-Insert>", "<Shift-Delete>"):
                    entry.bind(seq, lambda e: "break")
                self.fields.append(entry)
            if setup:
                self.fields[0].bind("<Return>", lambda e: self.fields[1].focus_set() or "break")
            return self.fields[0]

        def apply(self):
            self.result = tuple(f.get() for f in self.fields)
            for field in self.fields:
                field.delete(0, "end")

    root = PrivateRoot(className="VaultNotes")
    root.withdraw()
    try:
        values = PasswordDialog(root, "Set an app password" if setup else "Unlock Vault Notes").result
        if values is None:
            return None
        if setup and not same_text(*values):
            raise VaultError("The two app passwords did not match.")
        return values[0]
    finally:
        root.destroy()


def check_version(packed):
    if (len(packed) != PACKED_SIZE or
            not hmac.compare_digest(hashlib.sha256(packed).hexdigest(), PACKED_HASH)):
        raise VaultError("The editor does not match this version of Vault Notes.")


def unlock_editor(blob, password):
    # A different magic value and domain separate the program from every vault.
    if len(blob) != FILE_HEADER.size + 64 + TAG + KEM_BYTES + PACKED_SIZE + TAG:
        raise VaultError(BAD)
    magic, salt, nonce, size = FILE_HEADER.unpack_from(blob)
    if magic != FILE_MAGIC or size != PACKED_SIZE:
        raise VaultError(BAD)
    wrap, master = derive(password, salt)
    start = FILE_HEADER.size
    end = start + 64 + TAG
    seed = gcm(wrap, nonce, blob[:start], blob[start:end], decrypt=True)
    pos = end + KEM_BYTES
    with kem_key(seed) as key:
        _, data_key = file_key(key, master, 0, blob[end:pos])
    packed = gcm(data_key, nonce, blob[:pos], blob[pos:], decrypt=True)
    check_version(packed)
    source = zlib.decompress(packed)
    if not hmac.compare_digest(hashlib.sha256(source).hexdigest(), VERSION_HASH):
        raise VaultError("Unexpected editor version.")
    # Only the fixed Vault Notes release can reach compilation. No file, URL,
    # command line option or vault record can supply Python code.
    return compile(source, "<Vault Notes editor>", "exec", dont_inherit=True)


def notice(message):
    if sys.platform == "win32":
        winfun("user32", "MessageBoxW", I, P, C.c_wchar_p, C.c_wchar_p, I)(
            None, message, "Vault Notes", 16)
    else:
        alert("Vault Notes", message)


def authorize_launch(setup):
    global ssl
    try:
        ssl = load_crypto()
    except (ImportError, OSError, VaultError) as exc:
        notice(str(exc) if isinstance(exc, VaultError) else "Check your Python and OpenSSL installation.")
        return
    while True:
        try:
            password = windows_password(setup) if sys.platform == "win32" else mac_password(setup)
            if password is None:
                return
            if setup:
                return install_editor(password)
            return unlock_editor(base64.b64decode(b"".join(SEALED_EDITOR.split()), validate=True),
                                 password)
        except VaultError as exc:
            notice(str(exc))
        except OSError:
            notice("Cannot replace this app. Use a writable local folder and try again.")
            return
        except Exception:
            notice("Vault Notes could not start. Check the application file and Python installation.")
            return
        finally:
            password = None


def launch(setup=False):
    if sys.platform == "darwin":
        os.umask(0o077)
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
        bridge()
        pool = send("NSAutoreleasePool", "new")
        app = send("NSApplication", "sharedApplication")
        put(app, "setActivationPolicy:", 0)
        put(app, "activateIgnoringOtherApps:", True)
    elif sys.platform != "win32":
        sys.exit("Vault Notes requires macOS or Windows.")
    try:
        editor = authorize_launch(setup)
    finally:
        if sys.platform == "darwin":
            put(pool, "drain")
    if editor is None:
        return
    namespace = {"__name__": "vault_notes", "__file__": "<Vault Notes editor>"}
    exec(editor, namespace)
    del editor
    namespace["main"]()


# END OF LAUNCHER

SEALED_EDITOR = b"""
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
"""

if __name__ == "__main__":
    launch()
