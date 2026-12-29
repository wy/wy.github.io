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
VERSION_HASH = "5ce6aae5151f082282d86652f8630b3284152a59fb2a0f418818456a149f3c4c"
PACKED_HASH = "1a5b17e0741e001cc02220e6ff68aaa0af4c0928cd7148203ff5c90c4b29158b"
PACKED_SIZE = 25831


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


def password_menu(app):
    # Let the system secure text control handle an explicit Cmd-V at startup.
    bar = create("NSMenu")
    put(app, "setMainMenu:", bar)
    for heading in ("Vault Notes", "Edit"):
        item = create("NSMenuItem")
        put(bar, "addItem:", item)
        menu = create("NSMenu", heading, method="initWithTitle:")
        put(item, "setSubmenu:", menu)
        if heading == "Edit":
            send(menu, "addItemWithTitle:action:keyEquivalent:", "Paste", Obj(sel(b"paste:")), "v")
            send(menu, "addItemWithTitle:action:keyEquivalent:", "Select All", Obj(sel(b"selectAll:")), "a")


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


def verified_source(blob, password, expected_size, packed_hash, version_hash):
    # A different magic value and domain separate the program from every vault.
    if len(blob) != FILE_HEADER.size + 64 + TAG + KEM_BYTES + expected_size + TAG:
        raise VaultError(BAD)
    magic, salt, nonce, size = FILE_HEADER.unpack_from(blob)
    if magic != FILE_MAGIC or size != expected_size:
        raise VaultError(BAD)
    wrap, master = derive(password, salt)
    start = FILE_HEADER.size
    end = start + 64 + TAG
    seed = gcm(wrap, nonce, blob[:start], blob[start:end], decrypt=True)
    pos = end + KEM_BYTES
    with kem_key(seed) as key:
        _, data_key = file_key(key, master, 0, blob[end:pos])
    packed = gcm(data_key, nonce, blob[:pos], blob[pos:], decrypt=True)
    if len(packed) != expected_size or hashlib.sha256(packed).hexdigest() != packed_hash:
        raise VaultError("The editor does not match this version of Vault Notes.")
    source = zlib.decompress(packed)
    if not hmac.compare_digest(hashlib.sha256(source).hexdigest(), version_hash):
        raise VaultError("Unexpected editor version.")
    return source


def unlock_editor(blob, password):
    source = verified_source(blob, password, PACKED_SIZE, PACKED_HASH, VERSION_HASH)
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
        password_menu(app)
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
lRvWRE3yijKL3OWBTt+NRMTHZsrQjGS9
"""

if __name__ == "__main__":
    launch()
