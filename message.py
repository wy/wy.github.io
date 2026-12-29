"""One private message via Vercel. Keep this file private (relay access).
Use 'receive' first, then 'send' on the other machine. One pair at a time.
The receiver copies to the system clipboard without printing the text.
On macOS, 'send --clipboard' accepts long or multiline text without terminal paste.
Run 'check' to test authenticated relay access without entering a secret.
Requires a PSK-capable Python 3.13+ with OpenSSL 3.5+ (3.15+ preferred).
"""
import base64
import hashlib
import http.client
import json
import os
import re
import shutil
import secrets
import ssl
import subprocess
import sys
import time
from getpass import getpass

HOST = "pqtext-relay.vercel.app"
ACCESS = "920545fd9b51ea008b7babfd3faaf91581d5470762c2596a58b471b1e1259221"  # Independent relay credential, never used to encrypt.
SALT = bytes.fromhex("24c62fb23973cf8156afc3bc1303a804")
GROUP = "X25519MLKEM768"
CIPHER = "TLS_CHACHA20_POLY1305_SHA256"
LIMIT = 65535


def shared_key(secret):
    if re.fullmatch(r"[0-9a-fA-F]{64}", secret):
        return bytes.fromhex(secret)
    if not secret.strip():
        raise ValueError("Empty secret.")
    return hashlib.scrypt(secret.encode(), salt=SALT, n=2**17, r=8, p=1,
                          maxmem=256 * 1024**2, dklen=32)


def request(slot, **fields):
    # No HTTP redirects. The outer TLS session authenticates Vercel.
    body = json.dumps(dict(slot=slot, **fields)).encode()
    headers = {"Content-Type": "application/json", "Authorization": "Bearer " + ACCESS}
    for attempt in range(3):
        conn = http.client.HTTPSConnection(HOST, timeout=10)
        try:
            conn.request("POST", "/api/relay", body, headers)
            response = conn.getresponse()
            if response.status == 204:
                return None
            if response.status == 200 and not fields:
                data = response.read(96001)
                if len(data) > 96000:
                    raise ValueError("Oversized relay response.")
                return data.decode("ascii")
            if response.status < 500:
                raise ValueError(f"Relay rejected request (HTTP {response.status}).")
            raise OSError(f"Relay unavailable (HTTP {response.status}).")
        except (OSError, http.client.HTTPException):
            if attempt == 2:
                raise
            time.sleep(1 + attempt)
        finally:
            conn.close()


def wait(slot, timeout):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        value = request(slot)
        if value is not None:
            return value
        time.sleep(1.5)
    raise TimeoutError("Timed out. Start receive first, then send. Check for duplicates before retrying.")


def is_hybrid(flight):
    # TLS 1.3 ServerHello key_share. Require a single complete ServerHello
    # record on older Python versions without SSLObject.group().
    if len(flight) < 49 or flight[0] != 22 or flight[5] != 2:
        return False
    def u16(i):
        return int.from_bytes(flight[i:i+2], "big")
    end = 5 + u16(3)
    pos = 44 + flight[43] + 3  # session ID, cipher suite, compression
    if end > len(flight) or end != 9 + int.from_bytes(flight[6:9], "big"):
        return False
    if pos + 2 + u16(pos) != end:
        return False
    pos += 2
    while pos + 4 <= end:
        kind, size = u16(pos), u16(pos + 2)
        pos += 4
        if pos + size > end:
            return False
        if kind == 51:
            return size == 1124 and u16(pos) == 4588 and u16(pos + 2) == 1120
        pos += size
    return False


def clipboard_command():
    if sys.platform == "darwin":
        return ["/usr/bin/pbcopy"]
    if sys.platform == "win32":
        shell = os.path.join(os.environ["SystemRoot"], "System32", "WindowsPowerShell",
                             "v1.0", "powershell.exe")
        # The command is constant. All received data goes through stdin.
        return [shell, "-NoProfile", "-NonInteractive", "-STA", "-Command",
                "$ErrorActionPreference='Stop'; Add-Type -AssemblyName System.Windows.Forms; "
                "[Console]::InputEncoding = [Text.UTF8Encoding]::new($false); "
                "$s=[Console]::In.ReadToEnd(); "
                "if ($s.Length) { [Windows.Forms.Clipboard]::SetText($s) } "
                "else { [Windows.Forms.Clipboard]::Clear() }"]
    if os.getenv("WAYLAND_DISPLAY") and shutil.which("wl-copy"):
        return ["wl-copy", "--type", "text/plain;charset=utf-8"]
    if os.getenv("DISPLAY") and shutil.which("xclip"):
        return ["xclip", "-selection", "clipboard", "-in"]
    raise OSError("No desktop clipboard available. Linux needs wl-copy or xclip.")


def copy_received(data):
    data.decode("utf-8")  # Validate before changing the clipboard.
    if b"\0" in data:
        raise ValueError("Clipboard text cannot contain a null character.")
    try:
        result = subprocess.run(clipboard_command(), input=data, timeout=10,
                                env={**os.environ, "LC_ALL": "en_US.UTF-8"},
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except (OSError, subprocess.TimeoutExpired):
        raise OSError("Could not write to the clipboard.") from None
    if result.returncode:
        raise OSError("Clipboard write failed.")


def exchange(key, message=None):
    server = message is None
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if hasattr(ctx, "set_groups"):
        ctx.set_groups(GROUP)
        ctx.set_ciphersuites(CIPHER)
    if server:
        ctx.num_tickets = 0
        ctx.set_psk_server_callback(lambda name: key if name == "pqtext-v1" else b"")
    else:
        if len(message) > LIMIT:
            raise ValueError(f"Maximum {LIMIT} UTF-8 bytes.")
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE  # Require PSK acceptance below.
        ctx.set_psk_client_callback(lambda hint: ("pqtext-v1", key))
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    tls = ctx.wrap_bio(incoming, outgoing, server_side=server)

    if server:
        sid = secrets.token_hex(16)
        request("offer", value=sid)
        print("Ready. Run send on the other computer within four minutes.", flush=True)
    else:
        sid = wait("offer", 30)
        if not re.fullmatch("[0-9a-f]{32}", sid):
            raise ValueError("Invalid receiver ID.")

    def put(n):
        data = outgoing.read()
        request(f"{sid}-{n}", value=base64.b64encode(data).decode())
        return data

    def take(n):
        data = base64.b64decode(wait(f"{sid}-{n}", 240 if n == 1 else 45), validate=True)
        incoming.write(data)
        return data

    def begin():
        try:
            tls.do_handshake()
        except ssl.SSLWantReadError:
            return
        raise ValueError("Unexpected handshake state.")

    if server:
        take(1)
        request("offer", value=None)
        try:
            begin()
        except ssl.SSLError:
            if outgoing.pending:
                put(2)  # Forward the TLS alert so the sender can fail promptly.
            raise
        hello = put(2)
        take(3)
    else:
        begin()
        put(1)
        hello = take(2)

    tls.do_handshake()
    # A new context has no resumption ticket. Reuse indicates PSK authentication.
    hybrid = tls.group() == GROUP if hasattr(tls, "group") else is_hybrid(hello)
    if not tls.session_reused or not hybrid or tls.cipher()[0] != CIPHER:
        raise ValueError("Required PSK, hybrid exchange or cipher missing. Try Python 3.15+.")

    def read_exactly(n):
        data = bytearray()
        while len(data) < n:
            chunk = tls.read(n - len(data))
            if not chunk:
                raise ValueError("Incomplete message.")
            data.extend(chunk)
        return bytes(data)

    if server:
        size = int.from_bytes(read_exactly(2), "big")
        data = read_exactly(size)
        try:
            copy_received(data)
        except (OSError, ValueError):
            tls.write(b"NO")
            put(4)
            raise
        print("Received and copied to clipboard.", flush=True)
        tls.write(b"OK")
        put(4)
    else:
        tls.write(len(message).to_bytes(2, "big") + message)
        put(3)
        take(4)
        status = read_exactly(2)
        if status == b"NO":
            raise ValueError("The receiver could not copy the message.")
        if status != b"OK":
            raise ValueError("Delivery unconfirmed.")
        print("Received by peer.")


def check():
    # Fresh test slot, with no access to the active transfer.
    slot = secrets.token_hex(16) + "-1"
    value = base64.b64encode(secrets.token_bytes(32)).decode()
    request(slot, value=value)
    try:
        if wait(slot, 10) != value:
            raise ValueError("Unexpected response from relay.")
    finally:
        request(slot, value=None)
    print("Relay write, read and delete requests succeeded.")


def clipboard_message(secret):
    if sys.platform != "darwin":
        raise ValueError("Clipboard mode requires macOS.")
    input("Copy the message now, then press Return here without pasting. ")
    result = subprocess.run(["/usr/bin/pbpaste", "-Prefer", "txt"],
                            env={"LC_ALL": "en_US.UTF-8"}, capture_output=True)
    if result.returncode or not result.stdout:
        raise ValueError("No clipboard text found.")
    message = result.stdout
    if len(message) > LIMIT:
        raise ValueError(f"Clipboard has {len(message)} bytes. Maximum is {LIMIT}.")
    text = message.decode("utf-8")
    if secret.strip() in text:
        raise ValueError("Clipboard contains your shared secret. Cancelled.")
    if input(f"Send {len(message)} bytes ({len(text.splitlines())} lines)? [y/N] ").lower() != "y":
        sys.exit("Cancelled. Nothing sent.")
    return message


if __name__ == "__main__":
    if sys.argv[1:] not in (["send"], ["send", "--clipboard"], ["receive"], ["receive", "--clipboard"], ["check"]):
        sys.exit("Usage: python3 pqrelay.py receive [--clipboard] | send [--clipboard] | check")
    if ssl.OPENSSL_VERSION_INFO < (3, 5) or not getattr(ssl, "HAS_PSK", False):
        sys.exit("Requires Python 3.13+ with PSK-enabled OpenSSL 3.5+.")
    try:
        if sys.argv[1] == "check":
            check()
            sys.exit(0)
        if sys.argv[1] == "receive":
            clipboard_command()  # Check desktop support before advertising availability.
        secret = getpass("Shared passphrase or 64-digit hex key: ")
        key = shared_key(secret)
        message = None
        if sys.argv[1] == "send":
            if "--clipboard" in sys.argv:
                message = clipboard_message(secret)
            else:
                if sys.platform == "darwin" and sys.stdin.isatty():
                    print("For long or multiline text, use send --clipboard instead.")
                message = input("Message: ").encode()
        del secret
        exchange(key, message)
    except KeyboardInterrupt:
        sys.exit("\nInterrupted.")
    except (OSError, ValueError, EOFError, http.client.HTTPException) as error:
        sys.exit(f"Transfer failed or unconfirmed: {error}")
