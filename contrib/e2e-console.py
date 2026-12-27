#!/usr/bin/env python3
"""Opens a console websocket through the agent and reports what came back.

Signs the console token the way the Panel would, with the node token, so the
whole path is exercised: the agent's own authentication, the hypervisor
session it opens behind it, and the bytes it pumps between the two.

    e2e-console.py <machine uuid> <serial|vnc|spice> [bad]

Exits 0 when the hypervisor sent something back, 1 when the handshake was
refused, 2 when it was accepted and nothing ever arrived.

Given `bad`, the token is signed with the wrong secret and the only thing
printed is the status code the agent answered the upgrade with. The refusal
has to be driven through a real handshake: a plain GET never reaches the
handler that reads the token, because the upgrade extractor turns it away
first.
"""

import base64
import hashlib
import hmac
import json
import os
import socket
import subprocess
import sys
import time
import uuid

machine, kind = sys.argv[1], sys.argv[2]
mode = sys.argv[3] if len(sys.argv) > 3 else "signed"
host, port = os.environ.get("AGENT_HOST", "127.0.0.1"), int(os.environ.get("AGENT_PORT", "8090"))

secret = subprocess.run(
    ["photon-agent", "config", "get", "token"], capture_output=True, text=True, check=True
).stdout.strip().encode()


def b64(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


now = int(time.time())
claims = {
    "iat": now,
    "exp": now + 300,
    "jti": str(uuid.uuid4()),
    "machine": machine,
    "user": "tester",
    "permissions": ["console.view", "console.interact"],
    "console": kind,
}
signing = b64(json.dumps({"alg": "HS256", "typ": "JWT"}).encode()) + "." + b64(json.dumps(claims).encode())
sealing = b"not the node token" if mode == "bad" else secret
token = signing + "." + b64(hmac.new(sealing, signing.encode(), hashlib.sha256).digest())

key = base64.b64encode(os.urandom(16)).decode()
request = (
    f"GET /api/machines/{machine}/console?token={token}&kind={kind} HTTP/1.1\r\n"
    f"Host: {host}:{port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
    f"Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n"
    "Sec-WebSocket-Protocol: binary\r\n\r\n"
)
sock = socket.create_connection((host, port), timeout=10)
sock.sendall(request.encode())
sock.settimeout(8)

head = b""
while b"\r\n\r\n" not in head:
    chunk = sock.recv(4096)
    if not chunk:
        break
    head += chunk
status = head.split(b"\r\n", 1)[0].decode(errors="replace")
code = next((word for word in status.split() if word.isdigit()), "0")

if mode == "bad":
    sock.close()
    print(code)
    sys.exit(0)

if code != "101":
    print(f"  handshake: {status}")
    print(f"  body: {head.split(b'\r\n\r\n', 1)[-1][:200]!r}")
    sys.exit(1)


def newline() -> None:
    """A masked binary frame of one byte, which is what a browser sends."""
    mask = os.urandom(4)
    sock.sendall(b"\x82\x81" + mask + bytes([0x0A ^ mask[0]]))


# A getty that has already printed its prompt says nothing until something is
# typed at it, and it may still be starting, so it is prodded more than once.
sock.settimeout(2)
deadline = time.time() + 12
frames = b""
while time.time() < deadline and len(frames) <= 8:
    newline()
    try:
        data = sock.recv(4096)
    except socket.timeout:
        continue
    if not data:
        break
    frames += data
sock.close()

print(f"  first bytes back: {frames[:60]!r}")
sys.exit(0 if frames else 2)
