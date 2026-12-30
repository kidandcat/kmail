#!/usr/bin/env bash
set -euo pipefail
# Mid-delivery SIGKILL crash test: proves 0 accepted messages are lost.
cd "$(dirname "$0")/../.."
BIN="$(pwd)/build/kernite-mail"
TMPDIR_KM="$(mktemp -d /tmp/km_crash.XXXXXX)"
trap 'rm -rf "$TMPDIR_KM"' EXIT

python3 - "$BIN" "$TMPDIR_KM" << 'PY'
import json, os, signal, socket, subprocess, sys, threading, time, urllib.request

bin_path, work = sys.argv[1], sys.argv[2]
data_dir = os.path.join(work, "data")

def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p

# Minimal UDP DNS serving MX + A -> 127.0.0.1
dns_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
dns_sock.bind(("127.0.0.1", 0))
dns_port = dns_sock.getsockname()[1]
stop_flag = threading.Event()

def dns_loop():
    dns_sock.settimeout(0.2)
    while not stop_flag.is_set():
        try:
            pkt, addr = dns_sock.recvfrom(1024)
        except socket.timeout:
            continue
        except OSError:
            return
        i = 12
        while i < len(pkt) and pkt[i] != 0:
            i += 1 + pkt[i]
        qend = i + 5
        qtype = (pkt[i+1] << 8) | pkt[i+2]
        hdr = pkt[:2] + b"\x81\x80\x00\x01\x00\x01\x00\x00\x00\x00" + pkt[12:qend]
        if qtype == 15:
            ans = b"\xc0\x0c\x00\x0f\x00\x01\x00\x00\x00\x3c\x00\x0b\x00\x0a\x02mx\x04test\x00"
        elif qtype == 1:
            ans = b"\xc0\x0c\x00\x01\x00\x01\x00\x00\x00\x3c\x00\x04\x7f\x00\x00\x01"
        else:
            hdr = pkt[:2] + b"\x81\x80\x00\x01\x00\x00\x00\x00\x00\x00" + pkt[12:qend]
            ans = b""
        dns_sock.sendto(hdr + ans, addr)

threading.Thread(target=dns_loop, daemon=True).start()

# SMTP sink with switchable stall inside DATA
sink_sock = socket.socket()
sink_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sink_sock.bind(("127.0.0.1", 0))
sink_sock.listen(16)
sink_port = sink_sock.getsockname()[1]
in_data = threading.Event()
stall_mode = [True]
received_ids = set()
lock = threading.Lock()

def handle_smtp(conn):
    conn.settimeout(20)
    try:
        conn.sendall(b"220 crash.sink ESMTP ready\r\n")
        buf = b""
        while True:
            chunk = conn.recv(4096)
            if not chunk:
                return
            buf += chunk
            while b"\r\n" in buf:
                line, buf = buf.split(b"\r\n", 1)
                up = line.upper()
                if up.startswith(b"EHLO"):
                    conn.sendall(b"250-crash.sink\r\n250 8BITMIME\r\n")
                elif up.startswith(b"MAIL FROM"):
                    conn.sendall(b"250 OK\r\n")
                elif up.startswith(b"RCPT TO"):
                    conn.sendall(b"250 OK\r\n")
                elif up == b"DATA":
                    conn.sendall(b"354 Go ahead\r\n")
                    msg = buf
                    buf = b""
                    while b"\r\n.\r\n" not in msg:
                        c2 = conn.recv(4096)
                        if not c2:
                            return
                        msg += c2
                    in_data.set()
                    if stall_mode[0]:
                        time.sleep(15)
                        return
                    for tag in [f"CRASH_MSG_{k}".encode() for k in range(5)]:
                        if tag in msg:
                            with lock:
                                received_ids.add(tag.decode())
                    conn.sendall(b"250 2.0.0 OK\r\n")
                elif up == b"QUIT":
                    conn.sendall(b"221 Bye\r\n")
                    return
                else:
                    conn.sendall(b"250 OK\r\n")
    except OSError:
        pass
    finally:
        conn.close()

def accept_loop():
    sink_sock.settimeout(0.2)
    while not stop_flag.is_set():
        try:
            c, _ = sink_sock.accept()
        except socket.timeout:
            continue
        except OSError:
            return
        threading.Thread(target=handle_smtp, args=(c,), daemon=True).start()

threading.Thread(target=accept_loop, daemon=True).start()

subprocess.check_call([bin_path, "domain", "add", "example.org", "--data-dir", data_dir])
key_out = subprocess.check_output([bin_path, "key", "create", "crash", "full_access", "*", "200", "--data-dir", data_dir])
api_key = json.loads(key_out.decode())["api_key"]

http_port = free_port()
smtp_port = free_port()

def start_server():
    return subprocess.Popen([
        bin_path, "serve",
        "--data-dir", data_dir,
        "--hostname", "mail.example.org",
        "--http-bind", "127.0.0.1", "--http-port", str(http_port),
        "--smtp-bind", "127.0.0.1", "--smtp-port", str(smtp_port),
        "--smtp-outbound-port", str(sink_port),
        "--dns-server", "127.0.0.1", "--dns-port", str(dns_port),
        "--delivery-interval-ms", "200",
    ], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def wait_health():
    for _ in range(50):
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{http_port}/health", timeout=1) as r:
                if r.status == 200:
                    return
        except Exception:
            time.sleep(0.1)
    raise RuntimeError("health timeout")

p1 = start_server()
try:
    wait_health()
    for k in range(5):
        payload = json.dumps({
            "from": "crash@example.org",
            "to": [f"u{k}@dest.test"],
            "subject": f"Crash test {k}",
            "text": f"CRASH_MSG_{k}",
        }).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{http_port}/emails",
            data=payload,
            headers={"Authorization": f"Bearer {api_key}", "Content-Type": "application/json"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200, f"expected 200 got {r.status}"
    assert in_data.wait(timeout=10), "sink never received DATA before SIGKILL"
    assert p1.pid > 1
    os.kill(p1.pid, signal.SIGKILL)
    p1.wait(timeout=5)
finally:
    if p1.poll() is None and p1.pid > 1:
        os.kill(p1.pid, signal.SIGKILL)
        p1.wait()

# Switch sink to normal 250 OK and restart kernite-mail
stall_mode[0] = False
p2 = start_server()
try:
    wait_health()
    deadline = time.time() + 15
    while time.time() < deadline:
        with lock:
            if len(received_ids) == 5:
                break
        time.sleep(0.2)
    with lock:
        got = sorted(received_ids)
    assert len(got) == 5, f"expected 5/5 delivered after SIGKILL recovery, got {got}"
    print(f"CRASH_RECOVERY_OK: delivered {len(got)}/5 accepted messages ({got})")
finally:
    stop_flag.set()
    if p2.poll() is None and p2.pid > 1:
        os.kill(p2.pid, signal.SIGTERM)
        p2.wait(timeout=5)
    dns_sock.close()
    sink_sock.close()
PY
