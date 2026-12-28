"""Check an actual OpenVPN TLS connection using only loopback and null devices."""
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time


def check(binary, root):
    def openssl(*args):
        sp.run(["openssl", *args], cwd=root, check=True, stdout=sp.DEVNULL,
               stderr=sp.PIPE, timeout=10)

    key = ["-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes"]
    openssl("req", "-x509", *key, "-days", "1", "-subj", "/CN=Temporary CA",
            "-keyout", "ca.key", "-out", "ca.crt", "-addext", "basicConstraints=critical,CA:TRUE")
    for role in ("server", "client"):
        openssl("req", "-new", *key, "-subj", f"/CN={role}", "-keyout", role+".key",
                "-out", role+".csr")
        (root / "usage").write_text(f"extendedKeyUsage={role}Auth\nkeyUsage=digitalSignature\n")
        openssl("x509", "-req", "-in", role+".csr", "-CA", "ca.crt", "-CAkey", "ca.key",
                "-CAcreateserial", "-days", "1", "-extfile", "usage", "-out", role+".crt")
    openssl("pkcs12", "-export", "-inkey", "client.key", "-in", "client.crt",
            "-certfile", "ca.crt", "-passout", "pass:", "-out", "client.p12")
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", 0))
        port = str(sock.getsockname()[1])
    common = [binary, "--dev", "null", "--proto", "udp4", "--ifconfig-noexec",
              "--route-noexec", "--verb", "3", "--cipher", "AES-256-GCM"]
    server = ["--tls-server", "--dh", "none", "--local", "127.0.0.1", "--port", port,
              "--ca", "ca.crt", "--cert", "server.crt", "--key", "server.key",
              "--verify-x509-name", "client", "name"]
    client = ["--tls-client", "--remote", "127.0.0.1", port, "--nobind",
              "--verify-x509-name", "server", "name", "--pkcs12", "client.p12"]
    processes = []
    logs = [root / "server.log", root / "client.log"]
    try:
        for args, log in zip((server, client), logs):
            with log.open("w") as stream:
                processes.append(sp.Popen(common + args, cwd=root, stdin=sp.DEVNULL,
                                          stdout=stream, stderr=sp.STDOUT))
            time.sleep(0.2)
        for _ in range(100):
            if any(p.poll() is not None for p in processes):
                break
            if all("Initialization Sequence Completed" in log.read_text() for log in logs):
                print("OpenVPN mutual TLS with PKCS#12 over loopback passed.")
                return
            time.sleep(0.1)
        raise RuntimeError("\n".join(log.read_text()[-900:] for log in logs))
    finally:
        for p in processes:
            p.kill()
            p.wait(timeout=3)


if __name__ == "__main__":
    with tempfile.TemporaryDirectory() as directory:
        check(Path(sys.argv[1]).resolve(), Path(directory))
