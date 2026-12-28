"""Exercise the actual supervisor with a dummy child, no sudo or networking."""
import pathlib
import socket
import subprocess
import tempfile
import unittest


class Tunnel(unittest.TestCase):
    def test_control_channel(self):
        with tempfile.TemporaryDirectory(dir="/tmp") as directory:
            helper = pathlib.Path(directory) / "mock"
            subprocess.run(["cc", "-DMOCK_CLIENT", "src/tunnel.c", "-o", helper], check=True)
            with socket.socket(socket.AF_UNIX) as server:
                path = directory + "/control"
                server.bind(path)
                server.listen()
                server.settimeout(3)
                for protocol in [b"gp", b"--script=invalid"]:
                    with subprocess.Popen([helper, path]) as worker:
                        client, _ = server.accept()
                        with client:
                            client.settimeout(3)
                            client.sendall(protocol + b"\nhttps://vpn.test\npin\nvpn.test\n127.0.0.1\nsynthetic-cookie\n")
                            if protocol == b"gp":
                                self.assertEqual(client.recv(11, socket.MSG_WAITALL), b"T\x0810.1.2.3C")
                        self.assertEqual(worker.wait(timeout=3), 0 if protocol == b"gp" else 1)


if __name__ == "__main__":
    unittest.main()
