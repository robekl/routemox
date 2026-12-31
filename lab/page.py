"""Reach the lab's web page from your own computer. Run on the Proxmox host; it stops by itself after 10 minutes.

  ssh -L 8443:/run/routemox-lab.sock root@HOST python3 -B /root/routemox-lab/lab/page.py
  then open https://127.0.0.1:8443

It connects from inside the lab's home network, as a device there would.
"""

import os
import signal
import socket
import subprocess
import threading
from pathlib import Path

from names import HOME, HOME_GATEWAY

PAGE, PATH = (HOME_GATEWAY, 443), Path("/run/routemox-lab.sock")


def pump(one, two):
    try:
        while data := one.recv(65536):
            two.sendall(data)
    except OSError:
        pass
    for s in (one, two):
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def serve(client):
    with client:
        try:
            page = socket.create_connection(PAGE, timeout=5)
        except OSError:
            return
        page.settimeout(None)
        with page:
            back = threading.Thread(target=pump, args=(page, client), daemon=True)
            back.start()
            pump(client, page)
            back.join()


def main():
    PATH.unlink(missing_ok=True)
    server = socket.socket(socket.AF_UNIX)
    server.bind(str(PATH))
    server.listen(50)
    info = subprocess.run(("lxc-info", "-n", str(HOME), "-p", "-H"), capture_output=True, text=True, check=True)
    with Path(f"/proc/{info.stdout.strip()}/ns/net").open() as network:
        os.setns(network.fileno(), os.CLONE_NEWNET)
    signal.alarm(600)
    print("ready", flush=True)
    while True:
        threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()


if __name__ == "__main__":
    try:
        main()
    finally:
        PATH.unlink(missing_ok=True)
