"""Run QuickDHCP in the foreground with python -m quickdhcp."""

import argparse
import logging
import re
import socket
import sys
import time
from contextlib import ExitStack
from functools import partial
from ipaddress import IPv4Address, IPv4Interface

from . import darwin_capture
from .protocol import Config, Server

if sys.platform == "win32":
    from . import windows_adapter as adapter
else:
    from . import posix_adapter as adapter

LOG = logging.getLogger("quickdhcp")


def ethernet_mac(value: str) -> bytes:
    if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value):
        raise argparse.ArgumentTypeError("use six hex octets, e.g. 02:00:00:00:00:01")
    return bytes.fromhex(value.replace(":", ""))


def parse_config(argv: list[str] | None = None) -> Config:
    parser = argparse.ArgumentParser(
        prog="quickdhcp",
        description="Lease one IPv4 address to a PC on an isolated Ethernet link.",
        epilog="Only the adapter owning --server serves DHCP. Stop with Ctrl+C.",
    )
    parser.add_argument("--server", required=True, type=IPv4Interface, metavar="IP/PREFIX",
                        help="local IPv4/prefix selecting the only adapter to serve")
    parser.add_argument("--address", required=True, type=IPv4Address, metavar="IP",
                        help="IPv4 address to offer the target PC")
    parser.add_argument("--mac", type=ethernet_mac, metavar="MAC",
                        help="serve only this Ethernet MAC, e.g. 02:00:00:00:00:01")
    parser.add_argument("--lease-seconds", type=int, default=600, metavar="SECONDS",
                        help="lease duration in seconds (default 600)")
    args = parser.parse_args(argv)
    try:
        return Config(server=args.server, address=args.address, lease_seconds=args.lease_seconds,
                      mac=args.mac)
    except ValueError as exc:
        parser.error(str(exc))


def receive_client(sock: socket.socket) -> bytes | None:
    data, peer = sock.recvfrom(65535)
    return data if peer[1] == 68 else None


def serve(config: Config) -> None:
    index, name = adapter.resolve(config.server.ip)
    server = Server(config)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, ExitStack() as inputs:
        adapter.scope(sock, index, name)
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind((str(config.server.ip) if sys.platform == "darwin" else "", 67))
        except OSError as exc:
            raise OSError(f"cannot bind UDP/67; check privileges and existing DHCP "
                          f"services ({exc})") from exc
        sock.settimeout(1)  # Let the Windows console handle Ctrl+C while idle.
        if sys.platform == "darwin":
            read = inputs.enter_context(darwin_capture.receiver(name, config.server))
            if socket.if_nametoindex(name) != index:
                raise OSError(f"adapter {name} changed while opening DHCP input")
        else:
            read = partial(receive_client, sock)

        LOG.info("Listening on UDP/67 on %s (index %d), server %s, offering %s for %s seconds to %s",
                 name, index, config.server, config.address, config.lease_seconds,
                 config.mac.hex(":") if config.mac else "the first eligible PC")
        while True:
            try:
                data = read()
            except (socket.timeout, ConnectionResetError):
                continue
            if data is None:
                continue
            was_declined = server.declined
            reply = server.handle(data, time.monotonic())
            if server.declined and not was_declined:
                LOG.warning("Client declined %s. Check for an address conflict before "
                            "restarting the server.", config.address)
            if reply is not None:
                adapter.send(sock, reply.payload, (reply.destination, 68), config.server.ip, index)
                LOG.info("%s %s for %s", reply.kind, config.address, reply.mac.hex(":"))


def main(argv: list[str] | None = None) -> int:
    config = parse_config(argv)
    logging.basicConfig(format="%(message)s", level=logging.INFO)
    try:
        serve(config)
    except KeyboardInterrupt:
        LOG.info("Stopped.")
    except OSError as exc:
        print(f"quickdhcp: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
