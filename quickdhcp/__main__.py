"""Run QuickDHCP in the foreground with python -m quickdhcp."""

import argparse
import logging
import re
import socket
import struct
import sys
import time
from ipaddress import IPv4Address, IPv4Interface

from .protocol import Config, Server

LOG = logging.getLogger("quickdhcp")


def ethernet_mac(value: str) -> bytes:
    if not re.fullmatch(r"(?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2}", value):
        raise argparse.ArgumentTypeError("use six hex octets, e.g. 02:00:00:00:00:01")
    return bytes.fromhex(value.replace(":", ""))


def parse_config(argv: list[str] | None = None) -> Config:
    parser = argparse.ArgumentParser(
        prog="quickdhcp",
        description="Lease one IPv4 address to a PC on an isolated Ethernet link.",
        epilog="Use one active IPv4 adapter. Stop the server with Ctrl+C.",
    )
    parser.add_argument("--server", required=True, type=IPv4Interface, metavar="IP/PREFIX",
                        help="static IPv4 address and prefix of the service adapter")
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


def send_reply(sock: socket.socket, payload: bytes, destination: tuple[str, int],
               source: IPv4Address) -> None:
    if sys.platform in ("linux", "darwin"):
        # Linux and Darwin share the in_pktinfo layout. Older Python versions
        # omit the socket constant even when the OS supports the control message.
        pktinfo = getattr(socket, "IP_PKTINFO", 8 if sys.platform == "linux" else 26)
        info = struct.pack("=I4s4x", 0, source.packed)
        sock.sendmsg([payload], [(socket.IPPROTO_IP, pktinfo, info)], 0, destination)
    else:
        sock.sendto(payload, destination)


def serve(config: Config) -> None:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((str(config.server.ip), 0))
        except OSError as exc:
            raise OSError(f"cannot use {config.server.ip} locally; assign it to the "
                          f"commissioning adapter first ({exc})") from exc

    server = Server(config)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        try:
            sock.bind(("", 67))
        except OSError as exc:
            raise OSError(f"cannot bind UDP/67; check privileges and existing DHCP "
                          f"services ({exc})") from exc
        sock.settimeout(1)  # Let the Windows console handle Ctrl+C while idle.
        LOG.info("Listening on UDP/67, server %s, offering %s for %s seconds to %s",
                 config.server, config.address, config.lease_seconds,
                 config.mac.hex(":") if config.mac else "the first eligible PC")
        while True:
            try:
                data, peer = sock.recvfrom(65535)
            except (socket.timeout, ConnectionResetError):
                continue
            if peer[1] != 68:
                continue
            was_declined = server.declined
            reply = server.handle(data, time.monotonic())
            if server.declined and not was_declined:
                LOG.warning("Client declined %s. Check for an address conflict before "
                            "restarting the server.", config.address)
            if reply is not None:
                send_reply(sock, reply.payload, (reply.destination, 68), config.server.ip)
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
