import contextlib
import io
import socket
import unittest
from ipaddress import IPv4Address
from unittest.mock import MagicMock, patch

from quickdhcp import __main__ as cli

ARGS = ["--server", "192.168.50.1/24", "--address", "192.168.50.10"]


class CliTests(unittest.TestCase):
    def test_configuration(self):
        config = cli.parse_config(ARGS)
        self.assertEqual(config.lease_seconds, 600)
        self.assertIsNone(config.mac)
        config = cli.parse_config(ARGS + ["--mac", "02:Ab:00:00:00:01", "--lease-seconds", "90"])
        self.assertEqual(config.mac, bytes.fromhex("02ab00000001"))
        self.assertEqual(config.lease_seconds, 90)

    def test_invalid_arguments_fail_before_network_access(self):
        cases = [
            [], ["--server", "192.168.50.1"], ARGS + ["--mac", "02:00"],
            ARGS + ["--mac", "ff:ff:ff:ff:ff:ff"], ARGS + ["--lease-seconds", "0"],
            ["--server", "192.168.50.1", "--address", "192.168.50.10"],
            ["--server", "::1/64", "--address", "192.168.50.10"],
        ]
        for args in cases:
            with self.subTest(args=args), patch.object(cli, "serve") as serve:
                with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as err:
                    cli.main(args)
                self.assertEqual(err.exception.code, 2)
                serve.assert_not_called()

    def test_missing_local_address_and_busy_port_explain_startup_failure(self):
        for failing_socket, message in ((0, "commissioning adapter"), (1, "UDP/67")):
            with self.subTest(failing_socket=failing_socket):
                sockets = [MagicMock(), MagicMock()]
                sockets[failing_socket].__enter__.return_value.bind.side_effect = OSError("busy")
                errors = io.StringIO()
                with patch.object(socket, "socket", side_effect=sockets):
                    with contextlib.redirect_stderr(errors):
                        self.assertEqual(cli.main(ARGS), 1)
                self.assertIn(message, errors.getvalue())
                sockets[failing_socket].__exit__.assert_called_once()

    def test_server_ignores_other_ports_and_closes_on_interrupt(self):
        probe, listener = MagicMock(), MagicMock()
        sock = listener.__enter__.return_value
        sock.recvfrom.side_effect = [
            socket.timeout(), ConnectionResetError(), (b"ignored", ("0.0.0.0", 67)),
            (b"client", ("0.0.0.0", 68)), KeyboardInterrupt(),
        ]
        with patch.object(socket, "socket", side_effect=[probe, listener]):
            with patch.object(cli, "Server") as factory, patch.object(cli, "send_reply") as send:
                server = factory.return_value
                reply = server.handle.return_value
                reply.destination, reply.payload = "255.255.255.255", b"response"
                self.assertEqual(cli.main(ARGS), 0)
                self.assertEqual(server.handle.call_count, 1)
                self.assertEqual(server.handle.call_args.args[0], b"client")
                send.assert_called_once_with(sock, b"response", ("255.255.255.255", 68),
                                             IPv4Address("192.168.50.1"))
        sock.bind.assert_called_once_with(("", 67))
        sock.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        listener.__exit__.assert_called_once()

    def test_native_udp_reply_uses_listener_port(self):
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
            receiver.bind(("127.0.0.1", 0))
            receiver.settimeout(2)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
                sender.bind(("", 0))
                cli.send_reply(sender, b"reply", receiver.getsockname(), IPv4Address("127.0.0.1"))
                self.assertEqual(receiver.recvfrom(64),
                                 (b"reply", ("127.0.0.1", sender.getsockname()[1])))
