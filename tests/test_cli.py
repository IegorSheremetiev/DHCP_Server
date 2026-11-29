import contextlib
import io
import socket
import unittest
from ipaddress import IPv4Address
from unittest.mock import patch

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

    def test_unknown_address_fails_before_socket_creation(self):
        with patch.object(cli.adapter, "resolve", side_effect=OSError("missing adapter")):
            with patch.object(socket, "socket") as listener, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(cli.main(ARGS), 1)
                listener.assert_not_called()

    def test_failed_scoping_prevents_bind_and_busy_port_is_reported(self):
        for stage, message in (("scope", "unsupported scope"), ("bind", "UDP/67")):
            with self.subTest(stage=stage), patch.object(cli, "adapter") as adapter:
                adapter.resolve.return_value = (7, "Ethernet")
                with patch.object(socket, "socket") as factory:
                    listener = factory.return_value
                    sock = listener.__enter__.return_value
                    failing_call = adapter.scope if stage == "scope" else sock.bind
                    failing_call.side_effect = OSError("unsupported scope" if stage == "scope" else "busy")
                    errors = io.StringIO()
                    with contextlib.redirect_stderr(errors):
                        self.assertEqual(cli.main(ARGS), 1)
                    self.assertIn(message, errors.getvalue())
                    if stage == "scope":
                        sock.bind.assert_not_called()
                    sock.recvfrom.assert_not_called()
                    listener.__exit__.assert_called_once()

    def test_server_ignores_other_ports_and_closes_on_interrupt(self):
        with patch.object(cli.sys, "platform", "linux"), patch.object(cli, "adapter") as adapter:
            adapter.resolve.return_value = (7, "Ethernet")
            with patch.object(socket, "socket") as factory, patch.object(cli, "Server") as server_type:
                listener = factory.return_value
                sock = listener.__enter__.return_value
                sock.recvfrom.side_effect = [
                    socket.timeout(), ConnectionResetError(), (b"ignored", ("0.0.0.0", 67)),
                    (b"client", ("0.0.0.0", 68)), KeyboardInterrupt(),
                ]
                server = server_type.return_value
                reply = server.handle.return_value
                reply.destination, reply.payload = "255.255.255.255", b"response"
                self.assertEqual(cli.main(ARGS), 0)
                self.assertEqual(server.handle.call_count, 1)
                self.assertEqual(server.handle.call_args.args[0], b"client")
                adapter.scope.assert_called_once_with(sock, 7, "Ethernet")
                adapter.send.assert_called_once_with(sock, b"response", ("255.255.255.255", 68),
                                                     IPv4Address("192.168.50.1"), 7)
                sock.bind.assert_called_once_with(("", 67))
                sock.setsockopt.assert_any_call(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
                listener.__exit__.assert_called_once()

    def test_darwin_uses_only_device_capture_for_input(self):
        with patch.object(cli.sys, "platform", "darwin"), patch.object(cli, "adapter") as adapter:
            adapter.resolve.return_value = (9, "en9")
            with patch.object(socket, "socket") as factory, patch.object(cli.darwin_capture, "receiver") as capture:
                sock = factory.return_value.__enter__.return_value
                reader = capture.return_value.__enter__.return_value
                reader.side_effect = KeyboardInterrupt
                with patch.object(socket, "if_nametoindex", return_value=9):
                    self.assertEqual(cli.main(ARGS), 0)
                adapter.scope.assert_called_once_with(sock, 9, "en9")
                sock.bind.assert_called_once_with(("192.168.50.1", 67))
                capture.assert_called_once_with("en9", cli.parse_config(ARGS).server)
                reader.assert_called_once()
                sock.recvfrom.assert_not_called()
                capture.return_value.__exit__.assert_called_once()
