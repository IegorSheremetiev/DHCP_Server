import struct
import unittest

from quickdhcp.darwin_capture import _udp_payload


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(word for (word,) in struct.iter_unpack("!H", data))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return (65535 - total).to_bytes(2, "big")


def frame(payload=b"discover!", fragment=0, source_port=68, udp_checksum=True, ip_options=b""):
    endpoints = bytes(4) + b"\xff" * 4
    udp = bytearray(struct.pack("!HHHH", source_port, 67, len(payload) + 8, 0) + payload)
    if udp_checksum:
        udp[6:8] = checksum(endpoints + b"\x00\x11" + udp[4:6] + udp)
    length = len(udp) + 20 + len(ip_options)
    ip = bytearray(struct.pack("!BBHHHBBH", 0x45 + len(ip_options) // 4, 0, length,
                               1, fragment, 64, 17, 0) + endpoints + ip_options)
    ip[10:12] = checksum(ip)
    return bytes(12) + b"\x08\x00" + ip + udp


class DarwinFrameTests(unittest.TestCase):
    def test_header_options_padding_and_optional_udp_checksum(self):
        for use_checksum in (False, True):
            for options in (b"", b"\x01\x01\x00\x00"):
                wire = frame(udp_checksum=use_checksum, ip_options=options)
                self.assertEqual(_udp_payload(wire + b"padding"), b"discover!")

    def test_truncated_frames_bad_checksum_fragments_and_wrong_ports_are_dropped(self):
        wire = frame()
        bad_ip = bytearray(wire)
        bad_ip[22] ^= 1
        for invalid in (wire[:13], wire[:-1], bad_ip, wire[:-1] + bytes([wire[-1] ^ 1]),
                        frame(fragment=0x2000), frame(fragment=1), frame(source_port=69)):
            self.assertIsNone(_udp_payload(invalid))
