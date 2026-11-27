import ctypes
import unittest

from ebpfmon import Event, parse_dns_query


def dns_packet(name, flags=b"\x01\x00"):
    question = b"".join(bytes((len(label),)) + label for label in name.split(b".")) + b"\x00"
    return b"\x12\x34" + flags + b"\x00\x01\x00\x00\x00\x00\x00\x00" + question + b"\x00\x01\x00\x01"


class ParseDnsQueryTests(unittest.TestCase):
    def test_reads_query_name_from_question(self):
        self.assertEqual(parse_dns_query(dns_packet(b"www.example.org")), "www.example.org")

    def test_ignores_response_packets(self):
        self.assertIsNone(parse_dns_query(dns_packet(b"example.org", flags=b"\x81\x80")))

    def test_rejects_malformed_label(self):
        packet = dns_packet(b"example.org")
        malformed = packet[:12] + b"\xc0\x0c" + packet[14:]
        self.assertIsNone(parse_dns_query(malformed))

    def test_event_layout_matches_bpf_record_size(self):
        self.assertEqual(Event.payload.offset + len(Event().payload), ctypes.sizeof(Event))
        self.assertEqual(ctypes.sizeof(Event), 192)


if __name__ == "__main__":
    unittest.main()
