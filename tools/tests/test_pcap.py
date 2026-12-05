"""Offline integration tests. Run with Python 3 and either TShark or Docker."""
from pathlib import Path
import os
import runpy
import shutil
import struct
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'tools'))
from labcase import read_capture

PCAP = ROOT / 'tools/pcap'
TLS_CAPS = ROOT / 'posts/figures/tls-rsa/captures'
ETH = bytes.fromhex('02000000000102000000001088b5')


def capture(path, frames, sec=1):
    with path.open('wb') as f:
        f.write(struct.pack('<IHHiiii', 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for i, data in enumerate(frames):
            f.write(struct.pack('<IIII', sec, i, len(data), len(data)) + data)
    return path


class PcapCLI(unittest.TestCase):
    def setUp(self):
        directory = TemporaryDirectory(prefix='packet tests ')
        self.addCleanup(directory.cleanup)
        self.dir = Path(directory.name)

    def invoke(self, *args, status=0):
        result = subprocess.run([PCAP, *args], capture_output=True, text=True)
        self.assertEqual(result.returncode, status, result.stdout + result.stderr)
        return result.stdout if status < 2 else result.stderr

    def test_list_shows_lengths_and_unavailable_destination(self):
        frames = [ETH + b'A'*46, ETH[:10]]
        path = capture(self.dir/'input A.pcap', frames)
        rows = self.invoke('list', path).splitlines()
        self.assertEqual(rows[1].split(), ['1', '60', '60', '02:00:00:00:00:01'])
        self.assertEqual(rows[2].split(), ['2', '10', '10', '-'])
        self.assertIn('02 00 00 00 00 01 02 00 00 00', self.invoke('bytes', path, '2'))
        self.assertIn('not found', self.invoke('bytes', path, '3', status=2))
        for invalid in ['0', '-1', '1.5', '1 || 2']:
            with self.subTest(invalid=invalid):
                self.assertIn('positive', self.invoke('bytes', path, invalid, status=2))

    def test_real_pcapng_preserves_separate_capture_and_wire_lengths(self):
        original = capture(self.dir/'snaplen.pcap', [ETH + b'X'*46])
        data = bytearray(original.read_bytes())
        struct.pack_into('<I', data, 24+12, 124)  # Snaplen preserved 60 of 124 on the wire.
        original.write_bytes(data)
        pcapng = self.dir/'capture file.pcapng'
        def block(kind, content):
            size = len(content) + 12
            return struct.pack('<II', kind, size) + content + struct.pack('<I', size)
        section = block(0x0a0d0d0a, struct.pack('<IHHq', 0x1a2b3c4d, 1, 0, -1))
        interface = block(1, struct.pack('<HHI', 1, 0, 65535))
        record = block(6, struct.pack('<IIIII', 0, 0, 1000000, 60, 124) + ETH + b'X'*46)
        pcapng.write_bytes(section + interface + record)
        self.assertEqual(self.invoke('list', pcapng).splitlines()[1].split(),
                         ['1', '60', '124', '02:00:00:00:00:01'])
        self.assertIn('EQUAL', self.invoke('compare', original, pcapng))

    def test_ignores_timestamps_but_detects_changed_payload_and_order(self):
        a, b = ETH + b'A'*46, ETH + b'B'*46
        left = capture(self.dir/'left file.pcap', [a, b])
        right = capture(self.dir/'right file.pcap', [a, b], sec=501)
        self.assertIn('EQUAL', self.invoke('compare', left, right))
        capture(right, [a, a]); mismatch = self.invoke('compare', left, right, status=1)
        self.assertIn(str(left), mismatch); self.assertIn(str(right), mismatch)
        self.assertIn('frame 2, byte offset 14: 0x42 vs 0x41', mismatch)
        capture(right, [b, a]); self.assertIn('frame 1, byte offset 14', self.invoke('compare', left, right, status=1))
        capture(right, [a]); self.assertIn('frame 2 exists only in', self.invoke('compare', left, right, status=1))

    def test_invalid_explicit_tshark_does_not_fall_back(self):
        path = capture(self.dir/'empty.pcap', [])
        missing = str(self.dir/'nonexistent tshark')
        run = subprocess.run([PCAP, 'list', path], env={**os.environ, 'TSHARK': missing},
                             text=True, capture_output=True)
        self.assertEqual(run.returncode, 2)
        self.assertIn(missing, run.stderr)

    def test_valid_empty_captures_and_corrupt_tails(self):
        left = capture(self.dir/'left.pcap', []); right = capture(self.dir/'right.pcap', [])
        self.assertIn('0 frames', self.invoke('compare', left, right))
        right.write_bytes(b''); self.invoke('compare', left, right, status=2)
        capture(right, [ETH]); right.write_bytes(right.read_bytes()[:-2])
        self.invoke('compare', left, right, status=2)
        capture(left, [ETH+b'X', ETH]); capture(right, [ETH+b'Y', ETH]); right.write_bytes(right.read_bytes()[:-1])
        self.invoke('compare', left, right, status=2)  # Early mismatch must not mask the read error.

    def test_published_tls_rsa_captures_match_cases_and_decode_cleanly(self):
        cases = {c.name: c for c in runpy.run_path(str(ROOT / 'labs/07-tls-rsa/cases.py'))['CASES']}
        expected = {
            'one-suite/port0_in.pcap': cases['one-suite'].inputs[0],
            'one-suite/port1_out.pcap': cases['one-suite'].outputs[1],
            'one-suite/port2_out.pcap': cases['one-suite'].outputs[2],
            'openssl-default/port1_out.pcap': cases['openssl-default'].outputs[1],
            'openssl-default/port2_out.pcap': cases['openssl-default'].outputs[2],
        }
        for rel, frames in expected.items():
            self.assertEqual(read_capture(TLS_CAPS / rel), frames, rel)

        listed = self.invoke('list', TLS_CAPS / 'one-suite/port0_in.pcap').splitlines()
        self.assertEqual(len(listed), 10)
        self.assertEqual(listed[3].split(), ['3', '128', '128', '02:00:00:00:00:0a'])
        self.assertEqual(listed[4].split(), ['4', '156', '156', '02:00:00:00:00:0a'])
        self.assertIn('6f 1a 00 2f', self.invoke('bytes', TLS_CAPS / 'one-suite/port0_in.pcap', '4'))
        diff = self.invoke('compare', TLS_CAPS / 'one-suite/port2_out.pcap',
                           TLS_CAPS / 'openssl-default/port2_out.pcap', status=1)
        self.assertIn('(1 frame)', diff)
        self.assertIn('(2 frames)', diff)
        self.assertIn('frame 2 exists only in', diff)

        tshark = os.environ.get('TSHARK') or shutil.which('tshark')
        if not tshark:
            return
        cols = ['-T', 'fields', '-e', 'frame.number', '-e', 'tcp.dstport',
                '-e', 'tls.handshake.ciphersuite', '-e', 'frame.len']
        one = subprocess.run([tshark, '-nr', str(TLS_CAPS / 'one-suite/port2_out.pcap'), *cols],
                             check=True, capture_output=True, text=True).stdout.splitlines()
        full = subprocess.run([tshark, '-nr', str(TLS_CAPS / 'openssl-default/port2_out.pcap'), *cols],
                              check=True, capture_output=True, text=True).stdout.splitlines()
        self.assertEqual([r.split('\t') for r in one], [['1', '50003', '0x009d', '128']])
        self.assertEqual([r.split('\t') for r in full],
                         [['1', '50003', '0x009d', '128'], ['2', '50004', '0x002f', '156']])
        retrans = subprocess.run(
            [tshark, '-nr', str(TLS_CAPS / 'one-suite/port0_in.pcap'),
             '-Y', 'tcp.analysis.retransmission', '-T', 'fields', '-e', 'frame.number'],
            check=True, capture_output=True, text=True).stdout.strip()
        self.assertEqual(retrans, '')
        ingress = subprocess.run(
            [tshark, '-nr', str(TLS_CAPS / 'one-suite/port0_in.pcap'),
             '-Y', 'tls.handshake.type == 2', '-T', 'fields',
             '-e', 'tcp.dstport', '-e', 'tls.handshake.ciphersuite'],
            check=True, capture_output=True, text=True).stdout.splitlines()
        suites = dict(row.split('\t') for row in ingress)
        for port, suite in [('50002', '0xc030'), ('50003', '0x009d'),
                            ('50004', '0x002f'), ('50005', '0x1302')]:
            self.assertEqual(suites.get(port), suite)


if __name__ == '__main__':
    unittest.main()
