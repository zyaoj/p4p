"""Compile the selected P4 source once and replay each case in a fresh BMv2."""
import errno
import os
import re
import runpy
import socket
import subprocess as sp
import sys
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

from labcase import Case, export_capture, read_capture, write_capture


def wait_for(predicate, switch, reason, seconds=10):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if switch.poll() is not None:
            raise RuntimeError(f'BMv2 exited with status {switch.returncode}; see switch.log')
        value = predicate()
        if value: return value
        time.sleep(0.025)
    raise TimeoutError(reason + '; see switch.log')


def thrift_ready():
    try:
        with socket.create_connection(('127.0.0.1', 9090), .2): return True
    except OSError: return False


@contextmanager
def switch_process(args, work, log):
    with log.open('wb') as stream:
        proc = sp.Popen(args, cwd=work, stdout=stream, stderr=sp.STDOUT)
        try: yield proc
        finally:
            if proc.poll() is None: proc.terminate()
            try: proc.wait(timeout=2)
            except sp.TimeoutExpired: proc.kill(); proc.wait()


def program_rules(path, output):
    rules = path.read_text() if path else ''
    if not rules.strip():
        output.write_text('No runtime rules for this case.\n'); return
    cli = sp.run(['simple_switch_CLI', '--thrift-ip', '127.0.0.1', '--thrift-port', '9090'],
                 input=rules, text=True, stdout=sp.PIPE, stderr=sp.STDOUT, timeout=10)
    output.write_text(cli.stdout)
    adds = sum(line.lstrip().startswith('table_add ') for line in rules.splitlines())
    if (cli.returncode or re.search(r'(?im)\b(?:error|invalid|exception|unknown (?:command|syntax))\b', cli.stdout)
            or cli.stdout.count('Entry has been added') != adds):
        raise RuntimeError(f'rules rejected: {output}\n{cli.stdout}')


def drain(proc, trace, paths, n):
    # Ingress creates one unicast result per input, or replaces it with its multicast copies.
    # A trace line precedes a pcap write; count the records that actually reached disk too.
    def completed():
        log = trace.read_text(errors='replace')
        last = [line for line in log.splitlines() if f'[{n-1}.0]' in line]
        # A final unicast or drop proves the single ingress worker already enqueued
        # every earlier multicast replica. A multicast case ends with such a probe.
        if any('Multicast requested for packet' in line for line in last):
            raise ValueError('End multicast file cases with a normal unicast or drop probe')
        if not any('Dropping packet at the end of' in line or 'Transmitting packet of size' in line for line in last):
            return False
        multicast = log.count('Multicast requested for packet')
        copies = log.count('Replicating packet on port')
        drops = log.count('Dropping packet at the end of ingress') + log.count('Dropping packet at the end of egress')
        sent = log.count('Transmitting packet of size')
        if log.count("Pipeline 'ingress': end") != n or sent+drops != n-multicast+copies: return False
        try: return sum(len(read_capture(path)) for path in paths) == sent
        except (OSError, ValueError): return False
    wait_for(completed, proc, 'Timed out waiting for ingress, egress and output pcaps')


def run_case(json_path: Path, labdir: Path, case: Case, outdir: Path):
    outdir = Path(outdir).resolve(); outdir.mkdir()
    ports = range(case.ports)
    if not case.ports or not (set(case.inputs) | set(case.outputs)) <= set(ports):
        raise ValueError(f'{case.name}: input/output port outside 0..{case.ports-1}')
    n = sum(map(len, case.inputs.values()))
    if not n: raise ValueError(f'{case.name}: no input packets')
    for i in ports: write_capture(outdir/f'port{i}_in.pcap', case.inputs.get(i, []), i)
    raw = outdir/'raw-bmv2'; raw.mkdir()
    trace = outdir/'switch.log'
    with tempfile.TemporaryDirectory(prefix='p4-switch-') as tmp:
        work = Path(tmp); fifo = work/'port0_in.pcap'; os.mkfifo(fifo)
        flags = []
        for i in ports:
            flags += ['-i', f'{i}@port{i}']
            if i: (work/f'port{i}_in.pcap').symlink_to(outdir/f'port{i}_in.pcap')
            (work/f'port{i}_out.pcap').symlink_to(raw/f'port{i}_out.pcap')
        args = ['stdbuf', '-oL', '-eL', 'simple_switch', '--use-files', '0', *flags,
                '--log-console', '--log-level', 'debug', str(Path(json_path).resolve())]
        with switch_process(args, work, trace) as proc:
            def connect_fifo():
                try: return os.open(fifo, os.O_WRONLY | os.O_NONBLOCK)
                except OSError as exc:
                    if exc.errno != errno.ENXIO: raise
            fd = wait_for(connect_fifo, proc, 'BMv2 did not open port 0')
            os.set_blocking(fd, True)
            with os.fdopen(fd, 'wb', buffering=0) as feed:
                data = (outdir/'port0_in.pcap').read_bytes(); feed.write(data[:24])
                wait_for(thrift_ready, proc, 'Thrift not ready')
                program_rules(labdir/case.rules if case.rules else None, outdir/'cli.log')
                feed.write(data[24:])
            drain(proc, trace, [raw/f'port{i}_out.pcap' for i in ports], n)
    got = {i: export_capture(outdir/f'port{i}_out.pcap', raw/f'port{i}_out.pcap') for i in ports}
    lines = []
    for direction, all_frames in [('in', case.inputs), ('out', got)]:
        for i in ports:
            frames = all_frames.get(i, [])
            lines.append(f'port{i}_{direction}: {len(frames)} frame(s)')
            for pkt in frames: lines.append(f'  {len(pkt)} bytes  dst={pkt[:6].hex(":")}')
    (outdir/'frames.txt').write_text('\n'.join(lines)+'\n')
    for i in ports:
        want = case.outputs.get(i, [])
        if len(got[i]) != len(want):
            unit = 'frame' if len(got[i]) == 1 else 'frames'
            raise AssertionError(f'{case.name}: port {i} emitted {len(got[i])} {unit}, expected {len(want)}')
        for index, (observed, expected) in enumerate(zip(got[i], want)):
            if observed != expected:
                raise AssertionError(f'{case.name}: port {i}, frame {index}: got {observed.hex()}, expected {expected.hex()}')
    print(f'PASS {labdir.name}/{case.name}: {n} in; ' + ', '.join(f'p{i}={len(got[i])}' for i in ports) + ' out; bytes match', flush=True)
    return got


def main(mode, lab, case_name):
    results = Path('/tmp/results'); results.mkdir()
    labs = sorted(p.parent for p in Path('/tmp/labs').glob('*/main.p4') if not lab or p.parent.name == lab)
    if not labs: raise ValueError(f'Unknown lab: {lab}')
    for directory in labs:
        out = results/directory.name; out.mkdir(); pipeline = out/'main.json'
        sp.run(['p4c-bm2-ss', '--std', 'p4-16', '--p4runtime-files', str(out/'main.p4info.txtpb'),
                '-o', str(pipeline), str(directory/'main.p4')], check=True)
        print(f'Compiled {directory.name}', flush=True)
        if mode == 'compile': continue
        cases = runpy.run_path(str(directory/'cases.py'))['CASES']
        selected = [c for c in cases if not case_name or c.name == case_name]
        live = directory/'live.py'; run_live = live.exists() and case_name in ('', 'live')
        if not selected and not run_live: raise ValueError(f'Unknown case: {directory.name}/{case_name}')
        for c in selected: run_case(pipeline, directory, c, out/c.name)
        if run_live:
            live_out = out/'live'; live_out.mkdir()
            sp.run([sys.executable, '-u', str(live), str(pipeline), str(live_out)], check=True, timeout=90)


if __name__ == '__main__':
    try: main(*sys.argv[1:])
    except (OSError, ValueError, RuntimeError, AssertionError, sp.SubprocessError) as exc:
        sys.exit(f'FAIL: {exc}')
