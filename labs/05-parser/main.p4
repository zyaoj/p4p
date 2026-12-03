#include <core.p4>
#include <v1model.p4>

const bit<16> IPV4 = 0x0800;
const bit<16> SOURCE_ROUTE = 0x1234;
error { BadLength, BadVersion, UnsupportedOption, Fragment, UnknownEtherType }

header ethernet_t { bit<48> dst; bit<48> src; bit<16> kind; }
header hop_t { bit<1> bottom; bit<15> port; }
header ipv4_t {
    bit<4> version; bit<4> ihl; bit<8> tos; bit<16> length;
    bit<16> id; bit<3> flags; bit<13> fragment; bit<8> ttl;
    bit<8> protocol; bit<16> checksum; bit<32> src; bit<32> dst;
}
header ip_options_t { varbit<320> data; }
header tcp_t {
    bit<16> src; bit<16> dst; bit<32> seq; bit<32> ack;
    bit<4> offset; bit<12> flags; bit<16> window; bit<16> checksum; bit<16> urgent;
}
header octet_t { bit<8> value; }
header udp_t { bit<16> src; bit<16> dst; bit<16> length; bit<16> checksum; }
struct headers_t {
    ethernet_t eth;
    hop_t[4] hops;
    ipv4_t ip;
    ip_options_t ip_options;
    tcp_t tcp;
    octet_t[40] options;
    udp_t udp;
}
struct metadata_t {}

parser ReadHeaders(packet_in pkt, out headers_t h, inout metadata_t meta,
                   inout standard_metadata_t sm) {
    bit<16> l2_bytes;
    bit<16> ip_header_bytes;
    bit<8> left;
    bit<8> body_left;
    bit<8> kind;
    state start {
        pkt.extract(h.eth);
        l2_bytes = 14;
        transition select(h.eth.kind) { IPV4: ipv4; SOURCE_ROUTE: hop; default: unsupported_ether; }
    }
    state unsupported_ether {
        verify(false, error.UnknownEtherType);
        transition accept;
    }
    state hop {
        pkt.extract(h.hops.next);
        l2_bytes = l2_bytes + 2;
        transition select(h.hops.last.bottom) { 1: ipv4; default: hop; }
    }
    state ipv4 {
        pkt.extract(h.ip);
        verify(h.ip.version == 4, error.BadVersion);
        verify(h.ip.ihl >= 5, error.BadLength);
        ip_header_bytes = (bit<16>)h.ip.ihl * 4;
        verify(h.ip.length >= ip_header_bytes, error.BadLength);
        verify(sm.packet_length >= (bit<32>)l2_bytes + (bit<32>)h.ip.length, error.BadLength);
        verify(h.ip.fragment == 0 && h.ip.flags[0:0] == 0, error.Fragment);
        transition select(h.ip.ihl) { 5: transport; default: ip_options; }
    }
    state ip_options {
        pkt.extract(h.ip_options, ((bit<32>)h.ip.ihl - 5) * 32);
        transition transport;
    }
    state transport {
        transition select(h.ip.protocol) { 6: tcp; 17: udp; default: accept; }
    }
    state udp {
        pkt.extract(h.udp);
        verify(h.udp.length >= 8 && h.udp.length <= h.ip.length - ip_header_bytes, error.BadLength);
        transition accept;
    }
    state tcp {
        pkt.extract(h.tcp);
        verify(h.tcp.offset >= 5, error.BadLength);
        verify((bit<16>)h.tcp.offset * 4 <= h.ip.length - ip_header_bytes, error.BadLength);
        left = ((bit<8>)h.tcp.offset - 5) * 4;
        transition next_option;
    }
    state next_option {
        transition select(left) { 0: accept; default: read_kind; }
    }
    state read_kind {
        pkt.extract(h.options.next);
        kind = h.options.last.value;
        left = left - 1;
        transition select(kind) {
            0: padding; 1: next_option;
            2: length; 3: length; 5: length;
            default: unknown_option;
        }
    }
    state unknown_option {
        verify(false, error.UnsupportedOption);
        transition accept;
    }
    state length {
        verify(left >= 1, error.BadLength);
        pkt.extract(h.options.next);
        bit<8> n = h.options.last.value;
        left = left - 1;
        verify((kind == 2 && n == 4) || (kind == 3 && n == 3) ||
               (kind == 5 && (n == 10 || n == 18 || n == 26 || n == 34)), error.BadLength);
        body_left = n - 2;
        verify(body_left <= left, error.BadLength);
        transition body;
    }
    state body {
        pkt.extract(h.options.next);
        left = left - 1;
        body_left = body_left - 1;
        transition select(body_left) { 0: next_option; default: body; }
    }
    state padding {
        transition select(left) { 0: accept; default: padding_byte; }
    }
    state padding_byte {
        pkt.extract(h.options.next);
        left = left - 1;
        transition padding;
    }
}

control Check(inout headers_t h, inout metadata_t meta) { apply {} }
control SelectPort(inout headers_t h, inout metadata_t meta, inout standard_metadata_t sm) {
    apply {
        if (sm.parser_error != error.NoError || !h.ip.isValid()) {
            mark_to_drop(sm);
        } else if (h.hops[0].isValid()) {
            if (h.hops[0].port > 1) {
                mark_to_drop(sm);
            } else {
                sm.egress_spec = (bit<9>)h.hops[0].port;
                if (h.hops[0].bottom == 1) { h.eth.kind = IPV4; }
                h.hops.pop_front(1);
            }
        } else {
            sm.egress_spec = 1;
        }
    }
}
control ExitPipe(inout headers_t h, inout metadata_t meta, inout standard_metadata_t sm) { apply {} }
control Update(inout headers_t h, inout metadata_t meta) { apply {} }
control Emit(packet_out pkt, in headers_t h) {
    apply {
        pkt.emit(h.eth); pkt.emit(h.hops); pkt.emit(h.ip); pkt.emit(h.ip_options);
        pkt.emit(h.tcp); pkt.emit(h.options); pkt.emit(h.udp);
    }
}
V1Switch(ReadHeaders(), Check(), SelectPort(), ExitPipe(), Update(), Emit()) main;
