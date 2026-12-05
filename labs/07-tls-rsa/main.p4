#include <core.p4>
#include <v1model.p4>

const bit<16> IPV4 = 0x0800;
const bit<8> TCP = 6;
const bit<8> SERVER_HELLO = 2;
error { BadLength, Fragment, LongSessionId, UnsupportedIPv4 }

header ethernet_t { bit<48> dst; bit<48> src; bit<16> kind; }
header ipv4_t {
    bit<4> version; bit<4> ihl; bit<8> tos; bit<16> length;
    bit<16> id; bit<3> flags; bit<13> fragment; bit<8> ttl;
    bit<8> protocol; bit<16> checksum; bit<32> src; bit<32> dst;
}
header tcp_t {
    bit<16> src; bit<16> dst; bit<32> seq; bit<32> ack;
    bit<4> offset; bit<12> flags; bit<16> window; bit<16> checksum; bit<16> urgent;
}
header tcp_options_t { varbit<320> data; }
header record_t { bit<8> content_type; bit<16> version; bit<16> length; }
header handshake_t { bit<8> msg_type; bit<24> length; }
header hello_t { bit<16> version; bit<256> server_random; bit<8> session_id_length; }
header session_id_t { varbit<256> data; }
header suite_t { bit<16> id; }
struct headers_t {
    ethernet_t eth;
    ipv4_t ip;
    tcp_t tcp;
    tcp_options_t tcp_options;
    record_t record;
    handshake_t handshake;
    hello_t hello;
    session_id_t session_id;
    suite_t suite;
}
struct metadata_t {}

parser ReadHeaders(packet_in pkt, out headers_t h, inout metadata_t meta,
                   inout standard_metadata_t sm) {
    bit<16> payload;
    state start {
        pkt.extract(h.eth);
        transition select(h.eth.kind) { IPV4: ipv4; default: accept; }
    }
    state ipv4 {
        pkt.extract(h.ip);
        verify(h.ip.version == 4 && h.ip.ihl == 5, error.UnsupportedIPv4);
        verify(h.ip.length >= 20 && sm.packet_length >= 14 + (bit<32>)h.ip.length, error.BadLength);
        verify(h.ip.fragment == 0 && h.ip.flags[0:0] == 0, error.Fragment);
        transition select(h.ip.protocol) { TCP: tcp; default: accept; }
    }
    state tcp {
        pkt.extract(h.tcp);
        verify(h.tcp.offset >= 5, error.BadLength);
        verify((bit<16>)h.tcp.offset * 4 <= h.ip.length - 20, error.BadLength);
        payload = h.ip.length - 20 - (bit<16>)h.tcp.offset * 4;
        transition select(h.tcp.offset) { 5: tls_guard; default: tcp_options; }
    }
    state tcp_options {
        pkt.extract(h.tcp_options, ((bit<32>)h.tcp.offset - 5) * 32);
        transition tls_guard;
    }
    state tls_guard {
        // Payloads under 16 bytes skip TLS: the lookahead must stay inside the segment.
        transition select(payload) { 0 &&& 0xfff0: accept; default: tls_record; }
    }
    state tls_record {
        // A handshake record (type 22) with TLS major version 3.
        transition select(pkt.lookahead<bit<16>>()) { 0x1603: tls_handshake; default: accept; }
    }
    state tls_handshake {
        pkt.extract(h.record);
        transition select(h.record.length) { 0 &&& 0xfffc: accept; default: tls_handshake_header; }
    }
    state tls_handshake_header {
        pkt.extract(h.handshake);
        transition select(h.handshake.msg_type) { SERVER_HELLO: server_hello; default: accept; }
    }
    state server_hello {
        // 5 record + 4 handshake + 2 version + 32 random + 1 length + 2 suite bytes.
        verify(payload >= 46 && h.record.length >= 41 && h.handshake.length >= 37, error.BadLength);
        pkt.extract(h.hello);
        verify(h.hello.session_id_length <= 32, error.LongSessionId);
        verify(payload >= 46 + (bit<16>)h.hello.session_id_length, error.BadLength);
        verify(h.record.length >= 41 + (bit<16>)h.hello.session_id_length, error.BadLength);
        verify(h.handshake.length >= 37 + (bit<24>)h.hello.session_id_length, error.BadLength);
        transition select(h.hello.session_id_length) { 0: read_suite; default: read_session_id; }
    }
    state read_session_id {
        pkt.extract(h.session_id, (bit<32>)h.hello.session_id_length * 8);
        transition read_suite;
    }
    state read_suite {
        pkt.extract(h.suite);
        transition accept;
    }
}

control Check(inout headers_t h, inout metadata_t meta) { apply {} }
control Classify(inout headers_t h, inout metadata_t meta, inout standard_metadata_t sm) {
    action audit(bit<9> port) { sm.egress_spec = port; }
    table key_exchange {
        key = { h.suite.id: exact; }
        actions = { audit; NoAction; }
        size = 64;
        const default_action = NoAction();
    }
    apply {
        if (sm.parser_error != error.NoError || !h.ip.isValid()) {
            mark_to_drop(sm);
        } else {
            sm.egress_spec = 1;
            if (h.suite.isValid()) { key_exchange.apply(); }
        }
    }
}
control ExitPipe(inout headers_t h, inout metadata_t meta, inout standard_metadata_t sm) { apply {} }
control Update(inout headers_t h, inout metadata_t meta) { apply {} }
control Emit(packet_out pkt, in headers_t h) {
    apply {
        pkt.emit(h.eth); pkt.emit(h.ip); pkt.emit(h.tcp); pkt.emit(h.tcp_options);
        pkt.emit(h.record); pkt.emit(h.handshake); pkt.emit(h.hello); pkt.emit(h.session_id);
        pkt.emit(h.suite);
    }
}
V1Switch(ReadHeaders(), Check(), Classify(), ExitPipe(), Update(), Emit()) main;
