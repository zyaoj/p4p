#include <core.p4>
#include <v1model.p4>

header ethernet_t { bit<48> dst; bit<48> src; bit<16> kind; }
header ipv4_t {
    bit<4> version; bit<4> ihl; bit<8> dscp; bit<16> length;
    bit<16> id; bit<3> flags; bit<13> offset; bit<8> ttl;
    bit<8> proto; bit<16> sum; bit<32> src; bit<32> dst;
}
struct headers { ethernet_t eth; ipv4_t ip; }
struct metadata { bit<8> next_id; }
error { UnsupportedIPv4 }
parser Parse(packet_in pkt, out headers h, inout metadata m, inout standard_metadata_t sm) {
    state start { pkt.extract(h.eth); transition select(h.eth.kind) { 0x0800: ipv4; default: accept; } }
    state ipv4 { pkt.extract(h.ip); verify(h.ip.version == 4 && h.ip.ihl == 5, error.UnsupportedIPv4); transition accept; }
}
#define IP_WORDS { h.ip.version, h.ip.ihl, h.ip.dscp, h.ip.length, h.ip.id, h.ip.flags, h.ip.offset, h.ip.ttl, h.ip.proto, h.ip.src, h.ip.dst }
control Verify(inout headers h, inout metadata m) {
    apply { verify_checksum(h.ip.isValid(), IP_WORDS, h.ip.sum, HashAlgorithm.csum16); }
}
control RoutePipe(inout headers h, inout metadata m, inout standard_metadata_t sm) {
    action select_next(bit<8> id) { m.next_id = id; }
    action transmit(bit<9> port, bit<48> src, bit<48> dst) {
        h.ip.ttl = h.ip.ttl - 1; h.eth.src = src; h.eth.dst = dst; sm.egress_spec = port;
    }
    action drop() { mark_to_drop(sm); }
    table routes {
        key = { h.ip.dst: lpm; }
        actions = { select_next; NoAction; }
        const default_action = NoAction(); size = 32;
    }
    table neighbors {
        key = { m.next_id: exact; }
        actions = { transmit; drop; }
        const default_action = drop(); size = 32;
    }
    apply {
        if (sm.parser_error != error.NoError || sm.checksum_error == 1 || !h.ip.isValid() || h.ip.ttl <= 1) {
            drop();
        } else if (routes.apply().hit) {
            neighbors.apply();
        } else { drop(); }
    }
}
control OutPipe(inout headers h, inout metadata m, inout standard_metadata_t sm) { apply {} }
control Checksum(inout headers h, inout metadata m) {
    apply { update_checksum(h.ip.isValid(), IP_WORDS, h.ip.sum, HashAlgorithm.csum16); }
}
control Emit(packet_out pkt, in headers h) { apply { pkt.emit(h.eth); pkt.emit(h.ip); } }
V1Switch(Parse(), Verify(), RoutePipe(), OutPipe(), Checksum(), Emit()) main;
