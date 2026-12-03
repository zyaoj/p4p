#include <core.p4>
#include <v1model.p4>

header Ethernet {
    bit<48> dst;
    bit<48> src;
    bit<16> kind;
}

header IPv4 {
    bit<4>  version;
    bit<4>  words;
    bit<8>  traffic_class;
    bit<16> length;
    bit<16> id;
    bit<16> flags_offset;
    bit<8>  ttl;
    bit<8>  protocol;
    bit<16> checksum;
    bit<32> src;
    bit<32> dst;
}

struct Headers { Ethernet eth; IPv4 ip; }
struct Metadata { }

parser Parse(packet_in p, out Headers h, inout Metadata m,
             inout standard_metadata_t sm) {
    state start {
        p.extract(h.eth);
        transition select(h.eth.kind) { 0x0800: ipv4; default: accept; }
    }
    state ipv4 {
        p.extract(h.ip);
        transition accept;
    }
}

control Verify(inout Headers h, inout Metadata m) { apply { } }

control Route(inout Headers h, inout Metadata m, inout standard_metadata_t sm) {
    action discard() { mark_to_drop(sm); }
    action via(bit<9> port, bit<48> next_mac) {
        h.eth.src = h.eth.dst;
        h.eth.dst = next_mac;
        h.ip.ttl = h.ip.ttl - 1;
        sm.egress_spec = port;
    }
    table prefixes {
        key = { h.ip.dst: lpm; }
        actions = { via; discard; }
        size = 64;
        const default_action = discard();
    }
    apply {
        if (sm.parser_error == error.NoError && h.ip.isValid() &&
            h.ip.version == 4 && h.ip.words == 5 && h.ip.ttl > 1) {
            prefixes.apply();
        } else {
            discard();
        }
    }
}

control PodEgress(inout Headers h, inout Metadata m, inout standard_metadata_t sm) {
    apply { }
}

control Checksum(inout Headers h, inout Metadata m) {
    apply {
        update_checksum(h.ip.isValid(), {
            h.ip.version, h.ip.words, h.ip.traffic_class, h.ip.length,
            h.ip.id, h.ip.flags_offset, h.ip.ttl, h.ip.protocol, h.ip.src, h.ip.dst
        }, h.ip.checksum, HashAlgorithm.csum16);
    }
}

control Emit(packet_out p, in Headers h) {
    apply { p.emit(h.eth); p.emit(h.ip); }
}

V1Switch(Parse(), Verify(), Route(), PodEgress(), Checksum(), Emit()) main;
