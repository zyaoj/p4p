#include <core.p4>
#include <v1model.p4>

header ethernet_t {
    bit<48> dst;
    bit<48> src;
    bit<16> ether_type;
}
struct headers_t { ethernet_t ethernet; }
struct metadata_t {}

parser ReadEthernet(packet_in pkt, out headers_t hdr, inout metadata_t meta,
              inout standard_metadata_t sm) {
    state start {
        pkt.extract(hdr.ethernet);
        transition accept;
    }
}

control Verify(inout headers_t hdr, inout metadata_t meta) { apply {} }

control PortPolicy(inout headers_t hdr, inout metadata_t meta, inout standard_metadata_t sm) {
    action discard() {
        mark_to_drop(sm);
    }
    action reflect() {
        bit<48> sender = hdr.ethernet.src;
        hdr.ethernet.src = hdr.ethernet.dst;
        hdr.ethernet.dst = sender;
        sm.egress_spec = sm.ingress_port;
    }
    action fixed_pair() {
        sm.egress_spec = (sm.ingress_port == 0) ? 9w1 : 9w0;
    }
    action repeat_to(bit<9> port) {
        sm.egress_spec = port;
    }
    table port_rule {
        key = { sm.ingress_port: exact; }
        actions = { reflect; fixed_pair; repeat_to; discard; }
        size = 2;
        const default_action = discard();
    }
    apply {
        if (hdr.ethernet.isValid() && sm.parser_error == error.NoError) {
            port_rule.apply();
        } else {
            discard();
        }
    }
}

control EgressPipe(inout headers_t hdr, inout metadata_t meta,
               inout standard_metadata_t sm) { apply {} }
control Compute(inout headers_t hdr, inout metadata_t meta) { apply {} }
control EmitEthernet(packet_out pkt, in headers_t hdr) {
    apply { pkt.emit(hdr.ethernet); }
}

V1Switch(ReadEthernet(), Verify(), PortPolicy(), EgressPipe(), Compute(), EmitEthernet()) main;
