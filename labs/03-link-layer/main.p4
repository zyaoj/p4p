#include <core.p4>
#include <v1model.p4>

typedef bit<9> port_t;
typedef bit<48> mac_t;

header ethernet_t { mac_t dst; mac_t src; bit<16> kind; }
header cpu_t { bit<7> pad; port_t ingress; }
struct headers_t { cpu_t cpu; ethernet_t eth; }
struct metadata_t { @field_list(1) port_t input_port; }
struct learned_t { mac_t source; port_t port; }

parser ReadEthernet(packet_in in_pkt, out headers_t h, inout metadata_t m,
              inout standard_metadata_t s) {
    state start { in_pkt.extract(h.eth); transition accept; }
}
control Verify(inout headers_t h, inout metadata_t m) { apply {} }

control Bridge(inout headers_t h, inout metadata_t m, inout standard_metadata_t s) {
    action notify_clone() {
        m.input_port = s.ingress_port;
        clone_preserving_field_list(CloneType.I2E, 11, 1);
    }
    action notify_digest() {
        digest<learned_t>(1, {h.eth.src, s.ingress_port});
    }
    table sources {
        key = { h.eth.src: exact; }
        actions = { notify_clone; notify_digest; NoAction; }
        size = 256;
        default_action = NoAction();
    }
    action send_to(port_t port) {
        if (port == s.ingress_port) { mark_to_drop(s); }
        else { s.egress_spec = port; }
    }
    action flood() { s.mcast_grp = (bit<16>)s.ingress_port + 1; }
    action discard() { mark_to_drop(s); }
    table destinations {
        key = { h.eth.dst: exact; }
        actions = { send_to; flood; discard; }
        size = 256;
        default_action = discard();
    }
    apply {
        if (!h.eth.isValid() || s.parser_error != error.NoError) { discard(); }
        else { sources.apply(); destinations.apply(); }
    }
}
control WriteCpuHeader(inout headers_t h, inout metadata_t m, inout standard_metadata_t s) {
    apply {
        // v1model instance type 1 is an ingress-to-egress clone. Only the
        // CPU port gets this two-byte prefix; ordinary Ethernet is unchanged.
        if (s.instance_type == 1) {
            h.cpu.setValid(); h.cpu.pad = 0; h.cpu.ingress = m.input_port;
        }
    }
}
control Checksum(inout headers_t h, inout metadata_t m) { apply {} }
control Deparse(packet_out out_pkt, in headers_t h) {
    apply { out_pkt.emit(h.cpu); out_pkt.emit(h.eth); }
}
V1Switch(ReadEthernet(), Verify(), Bridge(), WriteCpuHeader(), Checksum(), Deparse()) main;
