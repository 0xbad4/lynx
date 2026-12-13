#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include <lynx/lynx>

using namespace lynx;
using namespace lynx::proto;

TEST_CASE("OSPF: parse the common packet header") {
    uint8_t bytes[] = {
        0x02, 0x01, 0x00, 0x44,
        0xc0, 0x00, 0x02, 0x01,
        0x0a, 0x00, 0x00, 0x00,
        0x12, 0x34, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };

    OSPF ospf(view(bytes, sizeof(bytes)));

    CHECK(ospf.version() == 0x02);
    CHECK(ospf.packet_type() == OSPF_HELLO);
    CHECK(ospf.packet_length() == 0x0044);
    CHECK(ospf.router_id() == mn_ipv4(bytes + 0x04));
    CHECK(ospf.area_id() == mn_ipv4(bytes + 0x08));
    CHECK(ospf.checksum() == 0x1234);
    CHECK(ospf.auth_type() == OSPF_AUTH_NONE);
}

TEST_CASE("OSPF Hello: parse fixed fields and neighbors") {
    uint8_t bytes[] = {
        0xff, 0xff, 0xff, 0x00,
        0x00, 0x0a, 0x02, 0x01,
        0x00, 0x00, 0x00, 0x28,
        0xc0, 0x00, 0x02, 0xfe,
        0xc0, 0x00, 0x02, 0xfd,
        0xc0, 0x00, 0x02, 0x02,
        0xc0, 0x00, 0x02, 0x03
    };

    ospf::Hello hello(view(bytes, sizeof(bytes)));

    CHECK(hello.ok());
    CHECK(hello.hsize() == 0x14);
    CHECK(hello.network_mask() == mn_ipv4(bytes));
    CHECK(hello.hello_interval() == 0x000a);
    CHECK(hello.options() == 0x02);
    CHECK(hello.router_priority() == 0x01);
    CHECK(hello.router_dead_interval() == 0x00000028);
    CHECK(hello.designated_router() == mn_ipv4(bytes + 0x0c));
    CHECK(hello.backup_designated_router() == mn_ipv4(bytes + 0x10));
    CHECK(hello.neighbor_count() == 0x02);
    CHECK(hello.neighbor(0) == mn_ipv4(bytes + 0x14));
    CHECK(hello.neighbor(1) == mn_ipv4(bytes + 0x18));
}

TEST_CASE("OSPF Database Description: parse flags and sequence") {
    uint8_t bytes[] = {
        0x05, 0xdc,
        0x02, 0x07,
        0x80, 0x00, 0x00, 0x01
    };

    ospf::DBD dbd(view(bytes, sizeof(bytes)));

    CHECK(dbd.ok());
    CHECK(dbd.interface_mtu() == 0x05dc);
    CHECK(dbd.options() == 0x02);
    CHECK(dbd.flags() == 0x07);
    CHECK(dbd.dd_sequence() == 0x80000001);
    CHECK(dbd.init());
    CHECK(dbd.more());
    CHECK(dbd.master());
}

TEST_CASE("OSPF Link State Request: parse request entries") {
    uint8_t bytes[] = {
        0x00, 0x00, 0x00, 0x01,
        0xc0, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x01,

        0x00, 0x00, 0x00, 0x05,
        0xc0, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x02
    };

    ospf::LSR lsr(view(bytes, sizeof(bytes)));

    CHECK(lsr.ok());
    CHECK(lsr.request_count() == 0x02);

    view first = lsr.request(0);
    ospf::LSRRequest request1(first);
    CHECK(request1.ok());
    CHECK(request1.ls_type() == 0x00000001);
    CHECK(request1.link_state_id() == mn_ipv4(bytes + 0x04));
    CHECK(request1.advertising_router() == mn_ipv4(bytes + 0x08));

    view second = lsr.request(1);
    ospf::LSRRequest request2(second);
    CHECK(request2.ok());
    CHECK(request2.ls_type() == 0x00000005);
    CHECK(request2.link_state_id() == mn_ipv4(bytes + 0x10));
    CHECK(request2.advertising_router() == mn_ipv4(bytes + 0x14));
}

TEST_CASE("OSPF Link State Advertisement: parse LSA header") {
    uint8_t bytes[] = {
        0x00, 0x3c,
        0x02, 0x01,
        0xc0, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x01,
        0x80, 0x00, 0x00, 0x11,
        0x12, 0x34,
        0x00, 0x14
    };

    ospf::LSA lsa(view(bytes, sizeof(bytes)));

    CHECK(lsa.ok());
    CHECK(lsa.hsize() == 0x14);
    CHECK(lsa.ls_age() == 0x003c);
    CHECK(lsa.options() == 0x02);
    CHECK(lsa.ls_type() == ospf::OSPF_LSA_ROUTER);
    CHECK(lsa.link_state_id() == mn_ipv4(bytes + 0x04));
    CHECK(lsa.advertising_router() == mn_ipv4(bytes + 0x08));
    CHECK(lsa.ls_sequence() == 0x80000011);
    CHECK(lsa.checksum() == 0x1234);
    CHECK(lsa.length() == 0x0014);
}

TEST_CASE("OSPF Link State Update: parse LSU count and LSA header") {
    uint8_t bytes[] = {
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x3c, 0x02, 0x01,
        0xc0, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x01,
        0x80, 0x00, 0x00, 0x11,
        0x12, 0x34, 0x00, 0x14
    };

    ospf::LSU lsu(view(bytes, sizeof(bytes)));

    CHECK(lsu.ok());
    CHECK(lsu.lsa_count() == 0x00000001);
    CHECK(lsu.payload_lsas().size() == 0x14);

    view lsa_bytes = lsu.payload_lsas().first(0x14);
    ospf::LSA lsa(lsa_bytes);
    CHECK(lsa.ok());
    CHECK(lsa.ls_type() == ospf::OSPF_LSA_ROUTER);
    CHECK(lsa.length() == 0x0014);
}

TEST_CASE("OSPF Link State Acknowledgment: parse LSA acknowledgments") {
    uint8_t bytes[] = {
        0x00, 0x3c, 0x02, 0x01,
        0xc0, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x01,
        0x80, 0x00, 0x00, 0x11,
        0x12, 0x34, 0x00, 0x14,

        0x00, 0x3d, 0x02, 0x05,
        0xc0, 0x00, 0x02, 0x00,
        0xc0, 0x00, 0x02, 0x02,
        0x80, 0x00, 0x00, 0x12,
        0x56, 0x78, 0x00, 0x14
    };

    ospf::LSACK lsack(view(bytes, sizeof(bytes)));

    CHECK(lsack.ok());
    CHECK(lsack.acknowledgement_count() == 0x02);

    view first = lsack.acknowledgement(0);
    ospf::LSA lsa1(first);
    CHECK(lsa1.ok());
    CHECK(lsa1.ls_type() == ospf::OSPF_LSA_ROUTER);
    CHECK(lsa1.checksum() == 0x1234);

    view second = lsack.acknowledgement(1);
    ospf::LSA lsa2(second);
    CHECK(lsa2.ok());
    CHECK(lsa2.ls_type() == ospf::OSPF_LSA_EXTERNAL);
    CHECK(lsa2.checksum() == 0x5678);
}

TEST_CASE("OSPF: reject malformed short packet bytes") {
    uint8_t short_header[] = {0x02, 0x01, 0x00, 0x18};
    OSPF ospf(view(short_header, sizeof(short_header)));
    CHECK_FALSE(ospf.ok());

    uint8_t wrong_version[] = {
        0x03, 0x01, 0x00, 0x18,
        0xc0, 0x00, 0x02, 0x01,
        0x0a, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00
    };
    OSPF bad(view(wrong_version, sizeof(wrong_version)));
    CHECK_FALSE(bad.ok());
}
