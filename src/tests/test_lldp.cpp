#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include <lynx/lynx>

using namespace lynx;
using namespace lynx::utils;
using namespace lynx::proto;

TEST_CASE("LLDP: EtherType identifies an LLDP frame") {
    unsigned char frame[] = {
        0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E,
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x88, 0xCC,
        0x02, 0x07
    };

    Raw raw(view(frame, sizeof(frame)));
    CHECK(Raw::ftype(raw) == frame_type::Eth);
    CHECK(LLDP_ETHERTYPE == 0x88CC);
}

TEST_CASE("LLDP: parse TLVs from wire bytes") {
    unsigned char bytes[] = {
        0x02, 0x07, 0x04, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x04, 0x06, 0x03, 0x47, 0x69, 0x30, 0x2F, 1,
        0x06, 0x02, 0x00, 120, 0x00, 0x00
    };

    LLDP lldp(view(bytes, sizeof(bytes)));

    CHECK(lldp.ok());
    CHECK(lldp.count() == 4);

    lldp_tlv chassis = lldp.find(LLDP_TLV_CHASSIS_ID);
    CHECK(chassis.ok());
    CHECK(chassis.type() == LLDP_TLV_CHASSIS_ID);
    CHECK(chassis.length() == 7);
    CHECK(chassis.subtype() == 0x04);

    lldp_tlv port = lldp.find(LLDP_TLV_PORT_ID);
    CHECK(port.ok());
    CHECK(port.type() == LLDP_TLV_PORT_ID);
    CHECK(port.length() == 6);
    CHECK(port.subtype() == 0x03);

    lldp_tlv ttl = lldp.find(LLDP_TLV_TTL);
    CHECK(ttl.ok());
    CHECK(ttl.type() == LLDP_TLV_TTL);
    CHECK(ttl.length() == 2);
    CHECK(ttl.u16() == 120);

    lldp_tlv end = lldp.find(LLDP_TLV_END_OF_LLDPDU);
    CHECK(end.ok());
    CHECK(end.type() == LLDP_TLV_END_OF_LLDPDU);
    CHECK(end.length() == 0);
}

TEST_CASE("LLDP: reject truncated and unterminated wire bytes") {
    unsigned char truncated[] = {
        0x02, 0x07, 0x04, 0x00, 0x11
    };
    LLDP short_lldp(view(truncated, sizeof(truncated)));
    CHECK_FALSE(short_lldp.ok());

    unsigned char unterminated[] = {
        0x06, 0x02, 0x00, 120
    };
    LLDP unterminated_lldp(view(unterminated, sizeof(unterminated)));
    CHECK_FALSE(unterminated_lldp.ok());
}

TEST_CASE("LLDP: malformed TLV length is rejected") {
    unsigned char bytes[] = {
        0x04, 0x05,
        0x03, 0x47, 0x69,
        0x00, 0x00
    };

    LLDP lldp(view(bytes, sizeof(bytes)));
    CHECK_FALSE(lldp.ok());
}
