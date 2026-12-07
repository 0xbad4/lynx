#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include <lynx/lynx>

using namespace lynx;
using namespace lynx::utils;
using namespace lynx::proto;


TEST_CASE("CDP: SNAP Cisco PID identifies a CDP frame") {
    unsigned char bytes[] = {
        0x00, 0x00, 0x0C,
        0x20, 0x00,
        0x02, 0x3C, 0xAB, 0xCD
    };

    SNAP snap(view(bytes, 5));

    CHECK(snap.ok());
    CHECK(snap.oui() == SNAP_OUI_CISCO);
    CHECK(snap.pid() == SNAP_PID_CDP);
    CHECK(snap.is_cdp());
}

TEST_CASE("CDP: parse fixed header and TLVs from wire bytes") {
    unsigned char bytes[] = {
        0x02, 0x3C, 0xAB, 0xCD,
        0x00, 0x01, 0x00, 0x07, 0x53, 0x57, 0x31,
        0x00, 0x03, 0x00, 0x09, 0x47, 0x69, 0x30, 0x2F, 0x31,
        0x00, 0x04, 0x00, 0x08, 0x00, 0x00, 0x00, 0x29,
        0x00, 0x06, 0x00, 0x09, 0x43, 0x69, 0x73, 0x63, 0x6F,
        0x00, 0x0A, 0x00, 0x06, 0x00, 0x0A
    };

    CDP cdp(view(bytes, sizeof(bytes)));

    CHECK(cdp.ok());
    CHECK(cdp.check());
    CHECK(cdp.hsize() == CDP_HDR_LEN);
    CHECK(cdp.version() == 0x02);
    CHECK(cdp.ttl() == 0x3C);
    CHECK(cdp.checksum() == 0xABCD);
    CHECK(cdp.tlv_count() == 5);

    cdp_tlv device = cdp.tlv(CDP_TLV_DEVICE_ID);
    CHECK(device.ok());
    CHECK(device.type() == CDP_TLV_DEVICE_ID);
    CHECK(device.length() == 7);
    CHECK(device.value() == view((uint8_t[]){0x53, 0x57, 0x31}, 3));

    cdp_tlv port = cdp.tlv(CDP_TLV_PORT_ID);
    CHECK(port.ok());
    CHECK(port.type() == CDP_TLV_PORT_ID);
    CHECK(port.length() == 9);
    CHECK(port.value() == view((uint8_t[]){0x47, 0x69, 0x30, 0x2F, 0x31}, 5));

    cdp_tlv capabilities = cdp.tlv(CDP_TLV_CAPABILITIES);
    CHECK(capabilities.ok());
    CHECK(capabilities.u32() == 0x00000029);

    cdp_tlv platform = cdp.tlv(CDP_TLV_PLATFORM);
    CHECK(platform.ok());
    CHECK(platform.value() == view((uint8_t[]){0x43, 0x69, 0x73, 0x63, 0x6F}, 5));

    cdp_tlv vlan = cdp.tlv(CDP_TLV_NATIVE_VLAN);
    CHECK(vlan.ok());
    CHECK(vlan.u16() == 10);
}

TEST_CASE("CDP: reject truncated header and malformed TLV") {
    unsigned char short_bytes[] = {
        0x02, 0x3C, 0xAB
    };
    CDP short_cdp(view(short_bytes, sizeof(short_bytes)));
    CHECK_FALSE(short_cdp.ok());

    unsigned char malformed[] = {
        0x02, 0x3C, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x14, 0x53, 0x57
    };
    CDP cdp(view(malformed, sizeof(malformed)));
    CHECK(cdp.ok());
    CHECK(cdp.tlv_count() == 0);
    CHECK_FALSE(cdp.tlv(CDP_TLV_DEVICE_ID).ok());
}

TEST_CASE("CDP: craft fixed header") {
    CDP cdp(0x02, 0x3C);

    CHECK(cdp.ok());
    CHECK(cdp.hsize() == CDP_HDR_LEN);
    CHECK(cdp.version() == 0x02);
    CHECK(cdp.ttl() == 0x3C);
    CHECK(cdp.checksum() == 0);

    cdp.checksum(0xABCD);
    CHECK(cdp.checksum() == 0xABCD);
}
