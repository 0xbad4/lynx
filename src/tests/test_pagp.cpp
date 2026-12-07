#define DOCTEST_CONFIG_IMPLEMENT_WITH_MAIN
#include "doctest.h"
#include <lynx/lynx>

using namespace lynx;
using namespace lynx::utils;
using namespace lynx::proto;

TEST_CASE("PAgP: SNAP Cisco PID identifies PAgP") {
    unsigned char bytes[] = {
        0x00, 0x00, 0x0C,
        0x01, 0x04
    };

    SNAP snap(view(bytes, sizeof(bytes)));

    CHECK(snap.ok());
    CHECK(snap.oui() == SNAP_OUI_CISCO);
    CHECK(snap.pid() == SNAP_PID_PAGP);
    CHECK(snap.is_pagp());
}

TEST_CASE("PAgP: parse fixed header and TLVs from wire bytes") {
    unsigned char bytes[] = {
        0x01, 0x03, 0x00, 0x00,
        0x00, 0x01, 0x00, 0x08,
        0x00, 0x11, 0x22, 0x33,
        0x00, 0x05, 0x00, 0x07,
        0x53, 0x57, 0x31
    };

    PAgP pagp(view(bytes, sizeof(bytes)));

    CHECK(pagp.ok());
    CHECK(pagp.check());
    CHECK(pagp.hsize() == PAGP_HDR_LEN);
    CHECK(pagp.version() == PAGP_VERSION_1);
    CHECK(pagp.action() == 0x03);
    CHECK(pagp.flags() == 0x00);
    CHECK(pagp.reserved() == 0x00);
    CHECK(pagp.tlv_count() == 2);

    pagp_tlv device = pagp.tlv(PAGP_TLV_DEVICE_ID);
    CHECK(device.ok());
    CHECK(device.type() == PAGP_TLV_DEVICE_ID);
    CHECK(device.length() == 8);
    CHECK(device.u32() == 0x00112233);

    pagp_tlv partner = pagp.tlv(PAGP_TLV_PARTNER_DEVICE_ID);
    CHECK(partner.ok());
    CHECK(partner.type() == PAGP_TLV_PARTNER_DEVICE_ID);
    CHECK(partner.value() == view((uint8_t[]) {0x53, 0x57, 0x31}, 3));
}

TEST_CASE("PAgP: reject truncated and invalid-version wire bytes") {
    unsigned char short_bytes[] = {
        0x01, 0x03, 0x00
    };
    PAgP short_pagp(view(short_bytes, sizeof(short_bytes)));
    CHECK_FALSE(short_pagp.ok());

    unsigned char wrong[] = {
        0x02, 0x03, 0x00, 0x00
    };
    PAgP wrong_pagp(view(wrong, sizeof(wrong)));
    CHECK_FALSE(wrong_pagp.ok());
    CHECK_FALSE(wrong_pagp.check());
}
