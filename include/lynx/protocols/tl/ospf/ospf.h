// RFC-2328
#pragma once

#include "lynx/protocols/tl/segment.h"
#include "lynx/core/utils.h"

#include "lynx/protocols/tl/ospf/hello.h"
#include "lynx/protocols/tl/ospf/dbd.h"
#include "lynx/protocols/tl/ospf/lsr.h"
#include "lynx/protocols/tl/ospf/lsa.h"
#include "lynx/protocols/tl/ospf/lsu.h"
#include "lynx/protocols/tl/ospf/lsack.h"

namespace lynx::proto {
    /** @brief IPv4 protocol number used by OSPF packets. */
    icu8 OSPF_IP_PROTO = 89;

    /** @brief Fixed length of an OSPFv2 header in bytes. */
    icu32 OSPF_HDR_LEN = 24;

    icu8 OSPF_HELLO = 1;
    icu8 OSPF_DB_DESC = 2;
    icu8 OSPF_LS_REQ = 3;
    icu8 OSPF_LS_UPDATE = 4;
    icu8 OSPF_LS_ACK = 5;

    icu16 OSPF_AUTH_NONE = 0;
    icu16 OSPF_AUTH_SIMPLE = 1;
    icu16 OSPF_AUTH_CRYPTO = 2;

    /** @brief OSPFv2 packet header. */
    class OSPF : public Segment {
        public:
            OSPF(const view& v) noexcept {
                dissect(v);
            }

            OSPF() noexcept {
                INIT_HDR

                if (!ok()) {
                    return;
                }

                version(2);
                packet_type(OSPF_HELLO);
                packet_length(OSPF_HDR_LEN);
                router_id(mn_ipv4());
                area_id(mn_ipv4());
                checksum(0);
                auth_type(OSPF_AUTH_NONE);
                auth0(0);
                auth1(0);
            }

            OSPF(uint8_t packet_type_, const mn_ipv4& router_id_,
                 const mn_ipv4& area_id_, uint16_t auth_type_ = OSPF_AUTH_NONE) noexcept {
                INIT_HDR

                if (!ok()) {
                    return;
                }

                version(2);
                packet_type(packet_type_);
                packet_length(OSPF_HDR_LEN);
                router_id(router_id_);
                area_id(area_id_);
                checksum(0);
                auth_type(auth_type_);
                auth0(0);
                auth1(0);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override {
                return OSPF_HDR_LEN;
            }

            [[nodiscard]] uint8_t proto() const noexcept override {
                return OSPF_IP_PROTO;
            }

            void version(uint8_t v) noexcept {
                m_origin_view[0] = v;
            }

            [[nodiscard]] uint8_t version() noexcept {
                return m_origin_view[0];
            }

            void packet_type(uint8_t t) noexcept {
                m_origin_view[1] = t;
            }

            [[nodiscard]] uint8_t packet_type() noexcept {
                return m_origin_view[1];
            }

            void packet_length(uint16_t len) noexcept {
                uint16_t net_len = utils::mem::bswap<uint16_t>(len);
                utils::mem::copy(m_origin_view.begin() + 2, &net_len, 2);
            }

            [[nodiscard]] uint16_t packet_length() noexcept {
                uint16_t len = 0;
                utils::mem::copy(&len, m_origin_view.begin() + 2, 2);
                return utils::mem::bswap<uint16_t>(len);
            }

            void router_id(const mn_ipv4& id) noexcept {
                utils::mem::copy(m_origin_view.begin() + 4, id.data(), 4);
            }

            [[nodiscard]] mn_ipv4 router_id() noexcept {
                return mn_ipv4(m_origin_view.slice(4, 8).data());
            }

            void area_id(const mn_ipv4& id) noexcept {
                utils::mem::copy(m_origin_view.begin() + 8, id.data(), 4);
            }

            [[nodiscard]] mn_ipv4 area_id() noexcept {
                return mn_ipv4(m_origin_view.slice(8, 12).data());
            }

            void checksum(uint16_t cs) noexcept {
                uint16_t net_cs = utils::mem::bswap<uint16_t>(cs);
                utils::mem::copy(m_origin_view.begin() + 12, &net_cs, 2);
            }

            [[nodiscard]] uint16_t checksum() noexcept {
                uint16_t cs = 0;
                utils::mem::copy(&cs, m_origin_view.begin() + 12, 2);
                return utils::mem::bswap<uint16_t>(cs);
            }

            void auth_type(uint16_t type) noexcept {
                uint16_t net_type = utils::mem::bswap<uint16_t>(type);
                utils::mem::copy(m_origin_view.begin() + 14, &net_type, 2);
            }

            [[nodiscard]] uint16_t auth_type() noexcept {
                uint16_t type = 0;
                utils::mem::copy(&type, m_origin_view.begin() + 14, 2);
                return utils::mem::bswap<uint16_t>(type);
            }

            void auth0(uint32_t value) noexcept {
                uint32_t net_value = utils::mem::bswap<uint32_t>(value);
                utils::mem::copy(m_origin_view.begin() + 16, &net_value, 4);
            }

            [[nodiscard]] uint32_t auth0() noexcept {
                uint32_t value = 0;
                utils::mem::copy(&value, m_origin_view.begin() + 16, 4);
                return utils::mem::bswap<uint32_t>(value);
            }

            void auth1(uint32_t value) noexcept {
                uint32_t net_value = utils::mem::bswap<uint32_t>(value);
                utils::mem::copy(m_origin_view.begin() + 20, &net_value, 4);
            }

            [[nodiscard]] uint32_t auth1() noexcept {
                uint32_t value = 0;
                utils::mem::copy(&value, m_origin_view.begin() + 20, 4);
                return utils::mem::bswap<uint32_t>(value);
            }

            void auth(view bytes) noexcept {
                if (bytes.valid() && bytes.size() >= 8) {
                    utils::mem::copy(m_origin_view.begin() + 16, bytes.data(), 8);
                }
            }

            [[nodiscard]] view auth() noexcept {
                return m_origin_view.slice(16, 24);
            }

            [[nodiscard]] bool check() noexcept override {
                if (m_origin_view.size() < OSPF_HDR_LEN) {
                    return false;
                }
                if (m_origin_view[0] != 2) {
                    return false;
                }

                uint16_t len = packet_length();
                if (len < OSPF_HDR_LEN) {
                    return false;
                }
                return m_origin_view.size() >= len;
            }

        protected:
            void patch(Buffer& buffer, uint32_t hoff) const noexcept override {
                if (buffer.len() < hoff + OSPF_HDR_LEN) {
                    return;
                }

                uint32_t total = buffer.len() - hoff;
                uint8_t* start = buffer.begin() + hoff;

                uint16_t net_len = utils::mem::bswap<uint16_t>(static_cast<uint16_t>(total));
                buffer.patch(hoff + 2, reinterpret_cast<const uint8_t*>(&net_len), 2);
                utils::mem::zero(start + 12, 2);

                uint32_t sum = 0;
                auto add_words = [&](uint32_t off, uint32_t len) {
                    uint32_t pos = off;
                    while (len >= 2) {
                        sum += static_cast<uint16_t>((start[pos] << 8) | start[pos + 1]);
                        pos += 2;
                        len -= 2;
                    }
                    if (len) {
                        sum += static_cast<uint16_t>(start[pos] << 8);
                    }
                };

                add_words(0, 12);
                add_words(14, 2);
                if (total > OSPF_HDR_LEN) {
                    add_words(OSPF_HDR_LEN, total - OSPF_HDR_LEN);
                }

                while (sum >> 16) {
                    sum = (sum & 0xffffu) + (sum >> 16);
                }

                uint16_t net_sum = utils::mem::bswap<uint16_t>(static_cast<uint16_t>(~sum));
                buffer.patch(hoff + 12, reinterpret_cast<const uint8_t*>(&net_sum), 2);
            }
    };

    namespace ospf {
        using Packet = OSPF;
    }
}
