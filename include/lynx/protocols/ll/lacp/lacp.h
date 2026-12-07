// IEEE 802.1AX / 802.3ad Link Aggregation Control Protocol
#pragma once

#include "lynx/core/base/proto.h"
#include "lynx/core/utils.h"

namespace lynx::proto
{
    icu16 SLOW_PROTOCOLS_ETHERTYPE = 0x8809;

    icu8  SLOW_SUBTYPE_LACP      = 0x01;
    icu8  SLOW_SUBTYPE_MARKER    = 0x02;
    icu8  SLOW_SUBTYPE_OAM       = 0x03;

    icu8  LACP_SUBTYPE           = SLOW_SUBTYPE_LACP;
    icu8  LACP_VERSION_1         = 0x01;

    icu8  LACP_ACTOR_INFO_TLV    = 0x01;
    icu8  LACP_PARTNER_INFO_TLV  = 0x02;
    icu8  LACP_COLLECTOR_INFO_TLV = 0x03;
    icu8  LACP_TERMINATOR_TLV    = 0x00;

    icu16 LACP_ACTOR_LENGTH      = 20;
    icu16 LACP_PARTNER_LENGTH    = 20;
    icu16 LACP_COLLECTOR_LENGTH  = 16;
    icu16 LACP_TERMINATOR_LENGTH = 0;

    icu32 LACP_HDR_LEN           = 124;

    icu8  LACP_STATE_ACTIVITY          = 0x01;
    icu8  LACP_STATE_TIMEOUT           = 0x02;
    icu8  LACP_STATE_AGGREGATION       = 0x04;
    icu8  LACP_STATE_SYNCHRONIZATION   = 0x08;
    icu8  LACP_STATE_COLLECTING        = 0x10;
    icu8  LACP_STATE_DISTRIBUTING      = 0x20;
    icu8  LACP_STATE_DEFAULTED         = 0x40;
    icu8  LACP_STATE_EXPIRED           = 0x80;

    /** @brief IEEE 802.1AX Link Aggregation Control Protocol Data Unit. */
    class LACP : public ProtocolBaseObject {
        public:
            LACP(view v = {}) noexcept { dissect(v); }

            LACP(uint16_t actor_priority_, const mn_mac& actor_system_,
                 uint16_t actor_key_, uint16_t actor_port_priority_,
                 uint16_t actor_port_, uint8_t actor_state_,
                 uint16_t partner_priority_, const mn_mac& partner_system_,
                 uint16_t partner_key_, uint16_t partner_port_priority_,
                 uint16_t partner_port_, uint8_t partner_state_,
                 uint16_t collector_max_delay_) noexcept {
                dissect(hsize());
                if (!ok()) return;

                subtype(LACP_SUBTYPE);
                version(LACP_VERSION_1);

                actor_tlv_type(LACP_ACTOR_INFO_TLV);
                actor_tlv_length(LACP_ACTOR_LENGTH);
                actor_priority(actor_priority_);
                actor_system(actor_system_);
                actor_key(actor_key_);
                actor_port_priority(actor_port_priority_);
                actor_port(actor_port_);
                actor_state(actor_state_);

                partner_tlv_type(LACP_PARTNER_INFO_TLV);
                partner_tlv_length(LACP_PARTNER_LENGTH);
                partner_priority(partner_priority_);
                partner_system(partner_system_);
                partner_key(partner_key_);
                partner_port_priority(partner_port_priority_);
                partner_port(partner_port_);
                partner_state(partner_state_);

                collector_tlv_type(LACP_COLLECTOR_INFO_TLV);
                collector_tlv_length(LACP_COLLECTOR_LENGTH);
                collector_max_delay(collector_max_delay_);

                terminator_tlv_type(LACP_TERMINATOR_TLV);
                terminator_tlv_length(LACP_TERMINATOR_LENGTH);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override { return LACP_HDR_LEN; }

            [[nodiscard]] uint8_t subtype() const noexcept { return m_origin_view[0]; }
            void subtype(uint8_t v) noexcept { m_origin_view[0] = v; }
            [[nodiscard]] uint8_t version() const noexcept { return m_origin_view[1]; }
            void version(uint8_t v) noexcept { m_origin_view[1] = v; }

            [[nodiscard]] uint8_t actor_tlv_type() const noexcept { return m_origin_view[2]; }
            void actor_tlv_type(uint8_t v) noexcept { m_origin_view[2] = v; }
            [[nodiscard]] uint16_t actor_tlv_length() const noexcept { return get_u16(3); }
            void actor_tlv_length(uint16_t v) noexcept { put_u16(3, v); }
            [[nodiscard]] uint16_t actor_priority() const noexcept { return get_u16(5); }
            void actor_priority(uint16_t v) noexcept { put_u16(5, v); }
            [[nodiscard]] mn_mac actor_system() const noexcept { return mn_mac(m_origin_view.begin() + 7); }
            void actor_system(const mn_mac& v) noexcept { utils::mem::copy(m_origin_view.begin() + 7, v.data(), 6); }
            [[nodiscard]] uint16_t actor_key() const noexcept { return get_u16(13); }
            void actor_key(uint16_t v) noexcept { put_u16(13, v); }
            [[nodiscard]] uint16_t actor_port_priority() const noexcept { return get_u16(15); }
            void actor_port_priority(uint16_t v) noexcept { put_u16(15, v); }
            [[nodiscard]] uint16_t actor_port() const noexcept { return get_u16(17); }
            void actor_port(uint16_t v) noexcept { put_u16(17, v); }
            [[nodiscard]] uint8_t actor_state() const noexcept { return m_origin_view[19]; }
            void actor_state(uint8_t v) noexcept { m_origin_view[19] = v; }

            [[nodiscard]] uint8_t partner_tlv_type() const noexcept { return m_origin_view[22]; }
            void partner_tlv_type(uint8_t v) noexcept { m_origin_view[22] = v; }
            [[nodiscard]] uint16_t partner_tlv_length() const noexcept { return get_u16(23); }
            void partner_tlv_length(uint16_t v) noexcept { put_u16(23, v); }
            [[nodiscard]] uint16_t partner_priority() const noexcept { return get_u16(25); }
            void partner_priority(uint16_t v) noexcept { put_u16(25, v); }
            [[nodiscard]] mn_mac partner_system() const noexcept { return mn_mac(m_origin_view.begin() + 27); }
            void partner_system(const mn_mac& v) noexcept { utils::mem::copy(m_origin_view.begin() + 27, v.data(), 6); }
            [[nodiscard]] uint16_t partner_key() const noexcept { return get_u16(33); }
            void partner_key(uint16_t v) noexcept { put_u16(33, v); }
            [[nodiscard]] uint16_t partner_port_priority() const noexcept { return get_u16(35); }
            void partner_port_priority(uint16_t v) noexcept { put_u16(35, v); }
            [[nodiscard]] uint16_t partner_port() const noexcept { return get_u16(37); }
            void partner_port(uint16_t v) noexcept { put_u16(37, v); }
            [[nodiscard]] uint8_t partner_state() const noexcept { return m_origin_view[39]; }
            void partner_state(uint8_t v) noexcept { m_origin_view[39] = v; }

            [[nodiscard]] uint8_t collector_tlv_type() const noexcept { return m_origin_view[42]; }
            void collector_tlv_type(uint8_t v) noexcept { m_origin_view[42] = v; }
            [[nodiscard]] uint16_t collector_tlv_length() const noexcept { return get_u16(43); }
            void collector_tlv_length(uint16_t v) noexcept { put_u16(43, v); }
            [[nodiscard]] uint16_t collector_max_delay() const noexcept { return get_u16(45); }
            void collector_max_delay(uint16_t v) noexcept { put_u16(45, v); }

            [[nodiscard]] uint8_t terminator_tlv_type() const noexcept { return m_origin_view[60]; }
            void terminator_tlv_type(uint8_t v) noexcept { m_origin_view[60] = v; }
            [[nodiscard]] uint16_t terminator_tlv_length() const noexcept { return get_u16(61); }
            void terminator_tlv_length(uint16_t v) noexcept { put_u16(61, v); }

            [[nodiscard]] bool state_actor(uint8_t bit) const noexcept { return (actor_state() & bit) != 0; }
            [[nodiscard]] bool state_partner(uint8_t bit) const noexcept { return (partner_state() & bit) != 0; }

        protected:
            [[nodiscard]] uint16_t get_u16(uint32_t off) const noexcept {
                uint16_t v = 0; utils::mem::copy(&v, m_origin_view.begin() + off, 2);
                return utils::mem::bswap<uint16_t>(v);
            }
            void put_u16(uint32_t off, uint16_t v) noexcept {
                uint16_t n = utils::mem::bswap<uint16_t>(v);
                utils::mem::copy(m_origin_view.begin() + off, &n, 2);
            }
    };

    using LACPDU = LACP;
    using LinkAggregationControl = LACP;
} // namespace lynx::proto
