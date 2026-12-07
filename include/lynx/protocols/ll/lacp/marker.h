// IEEE 802.3ad / 802.1AX Marker Protocol
#pragma once

#include "lynx/protocols/ll/lacp/lacp.h"

namespace lynx::proto
{
    icu8  MARKER_SUBTYPE         = 0x02;
    icu8  MARKER_VERSION_1       = 0x01;
    icu8  MARKER_INFO_TLV        = 0x01;
    icu8  MARKER_RESPONSE_TLV    = 0x02;
    icu8  MARKER_TERMINATOR_TLV  = 0x00;
    icu32 MARKER_HDR_LEN         = 124;

    /** @brief IEEE 802.3ad/802.1AX Marker and Marker Response PDU. */
    class Marker : public ProtocolBaseObject {
        public:
            Marker(view v = {}) noexcept { dissect(v); }

            Marker(uint8_t tlv_type_, uint16_t request_port_, const mn_mac& request_system_,
                   uint32_t transaction_id_) noexcept {
                dissect(hsize());
                if (!ok()) return;
                subtype(MARKER_SUBTYPE);
                version(MARKER_VERSION_1);
                tlv_type(tlv_type_);
                tlv_length(16);
                request_port(request_port_);
                request_system(request_system_);
                transaction_id(transaction_id_);
                terminator_type(MARKER_TERMINATOR_TLV);
                terminator_length(0);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override { return MARKER_HDR_LEN; }
            [[nodiscard]] uint8_t subtype() const noexcept { return m_origin_view[0]; }
            void subtype(uint8_t v) noexcept { m_origin_view[0] = v; }
            [[nodiscard]] uint8_t version() const noexcept { return m_origin_view[1]; }
            void version(uint8_t v) noexcept { m_origin_view[1] = v; }
            [[nodiscard]] uint8_t tlv_type() const noexcept { return m_origin_view[2]; }
            void tlv_type(uint8_t v) noexcept { m_origin_view[2] = v; }
            [[nodiscard]] uint16_t tlv_length() const noexcept { return get_u16(3); }
            void tlv_length(uint16_t v) noexcept { put_u16(3, v); }
            [[nodiscard]] uint16_t request_port() const noexcept { return get_u16(5); }
            void request_port(uint16_t v) noexcept { put_u16(5, v); }
            [[nodiscard]] mn_mac request_system() const noexcept { return mn_mac(m_origin_view.begin() + 7); }
            void request_system(const mn_mac& v) noexcept { utils::mem::copy(m_origin_view.begin() + 7, v.data(), 6); }
            [[nodiscard]] uint32_t transaction_id() const noexcept { return get_u32(13); }
            void transaction_id(uint32_t v) noexcept { put_u32(13, v); }
            [[nodiscard]] uint8_t terminator_type() const noexcept { return m_origin_view[19]; }
            void terminator_type(uint8_t v) noexcept { m_origin_view[19] = v; }
            [[nodiscard]] uint16_t terminator_length() const noexcept { return get_u16(20); }
            void terminator_length(uint16_t v) noexcept { put_u16(20, v); }
            [[nodiscard]] bool is_response() const noexcept { return tlv_type() == MARKER_RESPONSE_TLV; }
            [[nodiscard]] bool check() noexcept override {
                return m_origin_view.size() >= 22 && subtype() == MARKER_SUBTYPE;
            }

        protected:
            [[nodiscard]] uint16_t get_u16(uint32_t off) const noexcept {
                uint16_t v = 0; utils::mem::copy(&v, m_origin_view.begin() + off, 2);
                return utils::mem::bswap<uint16_t>(v);
            }
            void put_u16(uint32_t off, uint16_t v) noexcept {
                uint16_t n = utils::mem::bswap<uint16_t>(v);
                utils::mem::copy(m_origin_view.begin() + off, &n, 2);
            }
            [[nodiscard]] uint32_t get_u32(uint32_t off) const noexcept {
                uint32_t v = 0; utils::mem::copy(&v, m_origin_view.begin() + off, 4);
                return utils::mem::bswap<uint32_t>(v);
            }
            void put_u32(uint32_t off, uint32_t v) noexcept {
                uint32_t n = utils::mem::bswap<uint32_t>(v);
                utils::mem::copy(m_origin_view.begin() + off, &n, 4);
            }
    };

    using MarkerResponse = Marker;
    using MarkerResponsePDU = Marker;
} // namespace lynx::proto
