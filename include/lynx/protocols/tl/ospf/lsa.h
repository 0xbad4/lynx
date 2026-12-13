// RFC-2328 Section A.4.1
#pragma once

#include "lynx/protocols/tl/ospf/ospf.h"

namespace lynx::proto::ospf {
    icu32 OSPF_LSA_HDR_LEN = 20;

    icu8 OSPF_LSA_ROUTER = 1;
    icu8 OSPF_LSA_NETWORK = 2;
    icu8 OSPF_LSA_SUMMARY_NETWORK = 3;
    icu8 OSPF_LSA_SUMMARY_ASBR = 4;
    icu8 OSPF_LSA_EXTERNAL = 5;

    class LSAHeader : public ProtocolBaseObject {
        public:
            LSAHeader(const view& v) noexcept { dissect(v); }

            LSAHeader() noexcept {
                INIT_HDR
                if (!ok()) return;

                ls_age(0);
                options(0);
                ls_type(OSPF_LSA_ROUTER);
                link_state_id(mn_ipv4());
                advertising_router(mn_ipv4());
                ls_sequence(0);
                checksum(0);
                length(OSPF_LSA_HDR_LEN);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override {
                return OSPF_LSA_HDR_LEN;
            }

            void ls_age(uint16_t v) noexcept { put_u16(0, v); }
            [[nodiscard]] uint16_t ls_age() noexcept { return get_u16(0); }

            void options(uint8_t v) noexcept { m_origin_view[2] = v; }
            [[nodiscard]] uint8_t options() noexcept { return m_origin_view[2]; }

            void ls_type(uint8_t v) noexcept { m_origin_view[3] = v; }
            [[nodiscard]] uint8_t ls_type() noexcept { return m_origin_view[3]; }

            void link_state_id(const mn_ipv4& v) noexcept {
                utils::mem::copy(m_origin_view.begin() + 4, v.data(), 4);
            }
            [[nodiscard]] mn_ipv4 link_state_id() noexcept {
                return mn_ipv4(m_origin_view.slice(4, 8).data());
            }

            void advertising_router(const mn_ipv4& v) noexcept {
                utils::mem::copy(m_origin_view.begin() + 8, v.data(), 4);
            }
            [[nodiscard]] mn_ipv4 advertising_router() noexcept {
                return mn_ipv4(m_origin_view.slice(8, 12).data());
            }

            void ls_sequence(uint32_t v) noexcept { put_u32(12, v); }
            [[nodiscard]] uint32_t ls_sequence() noexcept { return get_u32(12); }

            void checksum(uint16_t v) noexcept { put_u16(16, v); }
            [[nodiscard]] uint16_t checksum() noexcept { return get_u16(16); }

            void length(uint16_t v) noexcept { put_u16(18, v); }
            [[nodiscard]] uint16_t length() noexcept { return get_u16(18); }

            [[nodiscard]] bool check() noexcept override {
                if (m_origin_view.size() < OSPF_LSA_HDR_LEN) return false;
                uint16_t len = length();
                return len >= OSPF_LSA_HDR_LEN && m_origin_view.size() >= len;
            }

        private:
            void put_u16(uint32_t off, uint16_t v) noexcept {
                uint16_t n = utils::mem::bswap<uint16_t>(v);
                utils::mem::copy(m_origin_view.begin() + off, &n, 2);
            }
            [[nodiscard]] uint16_t get_u16(uint32_t off) const noexcept {
                uint16_t v = 0;
                utils::mem::copy(&v, m_origin_view.begin() + off, 2);
                return utils::mem::bswap<uint16_t>(v);
            }
            void put_u32(uint32_t off, uint32_t v) noexcept {
                uint32_t n = utils::mem::bswap<uint32_t>(v);
                utils::mem::copy(m_origin_view.begin() + off, &n, 4);
            }
            [[nodiscard]] uint32_t get_u32(uint32_t off) const noexcept {
                uint32_t v = 0;
                utils::mem::copy(&v, m_origin_view.begin() + off, 4);
                return utils::mem::bswap<uint32_t>(v);
            }
    };

    using LSA = LSAHeader;
}
