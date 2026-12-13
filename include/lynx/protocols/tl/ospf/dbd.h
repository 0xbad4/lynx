// RFC-2328
#pragma once

#include "lynx/protocols/tl/ospf/ospf.h"

namespace lynx::proto::ospf {
    icu32 OSPF_DBD_HDR_LEN = 8;

    icu8 OSPF_DBD_MORE_FLAG = 0x02;
    icu8 OSPF_DBD_INIT_FLAG = 0x04;
    icu8 OSPF_DBD_MASTER_FLAG = 0x01;

    class DBD : public ProtocolBaseObject {
        public:
            DBD(const view& v) noexcept { dissect(v); }

            DBD() noexcept {
                INIT_HDR
                if (!ok()) return;
                interface_mtu(0);
                options(0);
                flags(0);
                dd_sequence(0);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override { return OSPF_DBD_HDR_LEN; }

            void interface_mtu(uint16_t v) noexcept { put_u16(0, v); }
            [[nodiscard]] uint16_t interface_mtu() noexcept { return get_u16(0); }

            void options(uint8_t v) noexcept { m_origin_view[2] = v; }
            [[nodiscard]] uint8_t options() noexcept { return m_origin_view[2]; }

            void flags(uint8_t v) noexcept { m_origin_view[3] = v; }
            [[nodiscard]] uint8_t flags() noexcept { return m_origin_view[3]; }

            void dd_sequence(uint32_t v) noexcept { put_u32(4, v); }
            [[nodiscard]] uint32_t dd_sequence() noexcept { return get_u32(4); }

            [[nodiscard]] bool init() noexcept { return (flags() & 0x04u) != 0; }
            [[nodiscard]] bool more() noexcept { return (flags() & 0x02u) != 0; }
            [[nodiscard]] bool master() noexcept { return (flags() & 0x01u) != 0; }

            [[nodiscard]] bool check() noexcept override {
                return m_origin_view.size() >= OSPF_DBD_HDR_LEN;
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
}
