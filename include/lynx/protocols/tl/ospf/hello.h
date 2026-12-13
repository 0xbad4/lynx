// RFC-2328
#pragma once

#include "lynx/protocols/tl/ospf/ospf.h"

namespace lynx::proto::ospf {
    icu32 OSPF_HELLO_HDR_LEN = 20;

    class Hello : public ProtocolBaseObject {
        public:
            Hello(const view& v) noexcept { dissect(v); }

            Hello() noexcept {
                INIT_HDR
                if (!ok()) return;
                network_mask(mn_ipv4());
                hello_interval(10);
                options(0);
                router_priority(1);
                router_dead_interval(40);
                designated_router(mn_ipv4());
                backup_designated_router(mn_ipv4());
            }

            [[nodiscard]] uint32_t hsize() const noexcept override { return OSPF_HELLO_HDR_LEN; }

            void network_mask(const mn_ipv4& v) noexcept { utils::mem::copy(m_origin_view.begin(), v.data(), 4); }
            [[nodiscard]] mn_ipv4 network_mask() noexcept { return mn_ipv4(m_origin_view.slice(0, 4).data()); }

            void hello_interval(uint16_t v) noexcept { put_u16(4, v); }
            [[nodiscard]] uint16_t hello_interval() noexcept { return get_u16(4); }

            void options(uint8_t v) noexcept { m_origin_view[6] = v; }
            [[nodiscard]] uint8_t options() noexcept { return m_origin_view[6]; }

            void router_priority(uint8_t v) noexcept { m_origin_view[7] = v; }
            [[nodiscard]] uint8_t router_priority() noexcept { return m_origin_view[7]; }

            void router_dead_interval(uint32_t v) noexcept { put_u32(8, v); }
            [[nodiscard]] uint32_t router_dead_interval() noexcept { return get_u32(8); }

            void designated_router(const mn_ipv4& v) noexcept { utils::mem::copy(m_origin_view.begin() + 12, v.data(), 4); }
            [[nodiscard]] mn_ipv4 designated_router() noexcept { return mn_ipv4(m_origin_view.slice(12, 16).data()); }

            void backup_designated_router(const mn_ipv4& v) noexcept { utils::mem::copy(m_origin_view.begin() + 16, v.data(), 4); }
            [[nodiscard]] mn_ipv4 backup_designated_router() noexcept { return mn_ipv4(m_origin_view.slice(16, 20).data()); }

            [[nodiscard]] uint32_t neighbor_count() const noexcept {
                if (m_origin_view.size() < OSPF_HELLO_HDR_LEN) return 0;
                return static_cast<uint32_t>((m_origin_view.size() - OSPF_HELLO_HDR_LEN) / 4);
            }

            [[nodiscard]] mn_ipv4 neighbor(uint32_t index) noexcept {
                mn_ipv4 empty;
                if (index >= neighbor_count()) return empty;
                uint32_t off = OSPF_HELLO_HDR_LEN + index * 4;
                return mn_ipv4(m_origin_view.slice(off, off + 4).data());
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
