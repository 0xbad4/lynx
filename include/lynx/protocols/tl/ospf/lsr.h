// RFC-2328
#pragma once

#include "lynx/protocols/tl/ospf/ospf.h"

namespace lynx::proto::ospf {
    icu32 OSPF_LSR_HDR_LEN = 12;

    class LSRRequest : public ProtocolBaseObject {
        public:
            LSRRequest(const view& v) noexcept { dissect(v); }

            LSRRequest() noexcept {
                INIT_HDR
                if (!ok()) return;
                ls_type(0); advertising_router(mn_ipv4()); link_state_id(mn_ipv4());
            }
            
            [[nodiscard]] uint32_t hsize() const noexcept override { return OSPF_LSR_HDR_LEN; }

            void ls_type(uint32_t v) noexcept { put_u32(0, v); }
            [[nodiscard]] uint32_t ls_type() noexcept { return get_u32(0); }

            void link_state_id(const mn_ipv4& v) noexcept { utils::mem::copy(m_origin_view.begin() + 4, v.data(), 4); }
            [[nodiscard]] mn_ipv4 link_state_id() noexcept { return mn_ipv4(m_origin_view.slice(4, 8).data()); }

            void advertising_router(const mn_ipv4& v) noexcept { utils::mem::copy(m_origin_view.begin() + 8, v.data(), 4); }
            [[nodiscard]] mn_ipv4 advertising_router() noexcept { return mn_ipv4(m_origin_view.slice(8, 12).data()); }

        private:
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

    class LSR : public ProtocolBaseObject {
        public:
            LSR(const view& v) noexcept { dissect(v); }
            LSR() noexcept { dissect(OSPF_LSR_HDR_LEN); }

            [[nodiscard]] uint32_t hsize() const noexcept override { return OSPF_LSR_HDR_LEN; }

            [[nodiscard]] uint32_t request_count() const noexcept {
                if (m_origin_view.size() < OSPF_LSR_HDR_LEN) return 0;
                return static_cast<uint32_t>(m_origin_view.size() / OSPF_LSR_HDR_LEN);
            }

            [[nodiscard]] view request(uint32_t index) noexcept {
                if (index >= request_count()) return view();
                return m_origin_view.slice(index * OSPF_LSR_HDR_LEN, (index + 1) * OSPF_LSR_HDR_LEN);
            }

            [[nodiscard]] bool check() noexcept override {
                return m_origin_view.size() >= OSPF_LSR_HDR_LEN
                    && (m_origin_view.size() % OSPF_LSR_HDR_LEN) == 0;
            }
    };
}
