// RFC-2328
#pragma once

#include "lynx/protocols/tl/ospf/ospf.h"
#include "lynx/protocols/tl/ospf/lsa.h"

namespace lynx::proto::ospf {
    class LSACK : public ProtocolBaseObject {
        public:
            LSACK(const view& v) noexcept { dissect(v); }
            LSACK() noexcept { dissect(OSPF_LSA_HDR_LEN); }

            [[nodiscard]] uint32_t hsize() const noexcept override { return OSPF_LSA_HDR_LEN; }

            [[nodiscard]] uint32_t acknowledgement_count() const noexcept {
                if (m_origin_view.size() < OSPF_LSA_HDR_LEN) return 0;
                return static_cast<uint32_t>(m_origin_view.size() / OSPF_LSA_HDR_LEN);
            }

            [[nodiscard]] view acknowledgement(uint32_t index) noexcept {
                if (index >= acknowledgement_count()) return view();
                return m_origin_view.slice(index * OSPF_LSA_HDR_LEN,
                                           (index + 1) * OSPF_LSA_HDR_LEN);
            }

            [[nodiscard]] bool check() noexcept override {
                return m_origin_view.size() >= OSPF_LSA_HDR_LEN
                    && (m_origin_view.size() % OSPF_LSA_HDR_LEN) == 0;
            }
    };
}
