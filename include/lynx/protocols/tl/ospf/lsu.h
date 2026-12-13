// RFC-2328
#pragma once

#include "lynx/protocols/tl/ospf/lsa.h"

namespace lynx::proto::ospf {
    class LSU : public ProtocolBaseObject {
        public:
            LSU(const view& v) noexcept { dissect(v); }

            LSU() noexcept {
                INIT_HDR
                if (!ok()) return;
                lsa_count(0);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override { return 4; }

            void lsa_count(uint32_t v) noexcept {
                uint32_t n = utils::mem::bswap<uint32_t>(v);
                utils::mem::copy(m_origin_view.begin(), &n, 4);
            }

            [[nodiscard]] uint32_t lsa_count() noexcept {
                uint32_t v = 0;
                utils::mem::copy(&v, m_origin_view.begin(), 4);
                return utils::mem::bswap<uint32_t>(v);
            }

            [[nodiscard]] view payload_lsas() noexcept {
                return m_origin_view.last(hsize());
            }

            [[nodiscard]] bool check() noexcept override {
                if (m_origin_view.size() < 4) return false;

                uint32_t remaining = static_cast<uint32_t>(m_origin_view.size() - 4);
                uint32_t parsed = 0;
                uint32_t count = lsa_count();

                while (parsed < count) {
                    if (remaining < OSPF_LSA_HDR_LEN) return false;

                    uint16_t len = 0;
                    utils::mem::copy(&len, m_origin_view.begin() + 4 + parsed + 18, 2);
                    len = utils::mem::bswap<uint16_t>(len);

                    if (len < OSPF_LSA_HDR_LEN) return false;

                    parsed += len;
                    remaining -= len;
                }

                return parsed <= static_cast<uint32_t>(m_origin_view.size() - 4);
            }

        protected:
            void patch(Buffer&, uint32_t) const noexcept override {}
    };
}
