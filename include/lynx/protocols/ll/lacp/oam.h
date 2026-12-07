// IEEE 802.3ah Link OAM
#pragma once

#include "lynx/protocols/ll/lacp/lacp.h"

namespace lynx::proto
{
    icu8  OAM_SUBTYPE = 0x03;
    icu32 OAM_HDR_LEN = 4;

    /** @brief IEEE 802.3ah Link OAM PDU (fixed control header). */
    class OAMPDU : public ProtocolBaseObject {
        public:
            OAMPDU(view v = {}) noexcept { dissect(v); }

            OAMPDU(uint16_t flags_, uint8_t code_) noexcept {
                dissect(hsize());
                if (!ok()) return;
                subtype(OAM_SUBTYPE);
                flags(flags_);
                code(code_);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override { return OAM_HDR_LEN; }
            [[nodiscard]] uint8_t subtype() const noexcept { return m_origin_view[0]; }
            void subtype(uint8_t v) noexcept { m_origin_view[0] = v; }

            [[nodiscard]] uint16_t flags() const noexcept {
                uint16_t v = 0;
                utils::mem::copy(&v, m_origin_view.begin() + 1, 2);
                return utils::mem::bswap<uint16_t>(v);
            }
            void flags(uint16_t v) noexcept {
                uint16_t n = utils::mem::bswap<uint16_t>(v);
                utils::mem::copy(m_origin_view.begin() + 1, &n, 2);
            }

            [[nodiscard]] uint8_t code() const noexcept { return m_origin_view[3]; }
            void code(uint8_t v) noexcept { m_origin_view[3] = v; }

            [[nodiscard]] bool check() noexcept override {
                return m_origin_view.size() >= 4 && subtype() == OAM_SUBTYPE;
            }
    };

    using LinkOAM = OAMPDU;
} // namespace lynx::proto
