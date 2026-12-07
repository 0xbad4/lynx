// Cisco Port Aggregation Protocol
#pragma once

#include "lynx/core/base/proto.h"
#include "lynx/core/utils.h"
#include "lynx/protocols/ll/snap.h"

namespace lynx::proto
{
    icu32 PAGP_HDR_LEN = 4;

    icu8 PAGP_VERSION_1 = 0x01;

    icu16 PAGP_TLV_DEVICE_ID              = 0x0001;
    icu16 PAGP_TLV_LEARN_CAPABILITY       = 0x0002;
    icu16 PAGP_TLV_PORT_PRIORITY          = 0x0003;
    icu16 PAGP_TLV_REQUEST_IP_ADDRESS     = 0x0004;
    icu16 PAGP_TLV_PARTNER_DEVICE_ID      = 0x0005;
    icu16 PAGP_TLV_PARTNER_PORT_ID        = 0x0006;
    icu16 PAGP_TLV_PARTNER_COUNT          = 0x0007;
    icu16 PAGP_TLV_PARTNER_GROUP_CAPACITY = 0x0008;
    icu16 PAGP_TLV_PARTNER_GROUP_ID       = 0x0009;
    icu16 PAGP_TLV_DEVICE_NAME            = 0x000A;
    icu16 PAGP_TLV_PORT_NAME              = 0x000B;

    /**
     * @brief One PAgP TLV record.
     *
     * PAgP TLVs use a big-endian 16-bit type and 16-bit length. The length
     * includes the 4-byte TLV header.
     */
    class pagp_tlv : public view {
        public:
            using view::view;

            [[nodiscard]] uint16_t type() const noexcept {
                if (size() < 4) return 0;
                uint16_t v = 0;
                utils::mem::copy(&v, data(), 2);
                return utils::mem::bswap<uint16_t>(v);
            }

            [[nodiscard]] uint16_t length() const noexcept {
                if (size() < 4) return 0;
                uint16_t v = 0;
                utils::mem::copy(&v, data() + 2, 2);
                return utils::mem::bswap<uint16_t>(v);
            }

            [[nodiscard]] view value() const noexcept {
                const uint16_t len = length();
                if (!ok() || len < 4) return view{};
                const size_t n = len <= size() ? len - 4 : size() - 4;
                return slice(4, 4 + n);
            }

            [[nodiscard]] uint16_t u16() const noexcept {
                if (value().size() < 2) return 0;
                uint16_t v = 0;
                utils::mem::copy(&v, value().data(), 2);
                return utils::mem::bswap<uint16_t>(v);
            }

            [[nodiscard]] uint32_t u32() const noexcept {
                if (value().size() < 4) return 0;
                uint32_t v = 0;
                utils::mem::copy(&v, value().data(), 4);
                return utils::mem::bswap<uint32_t>(v);
            }
    };

    /** @brief Cisco Port Aggregation Protocol message. */
    class PAgP : public ProtocolBaseObject {
        public:
            PAgP(view v = {}) noexcept { dissect(v); }

            PAgP(uint8_t version_, uint8_t action_, uint8_t flags_, uint8_t reserved_) noexcept {
                dissect(hsize());
                if (!ok()) return;
                version(version_);
                action(action_);
                flags(flags_);
                reserved(reserved_);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override { return PAGP_HDR_LEN; }

            [[nodiscard]] uint8_t version() const noexcept { return m_origin_view[0]; }
            void version(uint8_t v) noexcept { m_origin_view[0] = v; }

            [[nodiscard]] uint8_t action() const noexcept { return m_origin_view[1]; }
            void action(uint8_t v) noexcept { m_origin_view[1] = v; }

            [[nodiscard]] uint8_t flags() const noexcept { return m_origin_view[2]; }
            void flags(uint8_t v) noexcept { m_origin_view[2] = v; }

            [[nodiscard]] uint8_t reserved() const noexcept { return m_origin_view[3]; }
            void reserved(uint8_t v) noexcept { m_origin_view[3] = v; }

            [[nodiscard]] bool check() noexcept override {
                return m_origin_view.size() >= PAGP_HDR_LEN && version() == PAGP_VERSION_1;
            }

            /** @return Number of complete TLVs following the fixed PAgP header. */
            [[nodiscard]] uint32_t tlv_count() const noexcept {
                uint32_t count = 0;
                uint32_t off = PAGP_HDR_LEN;
                while (off + 4 <= m_origin_view.size()) {
                    uint16_t len = get_u16(off + 2);
                    if (len < 4 || off + len > m_origin_view.size()) break;
                    ++count;
                    off += len;
                }
                return count;
            }

            /**
             * @brief Returns a TLV by its zero-based index.
             * @return The TLV, or an invalid node if out of range or malformed.
             */
            [[nodiscard]] pagp_tlv tlv_at(uint32_t index) const noexcept {
                uint32_t count = 0;
                uint32_t off = PAGP_HDR_LEN;
                while (off + 4 <= m_origin_view.size()) {
                    uint16_t len = get_u16(off + 2);
                    if (len < 4 || off + len > m_origin_view.size()) break;
                    if (count == index) return pagp_tlv(m_origin_view.begin() + off, len);
                    ++count;
                    off += len;
                }
                return pagp_tlv{};
            }

            /**
             * @brief Finds the first TLV with the requested type.
             * @return The matching TLV, or an invalid node if absent or malformed.
             */
            [[nodiscard]] pagp_tlv tlv(uint16_t type_) const noexcept {
                for (uint32_t i = 0; i < tlv_count(); ++i) {
                    pagp_tlv t = tlv_at(i);
                    if (t.type() == type_) return t;
                }
                return pagp_tlv{};
            }

        protected:
            [[nodiscard]] uint16_t get_u16(uint32_t off) const noexcept {
                uint16_t v = 0;
                utils::mem::copy(&v, m_origin_view.begin() + off, 2);
                return utils::mem::bswap<uint16_t>(v);
            }
    };

    using PortAggregationProtocol = PAgP;
} // namespace lynx::proto
