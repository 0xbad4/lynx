// Cisco Discovery Protocol
#pragma once

#include "lynx/core/base/proto.h"
#include "lynx/core/utils.h"
#include "lynx/protocols/ll/snap.h"

namespace lynx::proto
{
    icu32 CDP_HDR_LEN = 4;

    icu16 CDP_TLV_DEVICE_ID      = 0x0001;
    icu16 CDP_TLV_ADDRESSES      = 0x0002;
    icu16 CDP_TLV_PORT_ID        = 0x0003;
    icu16 CDP_TLV_CAPABILITIES   = 0x0004;
    icu16 CDP_TLV_VERSION        = 0x0005;
    icu16 CDP_TLV_PLATFORM       = 0x0006;
    icu16 CDP_TLV_IP_PREFIX      = 0x0007;
    icu16 CDP_TLV_NATIVE_VLAN    = 0x000A;
    icu16 CDP_TLV_DUPLEX         = 0x000B;
    icu16 CDP_TLV_VTP_DOMAIN     = 0x0009;

    /** @brief One Cisco Discovery Protocol type/length/value record. */
    class cdp_tlv : public view {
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

            [[nodiscard]] uint32_t u32() const noexcept {
                if (value().size() < 4) return 0;
                uint32_t v = 0;
                utils::mem::copy(&v, value().data(), 4);
                return utils::mem::bswap<uint32_t>(v);
            }

            [[nodiscard]] uint16_t u16() const noexcept {
                if (value().size() < 2) return 0;
                uint16_t v = 0;
                utils::mem::copy(&v, value().data(), 2);
                return utils::mem::bswap<uint16_t>(v);
            }
    };

    /** @brief Cisco Discovery Protocol message. */
    class CDP : public ProtocolBaseObject {
        public:
            CDP(view v = {}) noexcept { dissect(v); }

            CDP(uint8_t version_, uint8_t ttl_) noexcept {
                dissect(hsize());
                if (!ok()) return;
                version(version_);
                ttl(ttl_);
                checksum(0);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override { return CDP_HDR_LEN; }

            [[nodiscard]] uint8_t version() const noexcept { return m_origin_view[0]; }
            void version(uint8_t v) noexcept { m_origin_view[0] = v; }

            [[nodiscard]] uint8_t ttl() const noexcept { return m_origin_view[1]; }
            void ttl(uint8_t v) noexcept { m_origin_view[1] = v; }

            [[nodiscard]] uint16_t checksum() const noexcept {
                uint16_t v = 0;
                utils::mem::copy(&v, m_origin_view.begin() + 2, 2);
                return utils::mem::bswap<uint16_t>(v);
            }
            void checksum(uint16_t v) noexcept {
                uint16_t n = utils::mem::bswap<uint16_t>(v);
                utils::mem::copy(m_origin_view.begin() + 2, &n, 2);
            }
            
            /** @return Number of complete TLVs following the fixed CDP header. */
            [[nodiscard]] uint32_t tlv_count() const noexcept {
                uint32_t count = 0;
                uint32_t off = CDP_HDR_LEN;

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
             * @param index Zero-based position among complete CDP TLVs.
             * @return The TLV, or an invalid node if out of range or malformed.
             */
            [[nodiscard]] cdp_tlv tlv_at(uint32_t index) const noexcept {
                uint32_t count = 0;
                uint32_t off = CDP_HDR_LEN;

                while (off + 4 <= m_origin_view.size()) {
                    uint16_t len = get_u16(off + 2);
                    if (len < 4 || off + len > m_origin_view.size()) break;
                    if (count == index) {
                        return cdp_tlv(m_origin_view.begin() + off, len);
                    }
                    ++count;
                    off += len;
                }
                return cdp_tlv{};
            }

            /**
             * @brief Finds the first TLV with the requested type.
             * @return The matching TLV, or an invalid node if absent or malformed.
             */
            [[nodiscard]] cdp_tlv tlv(uint16_t type_) const noexcept {
                for (uint32_t i = 0; i < tlv_count(); ++i) {
                    cdp_tlv tlv = tlv_at(i);
                    if (tlv.type() == type_) return tlv;
                }
                return cdp_tlv{};
            }

        protected:
            [[nodiscard]] uint16_t get_u16(uint32_t off) const noexcept {
                uint16_t v = 0;
                utils::mem::copy(&v, m_origin_view.begin() + off, 2);
                return utils::mem::bswap<uint16_t>(v);
            }
    };
} // namespace lynx::proto
