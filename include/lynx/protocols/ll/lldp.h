// IEEE 802.1AB Link Layer Discovery Protocol
#pragma once

#include "lynx/core/base/proto.h"
#include "lynx/core/utils.h"

namespace lynx::proto
{
    icu16 LLDP_ETHERTYPE = 0x88CC;

    icu32 LLDP_HDR_LEN     = 0;    // no fixed header, the payload is the TLV list
    icu32 LLDP_TLV_MAX_LEN = 511;  // 9-bit length field

    // nearest-bridge group address, the one LLDP normally uses
    inline constexpr uint8_t LLDP_MCAST_MAC[6] = {0x01, 0x80, 0xC2, 0x00, 0x00, 0x0E};

    icu8 LLDP_TLV_END_OF_LLDPDU             = 0;
    icu8 LLDP_TLV_CHASSIS_ID                = 1;
    icu8 LLDP_TLV_PORT_ID                   = 2;
    icu8 LLDP_TLV_TTL                       = 3;
    icu8 LLDP_TLV_PORT_DESCRIPTION          = 4;
    icu8 LLDP_TLV_SYSTEM_NAME               = 5;
    icu8 LLDP_TLV_SYSTEM_DESCRIPTION        = 6;
    icu8 LLDP_TLV_SYSTEM_CAPABILITIES       = 7;
    icu8 LLDP_TLV_MANAGEMENT_ADDRESS        = 8;
    icu8 LLDP_TLV_ORGANIZATIONALLY_SPECIFIC = 127;

    icu16 LLDP_CAP_OTHER          = 0x0001;
    icu16 LLDP_CAP_REPEATER       = 0x0002;
    icu16 LLDP_CAP_BRIDGE         = 0x0004;
    icu16 LLDP_CAP_WLAN_ACCESS_PT = 0x0008;
    icu16 LLDP_CAP_ROUTER         = 0x0010;
    icu16 LLDP_CAP_TELEPHONE      = 0x0020;
    icu16 LLDP_CAP_DOCSIS_CABLE   = 0x0040;
    icu16 LLDP_CAP_STATION_ONLY   = 0x0080;

    /**
     * @brief One LLDP TLV: a 2-byte header followed by the value.
     *
     * Header layout, big endian:
     * @code
     * | TYPE: 7 bits | LENGTH: 9 bits | VALUE: LENGTH bytes |
     * @endcode
     *
     * A default-constructed or truncated node is invalid (ok() is false);
     * its type() and length() return 0, which is also the End TLV's type,
     * so check ok() before trusting a 0.
     */
    class lldp_tlv : public view {
        public:
            using view::view;

            /// @return The 7-bit type code.
            [[nodiscard]] uint8_t type() const noexcept {
                if (size() < 2) return 0;
                return static_cast<uint8_t>((*this)[0] >> 1);
            }

            /// @return The 9-bit value length declared in the header.
            [[nodiscard]] uint16_t length() const noexcept {
                if (size() < 2) return 0;
                return static_cast<uint16_t>((((*this)[0] & 0x01) << 8) | (*this)[1]);
            }

            /// @return The value bytes, clamped to what this node actually holds.
            [[nodiscard]] view value() const noexcept {
                if (!ok() || size() < 2) return view{};
                const size_t len = length();
                const size_t n   = len <= size() - 2 ? len : size() - 2;
                return slice(2, 2 + n);
            }

            /**
             * @brief Reads a big-endian 16-bit integer from the value.
             * @param off Byte offset inside the value.
             * @return The integer, or 0 if the value is too short.
             */
            [[nodiscard]] uint16_t u16(uint32_t off = 0) const noexcept {
                const view v = value();
                if (v.size() < off + 2) return 0;
                uint16_t x = 0;
                utils::mem::copy(&x, v.data() + off, 2);
                return utils::mem::bswap<uint16_t>(x);
            }

            /// @return A big-endian 32-bit integer from the start of the value, or 0.
            [[nodiscard]] uint32_t u32() const noexcept {
                const view v = value();
                if (v.size() < 4) return 0;
                uint32_t x = 0;
                utils::mem::copy(&x, v.data(), 4);
                return utils::mem::bswap<uint32_t>(x);
            }

            /// @return The first value byte. For Chassis ID and Port ID this is the subtype.
            [[nodiscard]] uint8_t subtype() const noexcept {
                const view v = value();
                return v.size() ? v[0] : 0;
            }
    };

    /**
     * @brief IEEE 802.1AB LLDP data unit, read-only.
     *
     * Carried after an Ethernet header with EtherType 0x88CC. The payload
     * is a list of TLVs; Chassis ID, Port ID and TTL must come first, in
     * that order. An End TLV closes the list and is optional, anything
     * after it (Ethernet padding) is ignored.
     *
     * Parsing only: building an LLDPDU is not supported yet, since there is
     * no fixed header to allocate.
     */
    class LLDP : public ProtocolBaseObject {
        public:
            explicit LLDP(view v) noexcept {
                dissect(v);
            }

            [[nodiscard]] uint32_t hsize() const noexcept override { return LLDP_HDR_LEN; }

            /**
             * @brief Validates the TLV list.
             *
             * Every TLV must fit in the data, the first three must be Chassis ID,
             * Port ID and TTL, TTL must be 2 bytes, Chassis ID and Port ID must be
             * 2 to 256 bytes (subtype + 1..255), and an End TLV must have length 0.
             */
            [[nodiscard]] bool check() noexcept override {
                if (!ProtocolBaseObject::check()) return false;

                static constexpr uint8_t required[3] = {
                    LLDP_TLV_CHASSIS_ID, LLDP_TLV_PORT_ID, LLDP_TLV_TTL
                };

                uint32_t off = 0;
                uint32_t idx = 0;
                lldp_tlv t;

                for (;;) {
                    const walk_status s = read_at(off, t);
                    if (s == walk_status::malformed) return false;
                    if (s == walk_status::end)       break;

                    if (idx < 3 && t.type() != required[idx]) return false;
                    ++idx;

                    switch (t.type()) {
                        case LLDP_TLV_TTL:
                            if (t.length() != 2) return false;
                            break;
                        case LLDP_TLV_CHASSIS_ID:
                        case LLDP_TLV_PORT_ID:
                            if (t.length() < 2 || t.length() > 256) return false;
                            break;
                        default:
                            break;
                    }

                    if (t.type() == LLDP_TLV_END_OF_LLDPDU) {
                        return t.length() == 0;
                    }
                }

                return idx >= 3;
            }

            /// @brief Restarts cursor traversal at the first TLV.
            void reset() noexcept {
                m_off       = 0;
                m_cur       = lldp_tlv{};
                m_done      = false;
                m_malformed = false;
            }

            /**
             * @brief Advances the cursor.
             * @return @c true if a TLV is now current. @c false at the end of the
             *         list or on a malformed TLV; current(&ok) tells which.
             */
            bool next() noexcept {
                if (m_done) return false;

                lldp_tlv t;
                const walk_status s = read_at(m_off, t);

                if (s == walk_status::ok) {
                    m_cur = t;
                    if (t.type() == LLDP_TLV_END_OF_LLDPDU) m_done = true;
                    return true;
                }

                if (s == walk_status::malformed) m_malformed = true;
                m_done = true;
                return false;
            }

            /**
             * @param ok If non-null, set to @c false only if next() hit a malformed TLV.
             * @return The TLV the cursor is on, or the last valid one once it has stopped.
             */
            [[nodiscard]] lldp_tlv current(bool* ok = nullptr) const noexcept {
                if (ok) *ok = !m_malformed;
                return m_cur;
            }

            /// @return Number of TLVs, including the End TLV if present.
            [[nodiscard]] uint32_t count() const noexcept {
                uint32_t off = 0;
                uint32_t n   = 0;
                lldp_tlv t;
                while (read_at(off, t) == walk_status::ok) {
                    ++n;
                    if (t.type() == LLDP_TLV_END_OF_LLDPDU) break;
                }
                return n;
            }

            /**
             * @brief Finds a TLV by type without moving the cursor.
             * @param type_ Type code to look for.
             * @param nth   Which match to return; some types (Management Address,
             *              Organizationally Specific) may repeat.
             * @return The TLV, or an invalid node (ok() false) if there is none.
             */
            [[nodiscard]] lldp_tlv find(uint8_t type_, uint32_t nth = 0) const noexcept {
                uint32_t off = 0;
                lldp_tlv t;
                while (read_at(off, t) == walk_status::ok) {
                    if (t.type() == type_ && nth-- == 0) return t;
                    if (t.type() == LLDP_TLV_END_OF_LLDPDU) break;
                }
                return lldp_tlv{};
            }

            /// @return The Chassis ID TLV; subtype() gives its subtype.
            [[nodiscard]] lldp_tlv chassis_id() const noexcept { return find(LLDP_TLV_CHASSIS_ID); }

            /// @return The Port ID TLV; subtype() gives its subtype.
            [[nodiscard]] lldp_tlv port_id() const noexcept { return find(LLDP_TLV_PORT_ID); }

            /// @return Time to live in seconds, or 0 if absent.
            [[nodiscard]] uint16_t ttl() const noexcept { return find(LLDP_TLV_TTL).u16(); }

            [[nodiscard]] view port_description() const noexcept {
                return find(LLDP_TLV_PORT_DESCRIPTION).value();
            }

            [[nodiscard]] view system_name() const noexcept {
                return find(LLDP_TLV_SYSTEM_NAME).value();
            }

            [[nodiscard]] view system_description() const noexcept {
                return find(LLDP_TLV_SYSTEM_DESCRIPTION).value();
            }

            /// @return System capabilities bitmap (LLDP_CAP_*), or 0 if absent.
            [[nodiscard]] uint16_t capabilities() const noexcept {
                return find(LLDP_TLV_SYSTEM_CAPABILITIES).u16(0);
            }

            /// @return Enabled capabilities bitmap (LLDP_CAP_*), or 0 if absent.
            [[nodiscard]] uint16_t enabled_capabilities() const noexcept {
                return find(LLDP_TLV_SYSTEM_CAPABILITIES).u16(2);
            }

        private:
            enum class walk_status : uint8_t { ok, end, malformed };

            /**
             * Reads the TLV at @p off and moves @p off past it.
             * end: not enough bytes left for a header. malformed: the declared
             * length runs past the data. @p off only moves on ok.
             */
            [[nodiscard]] walk_status read_at(uint32_t& off, lldp_tlv& out) const noexcept {
                if (off + 2 > m_origin_view.size()) return walk_status::end;

                uint16_t hdr = 0;
                utils::mem::copy(&hdr, m_origin_view.begin() + off, 2);
                hdr = utils::mem::bswap<uint16_t>(hdr);

                const uint32_t len = hdr & 0x01FF;
                if (off + 2 + len > m_origin_view.size()) return walk_status::malformed;

                out  = lldp_tlv(m_origin_view.begin() + off, 2 + len);
                off += 2 + len;
                return walk_status::ok;
            }

            uint32_t m_off       = 0;
            lldp_tlv m_cur;
            bool     m_done      = false;
            bool     m_malformed = false;
    };

    using LinkLayerDiscovery = LLDP;
} // namespace lynx::proto