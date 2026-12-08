"""SMS-SUBMIT TPDU builder with 16-bit destination-port UDH (8-bit data)."""

DCS_8BIT = 0x04
PID_DEFAULT = 0x00
# 0x01 MTI=SUBMIT | 0x40 TP-UDHI  (no validity period -> simplest path)
FO_DEFAULT = 0x41


def swap_semi_octets(digits):
    """'9999' -> b'\\x99\\x99'; odd length padded with F."""
    if len(digits) % 2:
        digits += "F"
    return bytes(int(digits[i + 1], 16) << 4 | int(digits[i], 16)
                 for i in range(0, len(digits), 2))


def _split(number):
    raw = number.strip().replace(" ", "").replace("-", "")
    international = raw.startswith("+") or raw.startswith("00")
    return raw.lstrip("+"), international


def encode_address(number):
    """TP-DA: [len][TOA][semi-octets]"""
    digits, international = _split(number)
    if not digits.isdigit():
        raise ValueError(f"bad destination number: {number!r}")
    toa = 0x91 if international else 0x81
    return bytes([len(digits), toa]) + swap_semi_octets(digits)


def encode_smsc(number):
    """SMSC-Info: [octets after this byte][TOA][semi-octets]; 0x00 = default SMSC."""
    if not number:
        return b"\x00"
    digits, international = _split(number)
    if not digits.isdigit():
        raise ValueError(f"bad SMSC number: {number!r}")
    toa = 0x91 if international else 0x81
    body = bytes([toa]) + swap_semi_octets(digits)
    return bytes([len(body)]) + body


def port_udh(dest_port=2948, src_port=2948):
    """UDH: IEI 0x05 (16-bit dest port), IEIL 0x04, dst[2], src[2]."""
    ie = bytes([0x05, 0x04]) + dest_port.to_bytes(2, "big") \
        + src_port.to_bytes(2, "big")
    return bytes([len(ie)]) + ie


def build_submit(payload, destination, smsc="", dcs=DCS_8BIT,
                 pid=PID_DEFAULT, first_octet=FO_DEFAULT,
                 dest_port=2948, src_port=2948):
    """Return (smsc_info_bytes, tpdu_bytes)."""
    ud = port_udh(dest_port, src_port) + bytes(payload)
    if len(ud) > 140:
        raise ValueError(f"user data {len(ud)} octets > 140")

    tpdu = bytearray()
    tpdu.append(first_octet)
    tpdu.append(0x00)                                  # TP-MR
    tpdu += encode_address(destination)                # TP-DA
    tpdu.append(pid)                                   # TP-PID
    tpdu.append(dcs)                                   # TP-DCS (8-bit)
    tpdu.append(len(ud))                               # TP-UDL = octets
    tpdu += ud                                          # TP-UD
    return encode_smsc(smsc), bytes(tpdu)


def build_at_pdu(payload, destination, smsc="", **kw):
    """Everything needed for AT+CMGS=<length> + <pdu>."""
    smsc_bytes, tpdu = build_submit(payload, destination, smsc, **kw)
    return {
        "smsc": smsc_bytes.hex().upper(),
        "tpdu": tpdu.hex().upper(),
        "length": len(tpdu),                     # AT+CMGS argument
        "pdu": (smsc_bytes + tpdu).hex().upper(),  # full string (with '00' SMSC)
        "ud_octets": len(tpdu) - 1 - 1 - len(encode_address(destination)) - 3,
    }


def hexdump(data, indent="    "):
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        print(f"{indent}{off:04X}  " + " ".join(f"{b:02X}" for b in chunk))


if __name__ == "__main__":
    from payload import wap_push
    d = build_at_pdu(wap_push(), "+15555550123")
    print(d["pdu"], d["length"])