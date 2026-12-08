"""Banner + ANSI helpers."""
VERSION = "1.0"
DEBUG = False


class C:
    R = "\033[91m"; G = "\033[92m"; Y = "\033[93m"; B = "\033[94m"
    M = "\033[95m"; CY = "\033[96m"; W = "\033[97m"; D = "\033[0m"; BOLD = "\033[1m"


def paint(text, color):
    return f"{color}{text}{C.D}"


BANNER = rf"""
{C.R}   ________  ____  ____     ____             __  ____     __
{C.R}  / ___/ _ \/ __ \/ ___/    / __/___  ____  / /_/ __ \___/ /_
{C.R} / /__/  __/ /_/ /\__ \    / /_/ __ \/ __ \/ __/ /_/ / _  / __/
{C.R} \___/\___/\____/____/    \__/\____/\____/\__/\____/\_,_/\__/
{C.D}
{C.CY}   CVE-2026-58882 :: Android "SMS of Death" PoC  v{VERSION}{C.D}
{C.CY}   WapPushOverSms.decodeWapPdu() uintvar -> int overflow{C.D}
{C.Y}   port-2948 data SMS | 8-byte WSP Push PDU | zero-click DoS{C.D}
"""


def show():
    print(BANNER)


def info(msg):
    print(f"{C.B}[*]{C.D} {msg}")


def ok(msg):
    print(f"{C.G}[+]{C.D} {msg}")


def warn(msg):
    print(f"{C.Y}[!]{C.D} {msg}")


def err(msg):
    print(f"{C.R}[-]{C.D} {msg}")


def dbg(msg):
    if DEBUG:
        print(f"{C.M}[d]{C.D} {msg}")


def hexdump(data, indent="    "):
    for off in range(0, len(data), 16):
        chunk = data[off:off + 16]
        hexpart = " ".join(f"{b:02X}" for b in chunk)
        asciipart = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        print(f"{indent}{off:04X}  {hexpart:<47}  {asciipart}")

