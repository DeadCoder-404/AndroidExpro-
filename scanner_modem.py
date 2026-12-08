"""Serial modem discovery, AT probing and PDU transmission."""

import glob
import os
import time

import banner as ui

try:
    import serial
    from serial.tools import list_ports
except ImportError:                                        # pragma: no cover
    serial = None
    list_ports = None

BAUDS = (115200, 9600, 38400, 57600, 460800)
CTRL_Z = b"\x1a"


class ModemError(Exception):
    pass


def candidate_ports():
    found = []
    if list_ports:
        found += [p.device for p in list_ports.comports()]
    patterns = ["/dev/ttyUSB*", "/dev/ttyACM*", "/dev/serial/by-id/*",
                "/dev/tty.HS*", "/dev/tty.Modem*", "/dev/tty.usbmodem*",
                "/dev/ttyS0", "/dev/ttyS1"]
    for pat in patterns:
        found += glob.glob(pat)
    if os.name == "nt":
        found += [f"COM{i}" for i in range(1, 33)]
    out, seen = [], set()
    for p in found:
        if p not in seen:
            seen.add(p)
            out.append(p)
    return out


class Modem:
    def __init__(self, port, baud=115200, timeout=2.0):
        if serial is None:
            raise ModemError("pyserial missing -> pip install pyserial")
        self.port, self.baud, self.timeout = port, baud, timeout
        self.ser = None

    def __enter__(self):
        self.ser = serial.Serial(self.port, self.baud, timeout=self.timeout)
        time.sleep(0.2)
        self.ser.reset_input_buffer()
        return self

    def __exit__(self, *exc):
        if self.ser and self.ser.is_open:
            self.ser.close()

    # ---- low level -------------------------------------------------
    def _read(self, idle=0.25, hard=3.0):
        buf, deadline, last = b"", time.time() + hard, time.time()
        while time.time() < deadline:
            chunk = self.ser.read(self.ser.in_waiting or 1)
            if chunk:
                buf += chunk
                last = time.time()
            elif buf and time.time() - last >= idle:
                break
        return buf.decode("utf-8", "replace").strip()

    def command(self, cmd, hard=3.0, idle=0.25):
        ui.dbg(f"AT >> {cmd}")
        self.ser.reset_input_buffer()
        self.ser.write(cmd.encode() + b"\r")
        out = self._read(idle=idle, hard=hard)
        ui.dbg(f"AT << {out!r}")
        return out

    def expect_ok(self, cmd, hard=3.0):
        out = self.command(cmd, hard=hard)
        if "OK" not in out:
            raise ModemError(f"{cmd} -> {out or 'no response'}")
        return out

    # ---- probe -----------------------------------------------------
    def probe(self):
        info = {"port": self.port, "baud": self.baud, "resp": self.command("AT")}
        if "OK" not in info["resp"]:
            raise ModemError("no AT/OK handshake")
        for key, cmd in (("manufacturer", "AT+CGMI"), ("model", "AT+CGMM"),
                         ("revision", "AT+CGMR"), ("imei", "AT+CGSN"),
                         ("sim", "AT+CPIN?"), ("signal", "AT+CSQ"),
                         ("smsc", "AT+CSCA?"), ("ati", "ATI")):
            info[key] = self.command(cmd)
        self.command("AT+CMEE=1")
        info["pdu_mode"] = self.command("AT+CMGF=0")
        info["csms"] = self.command("AT+CSMS?")
        return info

    # ---- send -----------------------------------------------------
    def send_pdu(self, pdu_hex, tpdu_len, prompt_timeout=5.0, send_timeout=40.0):
        self.ser.reset_input_buffer()
        self.ser.write(f"AT+CMGS={tpdu_len}\r".encode())
        deadline, buf = time.time() + prompt_timeout, b""
        while time.time() < deadline:
            buf += self.ser.read(self.ser.in_waiting or 1)
            if b">" in buf:
                break
            if b"ERROR" in buf:
                raise ModemError(f"CMGS rejected: {buf.decode('utf-8','replace').strip()}")
        else:
            raise ModemError("no '>' prompt from modem")

        self.ser.write(pdu_hex.encode() + CTRL_Z)
        out, deadline = b"", time.time() + send_timeout
        while time.time() < deadline:
            out += self.ser.read(self.ser.in_waiting or 1)
            if b"+CMGS:" in out or b"ERROR" in out:
                break
        text = out.decode("utf-8", "replace").strip()
        if "ERROR" in text or not text:
            raise ModemError(f"send failed: {text or 'timeout'}")
        return text


def scan(bauds=BAUDS):
    """Try every candidate port/baud until one answers AT."""
    if serial is None:
        ui.err("pyserial is not installed: pip install pyserial")
        return []
    results = []
    ports = candidate_ports()
    ui.info(f"{len(ports)} candidate port(s)")
    for port in ports:
        for baud in bauds:
            try:
                with Modem(port, baud, timeout=1.0) as m:
                    if "OK" in m.command("AT", hard=1.2, idle=0.15):
                        info = m.probe()
                        results.append(info)
                        ui.ok(f"{port} @ {baud} -> {info['model'] or 'unknown modem'}")
                        break
            except (ModemError, OSError, Exception):
                continue
    return results


def report(info):
    labels = (("port", "port"), ("baud", "baud"), ("manufacturer", "vendor"),
              ("model", "model"), ("revision", "firmware"), ("imei", "IMEI"),
              ("sim", "SIM"), ("signal", "CSQ"), ("smsc", "SMSC"))
    for key, label in labels:
        val = info.get(key) or "-"
        print(f"    {label:<9}: {val}")