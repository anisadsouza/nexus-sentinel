"""Minimal DNS client (RFC 1035) for infrastructure evidence.

The standard library only resolves addresses; phishing infrastructure
analysis also needs nameservers (NS), mail servers (MX), CNAME chains and TXT
(SPF) records. This client sends one UDP query (TCP fallback when truncated),
validates the response ID and question, and parses compressed names. It has
no third-party dependencies.
"""

from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address
import os
import secrets
import socket
import struct

RECORD_TYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "MX": 15, "TXT": 16, "AAAA": 28}
_TYPE_NAMES = {value: key for key, value in RECORD_TYPES.items()}
_FALLBACK_RESOLVERS = ("1.1.1.1", "8.8.8.8")
RCODE_NAMES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


class DNSError(Exception):
    pass


@dataclass(frozen=True)
class DNSAnswer:
    name: str
    rtype: str
    ttl: int
    value: str


@dataclass(frozen=True)
class DNSResponse:
    rcode: str
    answers: tuple[DNSAnswer, ...]
    server: str

    def values(self, rtype: str) -> list[str]:
        return [answer.value for answer in self.answers if answer.rtype == rtype]


def system_resolvers() -> list[str]:
    configured = os.environ.get("NEXUS_SENTINEL_DNS_SERVERS", "").strip()
    if configured:
        return [part.strip() for part in configured.split(",") if part.strip()]
    servers: list[str] = []
    try:
        with open("/etc/resolv.conf", encoding="utf-8") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    candidate = parts[1].split("%", 1)[0]
                    try:
                        ip_address(candidate)
                    except ValueError:
                        continue
                    servers.append(candidate)
    except OSError:
        pass
    return servers or list(_FALLBACK_RESOLVERS)


def build_query(name: str, rtype: str, query_id: int) -> bytes:
    header = struct.pack(">HHHHHH", query_id, 0x0100, 1, 0, 0, 0)  # RD set
    return header + encode_name(name) + struct.pack(">HH", RECORD_TYPES[rtype], 1)


def encode_name(name: str) -> bytes:
    encoded = b""
    for label in name.strip(".").split("."):
        if not label:
            continue
        raw = label.encode("idna") if any(ord(char) > 127 for char in label) else label.encode("ascii")
        if len(raw) > 63:
            raise DNSError(f"label too long: {label[:20]}…")
        encoded += bytes([len(raw)]) + raw
    return encoded + b"\x00"


def parse_response(packet: bytes, query_id: int, name: str, rtype: str, server: str = "") -> DNSResponse:
    if len(packet) < 12:
        raise DNSError("short DNS response")
    response_id, flags, qdcount, ancount, _nscount, _arcount = struct.unpack(">HHHHHH", packet[:12])
    if response_id != query_id:
        raise DNSError("DNS response ID mismatch")
    if not flags & 0x8000:
        raise DNSError("packet is not a DNS response")
    rcode = RCODE_NAMES.get(flags & 0x000F, str(flags & 0x000F))
    offset = 12
    for _ in range(qdcount):
        question_name, offset = _read_name(packet, offset)
        question_type, _question_class = struct.unpack(">HH", packet[offset:offset + 4])
        offset += 4
        if question_name.lower().rstrip(".") != name.lower().rstrip(".") or question_type != RECORD_TYPES[rtype]:
            raise DNSError("DNS response does not match the question")
    answers: list[DNSAnswer] = []
    for _ in range(ancount):
        answer_name, offset = _read_name(packet, offset)
        if offset + 10 > len(packet):
            raise DNSError("truncated answer")
        answer_type, _cls, ttl, length = struct.unpack(">HHIH", packet[offset:offset + 10])
        offset += 10
        data_start, offset = offset, offset + length
        if offset > len(packet):
            raise DNSError("truncated record data")
        type_name = _TYPE_NAMES.get(answer_type)
        if type_name is None:
            continue
        answers.append(DNSAnswer(answer_name, type_name, ttl, _decode_rdata(packet, type_name, data_start, length)))
    return DNSResponse(rcode=rcode, answers=tuple(answers), server=server)


def query(name: str, rtype: str, timeout: float = 2.0, servers: list[str] | None = None) -> DNSResponse:
    if rtype not in RECORD_TYPES:
        raise DNSError(f"unsupported record type {rtype}")
    last_error: Exception | None = None
    for server in servers or system_resolvers():
        query_id = secrets.randbelow(0xFFFF)
        packet = build_query(name, rtype, query_id)
        try:
            raw = _udp_exchange(server, packet, timeout)
            if len(raw) >= 4 and raw[2] & 0x02:  # TC bit: retry over TCP
                raw = _tcp_exchange(server, packet, timeout)
            return parse_response(raw, query_id, name, rtype, server)
        except (OSError, DNSError, struct.error) as error:
            last_error = error
            continue
    raise DNSError(f"no DNS server answered ({last_error})")


def _udp_exchange(server: str, packet: bytes, timeout: float) -> bytes:
    family = socket.AF_INET6 if isinstance(ip_address(server), IPv6Address) else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, 53))
        sock.send(packet)
        return sock.recv(4096)


def _tcp_exchange(server: str, packet: bytes, timeout: float) -> bytes:
    with socket.create_connection((server, 53), timeout=timeout) as sock:
        sock.sendall(struct.pack(">H", len(packet)) + packet)
        length = struct.unpack(">H", _recv_exact(sock, 2))[0]
        return _recv_exact(sock, length)


def _recv_exact(sock: socket.socket, size: int) -> bytes:
    data = b""
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise DNSError("connection closed")
        data += chunk
    return data


def _read_name(packet: bytes, offset: int) -> tuple[str, int]:
    labels: list[str] = []
    jumped = False
    end_offset = offset
    for _ in range(128):  # bound pointer chains (loop protection)
        if offset >= len(packet):
            raise DNSError("name runs past packet end")
        length = packet[offset]
        if length & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise DNSError("bad compression pointer")
            pointer = ((length & 0x3F) << 8) | packet[offset + 1]
            if not jumped:
                end_offset = offset + 2
            jumped = True
            offset = pointer
            continue
        if length == 0:
            return ".".join(labels), (end_offset if jumped else offset + 1)
        offset += 1
        labels.append(packet[offset:offset + length].decode("ascii", errors="replace"))
        offset += length
    raise DNSError("DNS name compression loop")


def _decode_rdata(packet: bytes, rtype: str, start: int, length: int) -> str:
    data = packet[start:start + length]
    if rtype == "A" and length == 4:
        return str(IPv4Address(data))
    if rtype == "AAAA" and length == 16:
        return str(IPv6Address(data))
    if rtype in {"NS", "CNAME"}:
        return _read_name(packet, start)[0].lower()
    if rtype == "MX":
        preference = struct.unpack(">H", data[:2])[0]
        return f"{preference} {_read_name(packet, start + 2)[0].lower()}"
    if rtype == "SOA":
        primary, offset = _read_name(packet, start)
        contact, _ = _read_name(packet, offset)
        return f"{primary.lower()} {contact.lower()}"
    if rtype == "TXT":
        parts, index = [], 0
        while index < len(data):
            size = data[index]
            parts.append(data[index + 1:index + 1 + size].decode("utf-8", errors="replace"))
            index += 1 + size
        return "".join(parts)
    return data.hex()
