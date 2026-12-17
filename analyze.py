"""Анализ IP, DNS и DHCP в сетевом дампе с помощью PyShark."""

import argparse
import asyncio
import csv
import hashlib
import shutil
from collections import Counter
from decimal import Decimal
from pathlib import Path

import pyshark
from pyshark.capture.capture import TSharkCrashException

MAX_SIZE_MB = 50
# Первые четыре байта PCAP и PCAPNG.
SIGNATURES = {
    ".pcap": {"a1b2c3d4", "d4c3b2a1", "a1b23c4d", "4d3cb2a1"},
    ".pcapng": {"0a0d0d0a"},
}

DHCP_TYPES = {
    "1": "Discover", "2": "Offer", "3": "Request", "4": "Decline",
    "5": "ACK", "6": "NAK", "7": "Release", "8": "Inform",
}


def find_tshark():
    executable = shutil.which("tshark")
    mac_path = Path("/Applications/Wireshark.app/Contents/MacOS/tshark")
    return executable or (str(mac_path) if mac_path.exists() else None)


def check_dump(source):
    if not source.is_file():
        raise ValueError("Укажи существующий файл дампа.")
    if source.stat().st_size > MAX_SIZE_MB * 1024**2:
        raise ValueError(f"Размер дампа превышает {MAX_SIZE_MB} МиБ.")
    extension = source.suffix.lower()
    if extension not in SIGNATURES:
        raise ValueError("Поддерживаются только .pcap и .pcapng.")
    with source.open("rb") as file:
        header = file.read(28)
    min_size = 24 if extension == ".pcap" else 28
    if len(header) < min_size or header[:4].hex() not in SIGNATURES[extension]:
        raise ValueError("Заголовок дампа неполный или не соответствует расширению.")


def safe_cell(value):
    # Чтобы Excel не принял текст из пакета за формулу.
    if isinstance(value, str):
        value = value.replace("\r", " ").replace("\n", " ").replace("\t", " ")
        if value.lstrip().startswith(("=", "+", "-", "@")):
            return "'" + value
    return value


def write_csv(path, header, rows):
    with path.open("w", encoding="utf-8", newline="") as file:
        writer = csv.writer(file, lineterminator="\n")
        writer.writerow(header)
        for row in rows:
            writer.writerow([safe_cell(value) for value in row])


def analyze(source, output):
    check_dump(source)
    sent, received = Counter(), Counter()
    dns, dhcp = [], []
    total = query_count = 0
    with source.open("rb") as file:
        digest = hashlib.file_digest(file, "sha256").hexdigest()

    with asyncio.Runner() as runner:
        with pyshark.FileCapture(
            str(source), keep_packets=False, tshark_path=find_tshark(),
            eventloop=runner.get_loop(), custom_parameters=["-n"],
        ) as capture:
            for packet in capture:
                total += 1
                ip = packet.ip if "IP" in packet else getattr(packet, "ipv6", None)
                if ip is None:
                    continue
                sent[ip.src] += 1
                received[ip.dst] += 1
                ms = Decimal(packet.frame_info.time_relative) * 1000
                base = [packet.number, f"{ms:.3f}", ip.src, ip.dst]

                if "DNS" in packet and packet.dns.flags_response.raw_value == "0":
                    query_count += 1
                    names = getattr(packet.dns, "qry_name", None)
                    if names is not None:
                        for field in names.all_fields:
                            dns.append(base + [field.show])

                if "DHCP" in packet:
                    layer = packet.dhcp
                    code = getattr(layer, "option_dhcp", "")
                    address = getattr(layer, "option_requested_ip_address", None)
                    if not address and layer.ip_your != "0.0.0.0":
                        address = layer.ip_your
                    dhcp.append(base + [
                        packet.udp.srcport, packet.udp.dstport,
                        DHCP_TYPES.get(code, code), layer.id, layer.hw_mac_addr,
                        address, getattr(layer, "option_dhcp_server_id", ""),
                        getattr(layer, "option_subnet_mask", ""),
                        getattr(layer, "option_ip_address_lease_time", ""),
                    ])

    output.mkdir(parents=True, exist_ok=True)
    common = ["frame", "elapsed_ms", "src_ip", "dst_ip"]
    write_csv(output / "dns.csv", common + ["domain"], dns)
    write_csv(output / "dhcp.csv", common + [
        "src_port", "dst_port", "message", "xid", "client_mac",
        "requested_or_assigned_ip", "server_id", "mask", "lease_seconds",
    ], dhcp)
    addresses = sorted(sent.keys() | received.keys())
    write_csv(output / "ip.csv", ["address", "sent", "received"],
              [(ip, sent[ip], received[ip]) for ip in addresses])
    summary = (
        f"Файл: {source.name}\nSHA-256: {digest}\n"
        f"Всего пакетов: {total}\nУникальных IP-адресов: {len(addresses)}\n"
        f"Пакетов DHCP: {len(dhcp)}\nПакетов с DNS-запросами: {query_count}\n"
    )
    (output / "summary.txt").write_text(summary, encoding="utf-8")
    print(summary, end="")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path, nargs="?", default=Path("dhcp.pcapng"))
    parser.add_argument("--output", type=Path, default=Path("results"))
    args = parser.parse_args()
    try:
        analyze(args.source, args.output)
    except (ValueError, OSError) as error:
        parser.error(str(error))
    except TSharkCrashException:
        parser.error("TShark не смог разобрать дамп. Проверь файл и версию TShark.")
