
import argparse
import csv
import shutil
import subprocess
import tempfile
import time
from pathlib import Path


FIELD_MAP = {
    "frame.number": "frame_number",
    "frame.time_relative": "time",
    "frame.time_epoch": "timestamp",
    "frame.len": "frame_length",
    "wlan.sa": "src_mac",
    "wlan.da": "dst_mac",
    "wlan.bssid": "bssid",
    "wlan.fc.type_subtype": "subtype",
    "wlan.fc.retry": "retry",
    "wlan.fixed.auth_seq": "auth_seq",
    "wlan.fixed.status_code": "status_code",
    "wlan.fixed.reason_code": "reason_code",
    "eapol.type": "eapol_type",
    "wlan_rsna_eapol.keydes.msgnr": "eapol_message",
    "radiotap.dbm_antsignal": "rssi"
}


def parse_pcap(pcap_path, output_path):
    pcap_path = Path(pcap_path)
    output_path = Path(output_path)

    if not pcap_path.is_file():
        raise FileNotFoundError(
            f"PCAP file not found: {pcap_path}"
        )

    if pcap_path.resolve() == output_path.resolve():
        raise ValueError(
            "Input and output paths must be different"
        )

    if shutil.which("tshark") is None:
        raise RuntimeError("TShark is not installed")

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    command = [
        "tshark",
        "-n",
        "-l",
        "-r", str(pcap_path),
        "-Y", "wlan",
        "-T", "fields",
        "-E", "header=n",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=f"
    ]

    for field in FIELD_MAP:
        command.extend(["-e", field])

    packet_count = 0
    start_time = time.perf_counter()

    print("===== WIFI PACKET PARSER V2 =====")
    print("Mode: Streaming Processing")
    print("Input:", pcap_path)
    print("Output:", output_path)

    print(
        "Input size:",
        round(pcap_path.stat().st_size / 1024**2, 2),
        "MB"
    )

    temp_path = output_path.with_name(
        output_path.name + ".part"
    )

    try:
        with tempfile.TemporaryFile(
            mode="w+t"
        ) as error_log:

            with subprocess.Popen(
                command,
                stdout=subprocess.PIPE,
                stderr=error_log,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1
            ) as process:

                try:
                    with open(
                        temp_path,
                        "w",
                        newline="",
                        encoding="utf-8"
                    ) as output_file:

                        writer = csv.writer(output_file)

                        writer.writerow(
                            FIELD_MAP.values()
                        )

                        reader = csv.reader(process.stdout)

                        for row in reader:

                            if not row:
                                continue

                            if len(row) != len(FIELD_MAP):
                                raise ValueError(
                                    "Unexpected number of fields "
                                    f"at packet {packet_count + 1}"
                                )

                            writer.writerow(row)
                            packet_count += 1

                            if packet_count % 100000 == 0:
                                elapsed = (
                                    time.perf_counter()
                                    - start_time
                                )

                                print(
                                    f"[INFO] Processed "
                                    f"{packet_count:,} packets "
                                    f"in {elapsed:.2f}s",
                                    flush=True
                                )

                    return_code = process.wait()

                except BaseException:
                    process.kill()
                    process.wait()
                    raise

            if return_code != 0:
                error_log.seek(0)
                error_message = error_log.read()

                raise RuntimeError(
                    f"TShark failed:\n{error_message}"
                )

        if packet_count == 0:
            raise ValueError(
                "No IEEE 802.11 packets found"
            )

        temp_path.replace(output_path)

    except BaseException:
        temp_path.unlink(missing_ok=True)
        raise

    elapsed = time.perf_counter() - start_time

    print("\n===== PARSING RESULT =====")
    print("Total packets:", packet_count)
    print(f"Execution time: {elapsed:.2f} seconds")

    print(
        "Output size:",
        round(output_path.stat().st_size / 1024**2, 4),
        "MB"
    )

    print("[PASS] Packet extraction completed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(
        description="Streaming Wi-Fi PCAP parser"
    )

    parser.add_argument(
        "pcap",
        help="Input PCAP or PCAPNG file"
    )

    parser.add_argument(
        "-o",
        "--output",
        required=True,
        help="Output CSV file"
    )

    args = parser.parse_args()

    parse_pcap(args.pcap, args.output)
