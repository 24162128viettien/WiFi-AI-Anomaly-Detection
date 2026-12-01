
import argparse
import subprocess
from io import StringIO
from pathlib import Path

import pandas as pd


FIELDS = {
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
    "radiotap.dbm_antsignal": "rssi",
}


def parse_packets(pcap_path):
    pcap_path = Path(pcap_path)

    if not pcap_path.is_file():
        raise FileNotFoundError(pcap_path)

    command = [
        "tshark",
        "-r", str(pcap_path),
        "-Y", "wlan",
        "-T", "fields",
        "-E", "header=y",
        "-E", "separator=,",
        "-E", "quote=d",
        "-E", "occurrence=f",
    ]

    for field in FIELDS:
        command.extend(["-e", field])

    result = subprocess.run(
        command,
        capture_output=True,
        text=True,
        check=True
    )

    df = pd.read_csv(StringIO(result.stdout))
    df = df.rename(columns=FIELDS)

    if df.empty:
        raise ValueError("PCAP contains no IEEE 802.11 frames")

    return df


def main():
    parser = argparse.ArgumentParser(
        description="Extract Wi-Fi packets from PCAP"
    )

    parser.add_argument("pcap")
    parser.add_argument(
        "-o", "--output",
        default="datasets/packets.csv"
    )

    args = parser.parse_args()

    df = parse_packets(args.pcap)

    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)

    df.to_csv(output, index=False)

    print("[OK] Packet parsing completed")
    print(f"Total packets: {len(df)}")
    print(f"Output: {output}")
    print(df.head())


if __name__ == "__main__":
    main()
