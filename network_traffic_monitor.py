"""
Network Traffic Monitor (Scapy → CSV + Daily Plots)

Dependencies:
  pip install scapy pandas matplotlib

Note: On Linux/macOS this may need sudo. On Windows, run as Administrator.
"""

from __future__ import annotations

import argparse
import base64
import errno
import html as html_lib
import logging
import math
import os
from pathlib import Path
import sys
import time
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple, Union

import pandas as pd

try:
    from scapy.all import ICMP, ICMPv6EchoRequest, ICMPv6EchoReply, IP, IPv6, TCP, UDP, conf, get_if_list, sniff
except Exception as e:  # pragma: no cover
    raise RuntimeError(
        "Failed to import scapy. Install dependencies with:\n"
        "  pip install scapy pandas matplotlib\n"
    ) from e
def _ensure_matplotlib_cache_dir() -> None:
    """
    Ensure matplotlib has a writable cache/config directory.

    This avoids crashes in restricted environments by placing MPL config
    under the current working directory if needed.
    """

    cwd = Path.cwd()

    # Force a non-interactive backend for predictable PNG output.
    os.environ.setdefault("MPLBACKEND", "Agg")

    # Ensure XDG cache dir is writable (helps fontconfig/matplotlib on Linux/macOS).
    if not os.environ.get("XDG_CACHE_HOME"):
        xdg_cache = cwd / ".cache"
        try:
            xdg_cache.mkdir(parents=True, exist_ok=True)
            os.environ["XDG_CACHE_HOME"] = str(xdg_cache)
        except Exception:
            pass

    if os.environ.get("MPLCONFIGDIR"):
        return

    cfg_dir = cwd / ".mplconfig"
    try:
        cfg_dir.mkdir(parents=True, exist_ok=True)
    except Exception:
        return

    os.environ["MPLCONFIGDIR"] = str(cfg_dir)


_ensure_matplotlib_cache_dir()

import matplotlib.pyplot as plt


LOGGER = logging.getLogger("network_traffic_monitor")

DF_COLUMNS: Tuple[str, ...] = (
    "timestamp",
    "src_ip",
    "dst_ip",
    "protocol",
    "size",
    "src_port",
    "dst_port",
)


@dataclass(frozen=True)
class CaptureConfig:
    """Configuration for packet capture."""

    duration_s: int
    count: int
    interface: Optional[str]
    output_dir: Path
    no_html: bool
    no_png: bool


def setup_logging() -> None:
    """Configure console logging at INFO level."""

    handler = logging.StreamHandler(stream=sys.stdout)
    formatter = logging.Formatter("%(message)s")
    handler.setFormatter(formatter)

    root = logging.getLogger()
    root.setLevel(logging.INFO)
    root.handlers.clear()
    root.addHandler(handler)


def parse_args(argv: Optional[Sequence[str]] = None) -> CaptureConfig:
    """Parse CLI arguments into a CaptureConfig."""

    parser = argparse.ArgumentParser(description="Capture network traffic and generate daily CSV+PNG reports.")
    parser.add_argument("--duration", type=int, default=60, help="Capture duration in seconds (default: 60).")
    parser.add_argument("--count", type=int, default=500, help="Max packets to capture (default: 500).")
    parser.add_argument("--interface", type=str, default=None, help="Interface to sniff on (e.g., eth0, en0).")
    parser.add_argument(
        "--output-dir",
        type=str,
        default=str(_default_output_dir()),
        help="Directory to write reports (default: ~/Downloads/network_traffic_monitor).",
    )
    parser.add_argument("--no-html", action="store_true", help="Disable HTML report generation.")
    parser.add_argument("--no-png", action="store_true", help="Disable PNG plot generation.")

    args = parser.parse_args(argv)

    if args.duration is not None and args.duration <= 0:
        parser.error("--duration must be a positive integer.")
    if args.count is not None and args.count <= 0:
        parser.error("--count must be a positive integer.")

    output_dir = Path(os.path.expanduser(args.output_dir)).resolve()
    return CaptureConfig(
        duration_s=int(args.duration),
        count=int(args.count),
        interface=args.interface,
        output_dir=output_dir,
        no_html=bool(args.no_html),
        no_png=bool(args.no_png),
    )


def is_basic_noise_destination(dst_ip: Optional[str]) -> bool:
    """
    Return True if destination IP is obvious broadcast/multicast noise.

    Rules:
    - IPv4 broadcast: 255.255.255.255
    - IPv4 multicast: 224.0.0.0/4
    - IPv6 link-local multicast: ff02::/16
    """

    if not dst_ip:
        return False

    if ":" in dst_ip:
        # IPv6
        return dst_ip.lower().startswith("ff02:")

    # IPv4
    if dst_ip == "255.255.255.255":
        return True

    try:
        first_octet = int(dst_ip.split(".", 1)[0])
    except Exception:
        return False

    return 224 <= first_octet <= 239


def extract_packet_fields(pkt: Any) -> Optional[Dict[str, Any]]:
    """
    Extract the required fields from a scapy packet.

    Returns a record dict matching DF_COLUMNS, or None if the packet
    should be skipped (e.g., filtered noise).
    """

    ts = float(getattr(pkt, "time", time.time()))
    size = int(len(pkt))

    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None

    if pkt.haslayer(IP):
        ip = pkt[IP]
        src_ip = getattr(ip, "src", None)
        dst_ip = getattr(ip, "dst", None)
    elif pkt.haslayer(IPv6):
        ip6 = pkt[IPv6]
        src_ip = getattr(ip6, "src", None)
        dst_ip = getattr(ip6, "dst", None)

    if is_basic_noise_destination(dst_ip):
        return None

    protocol = "Other"
    src_port: Optional[int] = None
    dst_port: Optional[int] = None

    if pkt.haslayer(TCP):
        protocol = "TCP"
        tcp = pkt[TCP]
        src_port = int(getattr(tcp, "sport", 0)) or None
        dst_port = int(getattr(tcp, "dport", 0)) or None
    elif pkt.haslayer(UDP):
        protocol = "UDP"
        udp = pkt[UDP]
        src_port = int(getattr(udp, "sport", 0)) or None
        dst_port = int(getattr(udp, "dport", 0)) or None
    elif pkt.haslayer(ICMP) or pkt.haslayer(ICMPv6EchoRequest) or pkt.haslayer(ICMPv6EchoReply):
        protocol = "ICMP"

    return {
        "timestamp": ts,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": protocol,
        "size": size,
        "src_port": src_port,
        "dst_port": dst_port,
    }


def capture_packets(config: CaptureConfig) -> Tuple[pd.DataFrame, float, float]:
    """
    Capture packets via scapy and return a DataFrame of extracted fields.

    Stopping rule: if both duration and count are set, stop when either limit
    is reached (first one wins).

    Returns:
      (df, wall_start_ts, wall_end_ts)
    """

    records: List[Dict[str, Any]] = []

    def on_packet(pkt: Any) -> None:
        rec = extract_packet_fields(pkt)
        if rec is not None:
            records.append(rec)

    wall_start = time.time()
    try:
        iface: Optional[str] = None
        if config.interface:
            iface = config.interface
        else:
            # Best-effort default: scapy conf.iface; if unavailable, pick first interface.
            try:
                iface = str(conf.iface) if conf.iface else None
            except Exception:
                iface = None
            if iface and iface.strip().lower() == "none":
                iface = None
            if not iface:
                try:
                    if_list = [i for i in get_if_list() if i]
                except Exception:
                    if_list = []
                iface = if_list[0] if if_list else None

        sniff_kwargs: Dict[str, Any] = {
            "timeout": config.duration_s,
            "count": config.count,
            "store": False,
            "prn": on_packet,
        }
        if iface:
            sniff_kwargs["iface"] = iface

        sniff(**sniff_kwargs)
    except KeyboardInterrupt:
        LOGGER.info("Capture interrupted by user (Ctrl+C). Generating report from captured data...")
    except PermissionError:
        raise
    except OSError as e:
        if e.errno in {errno.EPERM, errno.EACCES}:
            raise PermissionError(str(e)) from e
        raise
    finally:
        wall_end = time.time()

    df = pd.DataFrame.from_records(records, columns=list(DF_COLUMNS))
    return df, wall_start, wall_end


def _default_output_dir() -> Path:
    """Return a timestamped session directory under ~/Downloads/network_traffic_monitor."""

    session_name = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    return Path.home() / "Downloads" / "network_traffic_monitor" / session_name


def _ensure_output_dir(output_dir: Path) -> None:
    """Create output directory if needed."""

    output_dir.mkdir(parents=True, exist_ok=True)


def generate_report(df: pd.DataFrame, report_date: date, output_dir: Optional[Union[str, Path]] = None) -> str:
    """
    Save the captured packets DataFrame to a dated CSV file.

    Returns the output CSV filename.
    """

    out_dir = Path(output_dir) if output_dir is not None else _default_output_dir()
    _ensure_output_dir(out_dir)

    csv_name = f"traffic_{report_date.isoformat()}.csv"
    csv_path = out_dir / csv_name
    if df.empty:
        df = pd.DataFrame(columns=list(DF_COLUMNS))
    df.to_csv(csv_path, index=False)
    return str(csv_path)


def create_visualizations(df: pd.DataFrame, report_date: date, output_dir: Optional[Union[str, Path]] = None) -> str:
    """
    Create 4-panel daily traffic visualizations and save to a dated PNG file.

    Returns the output PNG filename.
    """

    out_dir = Path(output_dir) if output_dir is not None else _default_output_dir()
    _ensure_output_dir(out_dir)

    png_name = f"traffic_report_{report_date.isoformat()}.png"
    png_path = out_dir / png_name

    plt.style.use("seaborn-v0_8-darkgrid")
    fig, axes = plt.subplots(2, 2, figsize=(14, 10))
    ax1, ax2, ax3, ax4 = axes[0, 0], axes[0, 1], axes[1, 0], axes[1, 1]

    if df.empty:
        for ax in (ax1, ax2, ax3, ax4):
            ax.axis("off")
        fig.suptitle(f"Network Traffic Report ({report_date.isoformat()})", fontsize=16)
        fig.text(0.5, 0.5, "No packets captured.", ha="center", va="center", fontsize=14)
        fig.tight_layout(rect=[0, 0, 1, 0.96])
        fig.savefig(png_path, dpi=150)
        plt.close(fig)
        return str(png_path)

    df_work = df.copy()
    df_work["mb"] = df_work["size"].astype(float) / (1024.0 * 1024.0)

    # Subplot 1: Top 10 source IPs by MB
    src_agg = (
        df_work.dropna(subset=["src_ip"])
        .groupby("src_ip", dropna=True)["mb"]
        .sum()
        .sort_values(ascending=False)
        .head(10)
        .sort_values(ascending=True)
    )
    ax1.barh(src_agg.index.astype(str), src_agg.values)
    ax1.set_title("Top 10 Source IPs (MB)")
    ax1.set_xlabel("Traffic (MB)")

    # Subplot 2: Top 10 destination IPs by MB
    dst_agg = (
        df_work.dropna(subset=["dst_ip"])
        .groupby("dst_ip", dropna=True)["mb"]
        .sum()
        .sort_values(ascending=False)
        .head(10)
        .sort_values(ascending=True)
    )
    ax2.barh(dst_agg.index.astype(str), dst_agg.values)
    ax2.set_title("Top 10 Destination IPs (MB)")
    ax2.set_xlabel("Traffic (MB)")

    # Subplot 3: Protocol distribution (by packet count)
    proto_counts = df_work["protocol"].fillna("Other").value_counts()
    ordered_labels = ["TCP", "UDP", "ICMP", "Other"]
    proto_counts = proto_counts.reindex(ordered_labels).fillna(0).astype(int)
    ax3.pie(
        proto_counts.values,
        labels=[f"{lbl} ({cnt})" for lbl, cnt in zip(proto_counts.index.tolist(), proto_counts.values.tolist())],
        autopct="%1.1f%%",
        startangle=90,
    )
    ax3.set_title("Protocol Distribution")

    # Subplot 4: Traffic over time (per-second total MB)
    dt = pd.to_datetime(df_work["timestamp"], unit="s", errors="coerce")
    per_second = (
        df_work.assign(dt=dt)
        .dropna(subset=["dt"])
        .assign(sec=lambda x: x["dt"].dt.floor("s"))
        .groupby("sec")["mb"]
        .sum()
        .sort_index()
    )
    ax4.plot(per_second.index, per_second.values, linewidth=1.5)
    ax4.set_title("Traffic Over Time (MB per second)")
    ax4.set_ylabel("MB")
    ax4.set_xlabel("Time")
    fig.autofmt_xdate(rotation=30, ha="right")

    fig.suptitle(f"Network Traffic Report ({report_date.isoformat()})", fontsize=16)
    fig.tight_layout(rect=[0, 0, 1, 0.96])
    fig.savefig(png_path, dpi=150)
    plt.close(fig)
    return str(png_path)


def _compute_top_series_mb(df: pd.DataFrame, key_col: str, top_n: int = 10) -> pd.Series:
    """Return top-N by total MB for a column like src_ip or dst_ip."""

    if df.empty:
        return pd.Series(dtype=float)
    work = df.dropna(subset=[key_col]).copy()
    if work.empty:
        return pd.Series(dtype=float)
    mb = pd.to_numeric(work["size"], errors="coerce").fillna(0).astype(float) / (1024.0 * 1024.0)
    work = work.assign(mb=mb)
    return work.groupby(key_col)["mb"].sum().sort_values(ascending=False).head(top_n)


def _compute_top_ports(df: pd.DataFrame, top_n: int = 10) -> pd.DataFrame:
    """
    Compute top ports for TCP/UDP traffic.

    Returns a DataFrame with columns:
      protocol, port, packets, mb
    """

    if df.empty:
        return pd.DataFrame(columns=["protocol", "port", "packets", "mb"])

    work = df[df["protocol"].isin(["TCP", "UDP"])].copy()
    if work.empty:
        return pd.DataFrame(columns=["protocol", "port", "packets", "mb"])

    # Count both src and dst ports as “ports seen”, which is more intuitive to non-technical users.
    rows: List[Dict[str, Any]] = []
    for _, r in work.iterrows():
        proto = r.get("protocol")
        size = float(r.get("size") or 0.0)
        for col in ("src_port", "dst_port"):
            port = r.get(col)
            if pd.isna(port) or port is None:
                continue
            try:
                port_i = int(port)
            except Exception:
                continue
            rows.append({"protocol": proto, "port": port_i, "size": size})

    if not rows:
        return pd.DataFrame(columns=["protocol", "port", "packets", "mb"])

    ports_df = pd.DataFrame(rows)
    ports_df["mb"] = ports_df["size"].astype(float) / (1024.0 * 1024.0)
    agg = (
        ports_df.groupby(["protocol", "port"])
        .agg(packets=("size", "count"), mb=("mb", "sum"))
        .reset_index()
        .sort_values(["mb", "packets"], ascending=False)
        .head(top_n)
    )
    return agg


def compute_summary(df: pd.DataFrame, wall_start: float, wall_end: float) -> Dict[str, Any]:
    """Compute summary stats used for both console and HTML outputs."""

    total_packets = int(len(df))
    total_bytes = int(df["size"].sum()) if (not df.empty and "size" in df.columns) else 0
    total_mb = total_bytes / (1024.0 * 1024.0)

    duration_s: float
    if total_packets >= 2 and "timestamp" in df.columns:
        ts_min = float(pd.to_numeric(df["timestamp"], errors="coerce").min())
        ts_max = float(pd.to_numeric(df["timestamp"], errors="coerce").max())
        duration_s = max(0.0, ts_max - ts_min)
    else:
        duration_s = max(0.0, wall_end - wall_start)

    avg_mbps = 0.0 if duration_s <= 0 else (total_bytes * 8.0) / (duration_s * 1_000_000.0)

    top_src = _compute_top_series_mb(df, "src_ip", top_n=10)
    top_dst = _compute_top_series_mb(df, "dst_ip", top_n=10)

    top_talker_ip = str(top_src.index[0]) if not top_src.empty else "N/A"
    top_talker_mb = float(top_src.iloc[0]) if not top_src.empty else 0.0

    top_destination_ip = str(top_dst.index[0]) if not top_dst.empty else "N/A"
    top_destination_mb = float(top_dst.iloc[0]) if not top_dst.empty else 0.0

    most_proto = "N/A"
    most_proto_pct = 0.0
    proto_counts = pd.Series(dtype=int)
    if not df.empty and "protocol" in df.columns:
        proto_counts = df["protocol"].fillna("Other").value_counts()
        if not proto_counts.empty:
            most_proto = str(proto_counts.index[0])
            most_proto_pct = float(proto_counts.iloc[0]) / float(proto_counts.sum()) * 100.0

    return {
        "total_packets": total_packets,
        "total_bytes": total_bytes,
        "total_mb": total_mb,
        "duration_s": duration_s,
        "avg_mbps": avg_mbps,
        "top_talker_ip": top_talker_ip,
        "top_talker_mb": top_talker_mb,
        "top_destination_ip": top_destination_ip,
        "top_destination_mb": top_destination_mb,
        "most_used_protocol": most_proto,
        "most_used_protocol_pct": most_proto_pct,
        "protocol_counts": proto_counts,
        "top_src_mb": top_src,
        "top_dst_mb": top_dst,
        "top_ports": _compute_top_ports(df, top_n=10),
    }


def summarize(df: pd.DataFrame, wall_start: float, wall_end: float, csv_name: str, png_name: str) -> None:
    """Compute and log the requested capture summary."""

    s = compute_summary(df, wall_start, wall_end)
    LOGGER.info("=== Traffic Summary ===")
    LOGGER.info(f"Total packets: {s['total_packets']}")
    LOGGER.info(f"Total data: {s['total_mb']:.3f} MB")
    LOGGER.info(f"Duration: {s['duration_s']:.2f} seconds")
    LOGGER.info(f"Avg throughput: {s['avg_mbps']:.3f} Mbps")
    LOGGER.info(f"Top talker: {s['top_talker_ip']} ({s['top_talker_mb']:.3f} MB)")
    LOGGER.info(f"Most used protocol: {s['most_used_protocol']} ({s['most_used_protocol_pct']:.1f}%)")
    LOGGER.info(f"Report saved: {csv_name}")
    LOGGER.info(f"Plot saved: {png_name}")


def _series_to_html_table(series: pd.Series, col_name: str, value_fmt: str = "{:.3f}") -> str:
    """Render a pandas Series to a simple HTML table."""

    if series is None or series.empty:
        return "<p class=\"muted\">No data.</p>"

    rows = []
    for idx, val in series.items():
        rows.append(
            "<tr>"
            f"<td>{html_lib.escape(str(idx))}</td>"
            f"<td class=\"num\">{html_lib.escape(value_fmt.format(float(val)))}</td>"
            "</tr>"
        )

    return (
        "<table>"
        "<thead><tr>"
        f"<th>{html_lib.escape(col_name)}</th><th class=\"num\">Traffic (MB)</th>"
        "</tr></thead>"
        "<tbody>"
        + "".join(rows)
        + "</tbody></table>"
    )


def _df_to_html_table(df: pd.DataFrame, headers: List[str], float_cols: Optional[List[str]] = None) -> str:
    """Render a DataFrame to an HTML table with basic formatting."""

    if df is None or df.empty:
        return "<p class=\"muted\">No data.</p>"

    float_cols = float_cols or []
    thead = "<thead><tr>" + "".join(f"<th>{html_lib.escape(h)}</th>" for h in headers) + "</tr></thead>"
    body_rows: List[str] = []
    for _, r in df.iterrows():
        tds: List[str] = []
        for h in headers:
            v = r.get(h)
            if h in float_cols and v is not None and not pd.isna(v):
                txt = f"{float(v):.3f}"
                cls = "num"
            else:
                txt = "" if v is None or pd.isna(v) else str(v)
                cls = "num" if isinstance(v, (int, float)) and h != "protocol" else ""
            tds.append(f"<td class=\"{cls}\">{html_lib.escape(txt)}</td>")
        body_rows.append("<tr>" + "".join(tds) + "</tr>")
    return "<table>" + thead + "<tbody>" + "".join(body_rows) + "</tbody></table>"


def generate_html_report(
    df: pd.DataFrame,
    report_date: date,
    output_dir: Union[str, Path],
    summary: Dict[str, Any],
    png_path: Optional[str] = None,
) -> str:
    """
    Generate a self-contained HTML report for non-technical users.

    The report embeds the PNG plot (if available) and includes readable tables.
    Returns the HTML path.
    """

    out_dir = Path(output_dir)
    _ensure_output_dir(out_dir)
    html_name = f"traffic_report_{report_date.isoformat()}.html"
    html_path = out_dir / html_name

    embedded_img_html = "<p class=\"muted\">Charts were disabled for this run.</p>"
    if png_path:
        try:
            img_bytes = Path(png_path).read_bytes()
            b64 = base64.b64encode(img_bytes).decode("ascii")
            embedded_img_html = f"<img class=\"chart\" alt=\"Traffic charts\" src=\"data:image/png;base64,{b64}\"/>"
        except Exception:
            embedded_img_html = "<p class=\"muted\">Unable to embed chart image.</p>"

    top_src_table = _series_to_html_table(summary.get("top_src_mb"), "Source IP")
    top_dst_table = _series_to_html_table(summary.get("top_dst_mb"), "Destination IP")

    proto_counts = summary.get("protocol_counts")
    if isinstance(proto_counts, pd.Series) and not proto_counts.empty:
        proto_df = proto_counts.reset_index()
        proto_df.columns = ["protocol", "packets"]
        proto_table = _df_to_html_table(proto_df, headers=["protocol", "packets"])
    else:
        proto_table = "<p class=\"muted\">No data.</p>"

    ports_df = summary.get("top_ports")
    ports_table = _df_to_html_table(ports_df, headers=["protocol", "port", "packets", "mb"], float_cols=["mb"])

    # Rare endpoints: IPs that appear once in either src or dst (simple heuristic).
    rare_html = "<p class=\"muted\">No data.</p>"
    if not df.empty:
        ips = pd.concat([df.get("src_ip"), df.get("dst_ip")], ignore_index=True).dropna()
        if not ips.empty:
            counts = ips.value_counts()
            rare = counts[counts == 1].head(10)
            if not rare.empty:
                rare_rows = "".join(
                    f"<li><code>{html_lib.escape(str(ip))}</code></li>" for ip in rare.index.tolist()
                )
                rare_html = "<ul class=\"compact\">" + rare_rows + "</ul>"

    def esc(x: Any) -> str:
        return html_lib.escape(str(x))

    css = """
    body { font-family: -apple-system,BlinkMacSystemFont,Segoe UI,Roboto,Helvetica,Arial,sans-serif; margin: 24px; color: #111; background: #fff; }
    h1 { margin: 0 0 6px 0; font-size: 26px; }
    .muted { color: #555; }
    .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 12px; margin: 16px 0; }
    .card { border: 1px solid #ddd; border-radius: 10px; padding: 12px 14px; background: #fafafa; }
    .card .label { font-size: 12px; color: #555; margin-bottom: 6px; }
    .card .value { font-size: 18px; font-weight: 650; }
    .section { margin-top: 22px; }
    .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 16px; }
    table { border-collapse: collapse; width: 100%; font-size: 13px; }
    th, td { border: 1px solid #ddd; padding: 8px; vertical-align: top; }
    th { background: #f2f2f2; text-align: left; }
    td.num, th.num { text-align: right; font-variant-numeric: tabular-nums; }
    .chart { width: 100%; max-width: 1100px; border: 1px solid #ddd; border-radius: 10px; background: #fff; }
    code { background: #f2f2f2; padding: 2px 5px; border-radius: 6px; }
    ul.compact { margin: 8px 0 0 18px; }
    """

    html_text = f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8"/>
  <meta name="viewport" content="width=device-width, initial-scale=1"/>
  <title>Network Traffic Report {esc(report_date.isoformat())}</title>
  <style>{css}</style>
</head>
<body>
  <h1>Network Traffic Report — {esc(report_date.isoformat())}</h1>
  <p class="muted">
    This report summarizes what your computer observed on the network during the capture window.
    <br/>
    Definitions: <b>Source IP</b> = sender, <b>Destination IP</b> = receiver, <b>Top talker</b> = source IP with the most total data (MB) in captured packets.
  </p>

  <div class="cards">
    <div class="card"><div class="label">Total packets</div><div class="value">{esc(summary['total_packets'])}</div></div>
    <div class="card"><div class="label">Total data</div><div class="value">{summary['total_mb']:.3f} MB</div></div>
    <div class="card"><div class="label">Duration</div><div class="value">{summary['duration_s']:.2f} s</div></div>
    <div class="card"><div class="label">Avg throughput</div><div class="value">{summary['avg_mbps']:.3f} Mbps</div></div>
    <div class="card"><div class="label">Most used protocol</div><div class="value">{esc(summary['most_used_protocol'])} ({summary['most_used_protocol_pct']:.1f}%)</div></div>
    <div class="card"><div class="label">Top talker (source)</div><div class="value"><code>{esc(summary['top_talker_ip'])}</code><br/>{summary['top_talker_mb']:.3f} MB</div></div>
    <div class="card"><div class="label">Top destination</div><div class="value"><code>{esc(summary['top_destination_ip'])}</code><br/>{summary['top_destination_mb']:.3f} MB</div></div>
  </div>

  <div class="section">
    <h2>Charts</h2>
    {embedded_img_html}
    <p class="muted">Tip: If you mostly downloaded content, remote servers often become the “top talker” because they are the sender of inbound data.</p>
  </div>

  <div class="section grid2">
    <div>
      <h2>Top 10 source IPs (by data)</h2>
      {top_src_table}
    </div>
    <div>
      <h2>Top 10 destination IPs (by data)</h2>
      {top_dst_table}
    </div>
  </div>

  <div class="section grid2">
    <div>
      <h2>Protocol usage (packet count)</h2>
      {proto_table}
    </div>
    <div>
      <h2>Top ports (TCP/UDP)</h2>
      <p class="muted">These are the most common TCP/UDP ports seen in your traffic (from either side of the connection).</p>
      {ports_table}
    </div>
  </div>

  <div class="section">
    <h2>Rare endpoints (seen once)</h2>
    <p class="muted">These IPs appeared only once in this capture. They’re not automatically bad—just uncommon in this time window.</p>
    {rare_html}
  </div>

  <div class="section">
    <h2>Notes (how to interpret results)</h2>
    <ul>
      <li>Your own IP may not show up as “top talker” if most traffic was inbound, or if your system used temporary IPv6 addresses.</li>
      <li>This tool reports packet headers and sizes, not decrypted content. Most web traffic is encrypted (HTTPS).</li>
      <li>Results depend on which interface you capture on (Wi‑Fi vs Ethernet) and what your device was doing during the capture.</li>
    </ul>
  </div>
</body>
</html>
"""

    html_path.write_text(html_text, encoding="utf-8")
    return str(html_path)

def summarize(df: pd.DataFrame, wall_start: float, wall_end: float, csv_name: str, png_name: str) -> None:
    """Compute and log the requested capture summary."""
    s = compute_summary(df, wall_start, wall_end)
    LOGGER.info("=== Traffic Summary ===")
    LOGGER.info(f"Total packets: {s['total_packets']}")
    LOGGER.info(f"Total data: {s['total_mb']:.3f} MB")
    LOGGER.info(f"Duration: {s['duration_s']:.2f} seconds")
    LOGGER.info(f"Avg throughput: {s['avg_mbps']:.3f} Mbps")
    LOGGER.info(f"Top talker: {s['top_talker_ip']} ({s['top_talker_mb']:.3f} MB)")
    LOGGER.info(f"Most used protocol: {s['most_used_protocol']} ({s['most_used_protocol_pct']:.1f}%)")
    LOGGER.info(f"Report saved: {csv_name}")
    if png_name:
        LOGGER.info(f"Plot saved: {png_name}")


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Entry point: capture traffic, generate CSV+PNG, and print summary."""

    setup_logging()
    config = parse_args(argv)

    try:
        LOGGER.info(
            "Starting capture (duration=%ss, count=%s, interface=%s)...",
            config.duration_s,
            config.count,
            config.interface or "default",
        )
        df, wall_start, wall_end = capture_packets(config)
    except PermissionError:
        LOGGER.info("Permission error while capturing packets.")
        LOGGER.info("Tips:")
        LOGGER.info("- Linux/macOS: run with sudo, e.g. `sudo python network_traffic_monitor.py --duration 30`")
        LOGGER.info("- Windows: run your terminal as Administrator")
        return 2
    except Exception as e:
        msg = str(e)
        if "Interface" in msg and "not found" in msg:
            LOGGER.info(f"Capture interface error: {msg}")
            try:
                ifs = get_if_list()
            except Exception:
                ifs = []
            if ifs:
                LOGGER.info("Available interfaces:")
                for name in ifs:
                    LOGGER.info(f"- {name}")
                LOGGER.info("Tip: rerun with `--interface <name>`.")
            else:
                LOGGER.info("Tip: rerun with `--interface <name>` (unable to enumerate interfaces here).")
            return 2

        LOGGER.info(f"Unexpected error during capture: {e}")
        return 1

    report_date = datetime.now().date()
    csv_name = generate_report(df, report_date, output_dir=config.output_dir)

    png_name = ""
    if not config.no_png:
        png_name = create_visualizations(df, report_date, output_dir=config.output_dir)

    # HTML report (self-contained).
    html_name = ""
    if not config.no_html:
        summary = compute_summary(df, wall_start, wall_end)
        html_name = generate_html_report(
            df=df,
            report_date=report_date,
            output_dir=config.output_dir,
            summary=summary,
            png_path=png_name or None,
        )

    summarize(df, wall_start, wall_end, csv_name, png_name or "N/A")
    if html_name:
        LOGGER.info(f"HTML report saved: {html_name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

