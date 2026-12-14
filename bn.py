import tkinter as tk  
from tkinter import ttk, messagebox, scrolledtext
from scapy.all import AsyncSniffer, PcapWriter, IP, TCP, UDP, ICMP, ARP
import socket
import subprocess
import webbrowser
import base64
from PIL import Image, ImageTk
from tkinter import Tk, PhotoImage
import io
import tempfile
import sys 
import os
import time
import threading
import psutil
import smtplib
from email.mime.text import MIMEText
from email.mime.multipart import MIMEMultipart
from email.mime.base import MIMEBase
from email import encoders
import secrets
import string
import json
import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from collections import defaultdict, deque
import configparser

file_path = ""
sniffing_active = False
ctimestamp = ""
selected_filters = []
filter_var = None
selected_interface = None
packet_stats = defaultdict(int)
anomaly_log = []
incident_reports = []
email_config = {}
high_severity_anomalies = []
SESSION_PASSWORD = None
last_email_alert_time = None
EMAIL_ALERT_COOLDOWN = 300

# =====================================================================
# Anomaly detection engine (no GUI / Scapy dependency -> unit-testable)
#
#   PORT_SCAN        (HIGH)   one source touches many distinct ports in the time window
#   SYN_FLOOD        (HIGH)   one source sends a burst of bare SYN packets in the window
#   ARP_SPOOFING     (HIGH)   an IP address suddenly maps to a different MAC address
#   SUSPICIOUS_PORT  (MEDIUM) traffic to a commonly abused port (Telnet, SMB, RDP, ...)
#   HIGH_TRAFFIC     (MEDIUM) overall packet rate above the configured threshold
# =====================================================================
DEFAULT_THRESHOLDS = {
    "packets_per_second": 100,      # overall traffic rate (averaged over time_window)
    "port_scan_threshold": 20,      # distinct ports from one source inside time_window
    "syn_flood_threshold": 100,     # bare SYNs from one source inside time_window
    "suspicious_ports": [23, 135, 139, 445, 3389, 4444, 5900],
    "time_window": 60,              # seconds
    "alert_dedup_seconds": 60,      # same alert (type + source) is reported once per this period
}

TCP_SYN = 0x02
TCP_ACK = 0x10

_MAX_EVENTS_PER_SOURCE = 5000       # memory guard during floods


def load_thresholds(path="thresholds.json"):
    """Return DEFAULT_THRESHOLDS overridden by values from an optional JSON file."""
    thresholds = dict(DEFAULT_THRESHOLDS)
    if path and os.path.exists(path):
        try:
            with open(path, "r", encoding="utf-8") as f:
                user_values = json.load(f)
            for key, value in user_values.items():
                if key in thresholds:
                    thresholds[key] = value
        except (OSError, ValueError) as exc:
            print(f"Could not read {path}, using defaults: {exc}")
    return thresholds


class AnomalyDetector:
    def __init__(self, thresholds=None):
        self.thresholds = dict(DEFAULT_THRESHOLDS)
        if thresholds:
            self.thresholds.update(thresholds)
        self.unique_ips = set()
        self.reset()

    def reset(self):
        self.unique_ips.clear()
        self._port_events = defaultdict(deque)   # src -> deque[(timestamp, port)]
        self._syn_events = defaultdict(deque)    # src -> deque[timestamp]
        self._packet_times = deque()             # timestamps of every packet seen
        self._arp_table = {}                     # ip -> mac
        self._last_alert = {}                    # (type, key) -> timestamp

    # ------------------------------------------------------------------ helpers
    def _prune(self, events, now, with_ports=False):
        cutoff = now - self.thresholds["time_window"]
        while events and (events[0][0] if with_ports else events[0]) < cutoff:
            events.popleft()

    def _emit(self, atype, severity, key, description, now, **extra):
        """Build an anomaly dict, or None if the same alert was raised recently."""
        last = self._last_alert.get((atype, key))
        if last is not None and now - last < self.thresholds["alert_dedup_seconds"]:
            return None
        self._last_alert[(atype, key)] = now
        anomaly = {
            "type": atype,
            "severity": severity,
            "description": description,
            "timestamp": datetime.fromtimestamp(now).isoformat(timespec="seconds"),
        }
        anomaly.update(extra)
        return anomaly

    # --------------------------------------------------------------- detections
    def inspect_packet(self, src, dst, now, dport=None, tcp_flags=None):
        """Inspect one IP packet. dport/tcp_flags are given only for TCP packets."""
        t = self.thresholds
        found = []
        self.unique_ips.update((src, dst))

        # overall traffic rate
        self._packet_times.append(now)
        self._prune(self._packet_times, now)
        pps = len(self._packet_times) / t["time_window"]
        if pps > t["packets_per_second"]:
            found.append(self._emit(
                "HIGH_TRAFFIC", "MEDIUM", "global",
                f"Unusually high packet rate: {pps:.2f} packets/second", now))

        if dport is not None:
            # port scan: distinct destination ports per source inside the window
            events = self._port_events[src]
            events.append((now, dport))
            if len(events) > _MAX_EVENTS_PER_SOURCE:
                events.popleft()
            self._prune(events, now, with_ports=True)
            ports = {p for _, p in events}
            if len(ports) > t["port_scan_threshold"]:
                found.append(self._emit(
                    "PORT_SCAN", "HIGH", src,
                    f"Port scan detected from {src} - {len(ports)} ports in "
                    f"{t['time_window']}s", now, source=src, destination=dst))

            # SYN flood: bare SYN (SYN set, ACK not set)
            if tcp_flags is not None and (tcp_flags & TCP_SYN) and not (tcp_flags & TCP_ACK):
                syns = self._syn_events[src]
                syns.append(now)
                if len(syns) > _MAX_EVENTS_PER_SOURCE:
                    syns.popleft()
                self._prune(syns, now)
                if len(syns) > t["syn_flood_threshold"]:
                    found.append(self._emit(
                        "SYN_FLOOD", "HIGH", src,
                        f"Possible SYN flood from {src} - {len(syns)} SYN packets in "
                        f"{t['time_window']}s", now, source=src, destination=dst))

            # suspicious destination port
            if dport in t["suspicious_ports"]:
                found.append(self._emit(
                    "SUSPICIOUS_PORT", "MEDIUM", (src, dport),
                    f"Connection to suspicious port {dport}", now,
                    source=src, destination=dst, port=dport))

        return [a for a in found if a]

    def inspect_arp(self, ip, mac, now):
        """Inspect an ARP reply: flag an IP whose MAC address changed."""
        known = self._arp_table.get(ip)
        if known is None:
            self._arp_table[ip] = mac
            return []
        if known != mac:
            anomaly = self._emit(
                "ARP_SPOOFING", "HIGH", ip,
                f"Possible ARP spoofing: {ip} changed from {known} to {mac}",
                now, source=ip)
            self._arp_table[ip] = mac
            return [anomaly] if anomaly else []
        return []

    # ---------------------------------------------------------------- reporting
    def port_scan_view(self, min_ports=1, now=None):
        """Return {source_ip: sorted list of ports seen in the current window}."""
        view = {}
        for src, events in self._port_events.items():
            if now is not None:
                self._prune(events, now, with_ports=True)
            ports = sorted({p for _, p in events})
            if len(ports) >= min_ports:
                view[src] = ports
        return view


def _get_app_dir():
    """Writable folder for data, reports and config (not the current working directory)."""
    base = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, 'frozen', False) else __file__))
    try:
        probe = os.path.join(base, '.write_test')
        with open(probe, 'w') as f:
            f.write('x')
        os.remove(probe)
        return base
    except OSError:
        fallback = os.path.join(os.path.expanduser('~'), 'PacketSniffer')
        os.makedirs(fallback, exist_ok=True)
        return fallback

APP_DIR = _get_app_dir()
DATA_DIR = os.path.join(APP_DIR, 'data')
REPORTS_DIR = os.path.join(APP_DIR, 'reports')
EMAIL_CONFIG_FILE = os.path.join(APP_DIR, 'email_config.ini')

detector = AnomalyDetector(load_thresholds(os.path.join(APP_DIR, 'thresholds.json')))
sniffer = None
pcap_writer = None

network_stats = {
    'total_packets': 0,
    'tcp_packets': 0,
    'udp_packets': 0,
    'icmp_packets': 0,
    'arp_packets': 0,
    'suspicious_packets': 0,
    'unique_ips': detector.unique_ips,
}

protocol_names = {
    1: "ICMP",
    6: "TCP",
    17: "UDP"
}

_dns_cache = {}
_dns_pool = ThreadPoolExecutor(max_workers=4)

def _resolve_domain(ip):
    try:
        _dns_cache[ip] = socket.gethostbyaddr(ip)[0]
    except (OSError, UnicodeError):
        _dns_cache[ip] = ip

def get_domain_name(ip):
    """Return the cached host name, or the IP itself while the lookup runs in the background.
    (A reverse-DNS lookup inside the capture thread can block for seconds and drop packets.)"""
    if ip in _dns_cache:
        return _dns_cache[ip]
    _dns_cache[ip] = ip
    _dns_pool.submit(_resolve_domain, ip)
    return ip

def resource_path(relative_path):
    """Find a bundled file (PyInstaller) or a file next to bn.py, whatever the working directory."""
    base = getattr(sys, '_MEIPASS', None) or APP_DIR
    return os.path.join(base, relative_path)

def generate_random_password(length=16):
    """Generate a secure random password"""
    characters = string.ascii_letters + string.digits + string.punctuation
    password = ''.join(secrets.choice(characters) for _ in range(length))
    return password

def show_password_dialog(title, message, password):
    """Show the session password in a selectable box with a Copy button (also auto-copies it)."""
    win = tk.Toplevel()
    win.title(title)
    win.configure(bg='#1a1a1a')
    win.geometry("480x300")
    win.update_idletasks()
    try:
        win.grab_set()
    except tk.TclError:
        pass

    tk.Label(win, text=message, bg='#1a1a1a', fg='white', font=("Arial", 10),
             wraplength=440, justify=tk.LEFT).pack(padx=20, pady=(20, 10))

    pw_entry = tk.Entry(win, font=("Courier", 14, "bold"), justify='center', width=24,
                        readonlybackground='#2d2d2d', fg='#00FF00')
    pw_entry.insert(0, password)
    pw_entry.config(state='readonly')
    pw_entry.pack(pady=10, ipady=6)

    status = tk.Label(win, text="", bg='#1a1a1a', fg='#00FF00', font=("Arial", 10))
    status.pack()

    def copy_password():
        win.clipboard_clear()
        win.clipboard_append(password)
        win.update()
       

    btn_frame = tk.Frame(win, bg='#1a1a1a')
    btn_frame.pack(pady=15)
    tk.Button(btn_frame, text="Copy Password", bg='#2196F3', fg='white',
              font=("Arial", 11, "bold"), width=15, command=copy_password).pack(side=tk.LEFT, padx=5)
    tk.Button(btn_frame, text="OK", bg='#4CAF50', fg='white',
              font=("Arial", 11, "bold"), width=10, command=win.destroy).pack(side=tk.LEFT, padx=5)

    copy_password()          # already on the clipboard when the dialog opens
    win.wait_window()

def generate_and_email_session_password():
    """Generate random password and email it to user"""
    global SESSION_PASSWORD
    
    config = load_email_config()
    if not config:
        result = messagebox.askyesno(
            "Email Configuration Required",
            "A random password will be generated for this session.\n\n"
            "Do you want to configure email to receive the password?\n\n"
            "(If you select 'No', the password will be displayed on screen)"
        )
        
        if result:
            setup_email_for_password()
            config = load_email_config()
    
    SESSION_PASSWORD = generate_random_password(16)
    
    if config:
        try:
            msg = MIMEMultipart()
            msg['From'] = config['email']
            msg['To'] = config['email']
            msg['Subject'] = f"Packet Sniffer Session Password - {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            
            body = f"""Your Packet Sniffer Session Password
            
===========================================
Session Password: {SESSION_PASSWORD}
===========================================

This password is required to:
- Start packet sniffing
- Stop packet sniffing
- Access security features

Session Started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}

Keep this password secure and do not share it.

This is an auto-generated email from your Network Packet Sniffer application.
"""
            
            msg.attach(MIMEText(body, 'plain'))
            
            server = smtplib.SMTP(config['smtp_server'], config['smtp_port'], timeout=15)
            server.starttls()
            server.login(config['email'], config['password'])
            server.send_message(msg)
            server.quit()
            
            messagebox.showinfo(
                "Password Sent",
                f"A random session password has been sent to:\n{config['email']}\n\n"
                "Please check your email to get the password.\n\n"
                "You will need this password to start sniffing and access features."
            )
            print(f"Session password emailed to {config['email']}")
            
        except Exception as e:
            show_password_dialog(
                "Email Failed",
                f"Failed to send password via email:\n{str(e)}\n\n"
                "Your session password is shown below.",
                SESSION_PASSWORD
            )
            print(f"Failed to email password: {e}")
    else:
        # No email config - show password on screen
        show_password_dialog(
            "Session Password Generated",
            "Your session password is shown below and has been copied to your clipboard.\n"
            "You will need it to start/stop sniffing and access features.",
            SESSION_PASSWORD
        )

def setup_email_for_password():
    """Quick email setup dialog for password delivery"""
    setup_window = tk.Toplevel()
    setup_window.title("Email Configuration")
    setup_window.geometry("500x400")
    setup_window.configure(bg='#1a1a1a')
    setup_window.grab_set()
    
    tk.Label(setup_window, text="📧 Email Configuration for Password Delivery",
            font=("Arial", 14, "bold"), bg='#1a1a1a', fg='white').pack(pady=15)
    
    tk.Label(setup_window, text="Email:", bg='#1a1a1a', fg='white').pack(pady=5)
    email_entry = tk.Entry(setup_window, width=40, font=("Arial", 10))
    email_entry.pack(pady=5)
    
    
    tk.Label(setup_window, text="SMTP Server:", bg='#1a1a1a', fg='white').pack(pady=5)
    smtp_entry = tk.Entry(setup_window, width=40, font=("Arial", 10))
    smtp_entry.insert(0, 'smtp.gmail.com')
    smtp_entry.pack(pady=5)
    
    tk.Label(setup_window, text="SMTP Port:", bg='#1a1a1a', fg='white').pack(pady=5)
    port_entry = tk.Entry(setup_window, width=40, font=("Arial", 10))
    port_entry.insert(0, '587')
    port_entry.pack(pady=5)
    
    def save_config():
        email = email_entry.get()
        password = password_entry.get()
        smtp = smtp_entry.get()
        port = port_entry.get()
        
        if not all([email, password, smtp, port]):
            messagebox.showerror("Error", "Please fill all fields.")
            return
        
        try:
            save_email_config(email, password, smtp, int(port))
            messagebox.showinfo("Success", "Email configuration saved!")
            setup_window.destroy()
        except Exception as e:
            messagebox.showerror("Error", f"Failed to save configuration:\n{str(e)}")
    
    btn_frame = tk.Frame(setup_window, bg='#1a1a1a')
    btn_frame.pack(pady=20)
    
    tk.Button(btn_frame, text="Save & Continue", bg='#4CAF50', fg='white',
             font=("Arial", 11, "bold"), width=15, command=save_config).pack(side=tk.LEFT, padx=5)
    
    tk.Button(btn_frame, text="Skip", bg='#757575', fg='white',
             font=("Arial", 11, "bold"), width=15, command=setup_window.destroy).pack(side=tk.LEFT, padx=5)
    
    setup_window.wait_window()

def authenticate_user(action="access"):
    """Authenticate user with password before critical actions"""
    global SESSION_PASSWORD
    
    if not SESSION_PASSWORD:
        messagebox.showerror("Error", "No session password generated. Please restart the application.")
        return False
    
    auth_window = tk.Toplevel()
    auth_window.title("Authentication Required")
    auth_window.geometry("450x280")
    auth_window.configure(bg='#1a1a1a')
    auth_window.transient()
    auth_window.grab_set()
    
    authenticated = [False]
    
    tk.Label(auth_window, text=f"🔒 Authentication Required", 
            font=("Arial", 14, "bold"), bg='#1a1a1a', fg='white').pack(pady=20)
    
    tk.Label(auth_window, text=f"Enter session password to {action}:", 
            font=("Arial", 11), bg='#1a1a1a', fg='white').pack(pady=10)
    
    password_entry = tk.Entry(auth_window, show='*', font=("Arial", 12), width=25,
                             bg='#2d2d2d', fg='white', insertbackground='white')
    password_entry.pack(pady=10)
    password_entry.focus()
    
    def check_password():
        entered_password = password_entry.get()
        if secrets.compare_digest(entered_password.encode(), SESSION_PASSWORD.encode()):
            authenticated[0] = True
            auth_window.destroy()
        else:
            messagebox.showerror("Authentication Failed", "Incorrect password!\n\nPlease check your email for the session password.")
            password_entry.delete(0, tk.END)
    
    def cancel_auth():
        authenticated[0] = False
        auth_window.destroy()
    
    password_entry.bind('<Return>', lambda e: check_password())
    
    btn_frame = tk.Frame(auth_window, bg='#1a1a1a')
    btn_frame.pack(pady=20)
    
    tk.Button(btn_frame, text="Authenticate", bg='#4CAF50', fg='white',
             font=("Arial", 11, "bold"), width=12, command=check_password).pack(side=tk.LEFT, padx=5)
    
    tk.Button(btn_frame, text="Cancel", bg='#757575', fg='white',
             font=("Arial", 11, "bold"), width=12, command=cancel_auth).pack(side=tk.LEFT, padx=5)
    
    tk.Label(auth_window, text="Check your email for the session password", 
            font=("Arial", 9, "italic"), bg='#1a1a1a', fg='#888').pack(pady=5)
    
    auth_window.wait_window()
    return authenticated[0]

def get_available_interfaces():
    """Get list of available network interfaces"""
    interfaces = []
    try:
        addrs = psutil.net_if_addrs()
        stats = psutil.net_if_stats()
        
        for interface_name, interface_addresses in addrs.items():
            if interface_name in stats and stats[interface_name].isup:
                for addr in interface_addresses:
                    if addr.family == socket.AF_INET:
                        interfaces.append({
                            'name': interface_name,
                            'ip': addr.address,
                            'netmask': addr.netmask
                        })
                        break
    except Exception as e:
        print(f"Error getting interfaces: {e}")
    
    return interfaces

KEY_FILE = os.path.join(APP_DIR, '.sniffer.key')

def _get_cipher():
    """Fernet cipher backed by a local key file (None if 'cryptography' is missing)."""
    try:
        from cryptography.fernet import Fernet
    except ImportError:
        return None
    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, 'rb') as f:
            key = f.read()
    else:
        key = Fernet.generate_key()
        with open(KEY_FILE, 'wb') as f:
            f.write(key)
        try:
            os.chmod(KEY_FILE, 0o600)
        except OSError:
            pass
    return Fernet(key)

def save_email_config(email, password, smtp_server, smtp_port):
    """Save email configuration. The password is encrypted with a local key file."""
    cipher = _get_cipher()
    if cipher:
        stored, scheme = cipher.encrypt(password.encode()).decode(), 'fernet'
    else:
        stored, scheme = base64.b64encode(password.encode()).decode(), 'base64'
    config = configparser.ConfigParser()
    config['EMAIL'] = {
        'email': email,
        'password': stored,
        'scheme': scheme,
        'smtp_server': smtp_server,
        'smtp_port': str(smtp_port)
    }
    with open(EMAIL_CONFIG_FILE, 'w') as configfile:
        config.write(configfile)

def load_email_config():
    """Load email configuration from file (supports older base64-only files)."""
    config = configparser.ConfigParser()
    if os.path.exists(EMAIL_CONFIG_FILE):
        config.read(EMAIL_CONFIG_FILE)
        if 'EMAIL' in config:
            section = config['EMAIL']
            stored = section['password']
            if section.get('scheme', 'base64') == 'fernet':
                cipher = _get_cipher()
                if not cipher:
                    return None
                try:
                    password = cipher.decrypt(stored.encode()).decode()
                except Exception:
                    return None
            else:
                password = base64.b64decode(stored.encode()).decode()
            return {
                'email': section['email'],
                'password': password,
                'smtp_server': section['smtp_server'],
                'smtp_port': int(section['smtp_port'])
            }
    return None

def detect_anomalies(packet):
    """Run the detector on one packet and record any new anomalies."""
    now = time.time()
    anomalies = []

    if packet.haslayer(ARP) and packet[ARP].op == 2:      # ARP reply ("is-at")
        anomalies += detector.inspect_arp(packet[ARP].psrc, packet[ARP].hwsrc, now)

    if packet.haslayer(IP):
        if packet.haslayer(TCP):
            anomalies += detector.inspect_packet(
                packet[IP].src, packet[IP].dst, now,
                dport=packet[TCP].dport, tcp_flags=int(packet[TCP].flags))
        else:
            anomalies += detector.inspect_packet(packet[IP].src, packet[IP].dst, now)

    for anomaly in anomalies:
        anomaly_log.append(anomaly)
        network_stats['suspicious_packets'] += 1
        if anomaly['severity'] == 'HIGH':
            high_severity_anomalies.append(anomaly)
            send_realtime_anomaly_alert(anomaly)
    return anomalies

def _log_packet(packet, anomalies):
    """Append one human-readable entry to the session log (IP packets and ARP)."""
    ts = time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime())
    if packet.haslayer(IP):
        ip = packet[IP]
        sport = dport = None
        if packet.haslayer(TCP):
            sport, dport = packet[TCP].sport, packet[TCP].dport
        elif packet.haslayer(UDP):
            sport, dport = packet[UDP].sport, packet[UDP].dport
        src_text = f"Source IP: {ip.src} ({get_domain_name(ip.src)})"
        dst_text = f"Destination IP: {ip.dst} ({get_domain_name(ip.dst)})"
        if sport is not None:
            src_text += f", Source Port: {sport}"
            dst_text += f", Destination Port: {dport}"
        info = f"Timestamp: {ts}\n{src_text}\n{dst_text}\n"
        info += f"Protocol: {protocol_names.get(ip.proto, 'Unknown')}\n"
    elif packet.haslayer(ARP):
        arp = packet[ARP]
        kind = "reply" if arp.op == 2 else "request"
        info = f"Timestamp: {ts}\nProtocol: ARP {kind}\n{arp.psrc} ({arp.hwsrc}) -> {arp.pdst}\n"
    else:
        return

    if anomalies:
        info += f"ANOMALIES DETECTED: {len(anomalies)}\n"
        for anomaly in anomalies:
            info += f"  - [{anomaly['severity']}] {anomaly['type']}: {anomaly['description']}\n"
    info += "-" * 80 + "\n"

    with open(file_path, 'a', encoding='utf-8') as f:
        f.write(info)

def _handle_packet(packet):
    network_stats['total_packets'] += 1

    if pcap_writer:
        try:
            pcap_writer.write(packet)
        except Exception as e:
            print(f"pcap write failed: {e}")

    anomalies = detect_anomalies(packet)

    if packet.haslayer(ARP):
        network_stats['arp_packets'] += 1
    elif packet.haslayer(IP):
        if packet.haslayer(TCP):
            network_stats['tcp_packets'] += 1
        elif packet.haslayer(UDP):
            network_stats['udp_packets'] += 1
        elif packet.haslayer(ICMP):
            network_stats['icmp_packets'] += 1

    _log_packet(packet, anomalies)

def packet_sniffer(packet):
    """Scapy callback. A bug in handling one packet must never stop the whole capture."""
    try:
        _handle_packet(packet)
    except Exception as e:
        print(f"Packet handling error: {e}")

def _resolve_iface():
    """Interface name Scapy understands, or None (= Scapy's default interface)."""
    if not selected_interface:
        return None
    name = selected_interface['name']
    try:
        from scapy.all import conf
        conf.ifaces.dev_from_name(name)
        return name
    except Exception:
        return None

def start_sniffing():
    global file_path, sniffing_active, ctimestamp, sniffer, pcap_writer

    if sniffing_active:
        messagebox.showwarning("Already Running", "Packet sniffing is already active.")
        return

    if not authenticate_user("start packet sniffing"):
        messagebox.showinfo("Cancelled", "Packet sniffing cancelled.")
        return

    choice = filter_var.get() if filter_var else "All"
    selected_filters[:] = [choice]
    filter_expr = None if choice == "All" else choice

    # fresh statistics for every session so reports match the session log
    for key in ('total_packets', 'tcp_packets', 'udp_packets', 'icmp_packets',
                'arp_packets', 'suspicious_packets'):
        network_stats[key] = 0
    detector.reset()
    anomaly_log.clear()
    high_severity_anomalies.clear()

    timestamp = time.strftime("%Y-%m-%d_%H-%M-%S", time.localtime())
    os.makedirs(DATA_DIR, exist_ok=True)
    new_log = os.path.join(DATA_DIR, f"{timestamp}.txt")
    try:
        open(new_log, 'a', encoding='utf-8').close()
    except OSError as e:
        messagebox.showerror("Error", f"Cannot write to the data folder:\n{DATA_DIR}\n\n{e}")
        return
    file_path = new_log
    ctimestamp = timestamp
    try:
        pcap_writer = PcapWriter(os.path.join(DATA_DIR, f"{timestamp}.pcap"), append=True, sync=True)
    except Exception as e:
        pcap_writer = None
        print(f"Could not create pcap file: {e}")

    iface = _resolve_iface()
    try:
        sniffer = AsyncSniffer(iface=iface, prn=packet_sniffer, filter=filter_expr, store=False)
        sniffer.start()
        # capture errors (no Npcap, no admin rights, bad filter) are raised inside the sniffer thread
        for _ in range(15):
            time.sleep(0.1)
            if getattr(sniffer, 'exception', None) or getattr(sniffer, 'running', False):
                break
        if getattr(sniffer, 'exception', None):
            raise sniffer.exception
    except Exception as e:
        try:
            if sniffer:
                sniffer.stop()
        except Exception:
            pass
        sniffer = None
        if pcap_writer:
            pcap_writer.close()
            pcap_writer = None
        messagebox.showerror("Error", f"Could not start capture:\n{e}\n\n"
                                      "Run as Administrator/root and make sure Npcap/libpcap is installed.")
        return

    sniffing_active = True
    if selected_interface and not iface:
        where = f"the default interface ('{selected_interface['name']}' was not recognised by Scapy)"
    else:
        where = iface or "the default interface"
    messagebox.showinfo("Packet Sniffing", f"Packet sniffing started on {where}.\nFilter: {choice}")

def stop_sniffing():
    global sniffing_active, sniffer, pcap_writer

    if not sniffing_active:
        messagebox.showinfo("Packet Sniffing", "Packet sniffing is not running.")
        return

    if not authenticate_user("stop packet sniffing"):
        messagebox.showinfo("Cancelled", "Action cancelled.")
        return

    try:
        if sniffer:
            sniffer.stop()
    except Exception as e:
        print(f"Error stopping sniffer: {e}")
    sniffer = None
    if pcap_writer:
        try:
            pcap_writer.close()
        except Exception:
            pass
        pcap_writer = None

    sniffing_active = False
    messagebox.showinfo("Packet Sniffing", "Packet sniffing stopped.")

    if high_severity_anomalies:
        send_anomaly_alert_email()

def export_anomalies():
    """Export detected anomalies to CSV and JSON files in ./reports"""
    if not anomaly_log:
        messagebox.showinfo("No Anomalies", "No anomalies to export yet.")
        return
    os.makedirs(REPORTS_DIR, exist_ok=True)
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    json_path = os.path.join(REPORTS_DIR, f"anomalies_{stamp}.json")
    csv_path = os.path.join(REPORTS_DIR, f"anomalies_{stamp}.csv")
    with open(json_path, 'w', encoding='utf-8') as f:
        json.dump(anomaly_log, f, indent=2)
    fields = ['timestamp', 'type', 'severity', 'source', 'destination', 'port', 'description']
    with open(csv_path, 'w', newline='', encoding='utf-8') as f:
        writer = csv.DictWriter(f, fieldnames=fields, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(anomaly_log)
    messagebox.showinfo("Exported", f"Saved:\n{csv_path}\n{json_path}")

def view_logs():
    if file_path and os.path.exists(file_path):
        with open(file_path, 'r', encoding='utf-8', errors='replace') as file:
            content = file.read()
            
        log_window = tk.Toplevel()
        log_window.title("Packet Capture Logs")
        log_window.geometry("1000x700")
        log_window.configure(bg='white')
        
        header = tk.Label(log_window, text="📋 Packet Capture Logs", 
                         font=("Arial", 16, "bold"), bg='white', fg='#2196F3')
        header.pack(pady=10)
        
        text_frame = tk.Frame(log_window)
        text_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
        
        v_scrollbar = tk.Scrollbar(text_frame, orient=tk.VERTICAL)
        v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
        
        h_scrollbar = tk.Scrollbar(text_frame, orient=tk.HORIZONTAL)
        h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
        
        text_area = tk.Text(text_frame, wrap=tk.NONE, 
                           yscrollcommand=v_scrollbar.set,
                           xscrollcommand=h_scrollbar.set,
                           font=("Courier", 10), bg='#f5f5f5', fg='#333')
        text_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
        
        v_scrollbar.config(command=text_area.yview)
        h_scrollbar.config(command=text_area.xview)
        
        if content:
            text_area.insert(1.0, content)
        else:
            text_area.insert(1.0, "No logs available.")
        
        text_area.config(state=tk.DISABLED)
        
        btn_frame = tk.Frame(log_window, bg='white')
        btn_frame.pack(pady=10)
        
        tk.Button(btn_frame, text="Refresh", bg='#4CAF50', fg='white',
                 font=("Arial", 10, "bold"), width=12,
                 command=lambda: refresh_logs(text_area)).pack(side=tk.LEFT, padx=5)
        
        tk.Button(btn_frame, text="Open in Editor", bg='#2196F3', fg='white',
                 font=("Arial", 10, "bold"), width=12,
                 command=lambda: open_path(file_path)).pack(side=tk.LEFT, padx=5)
        
        tk.Button(btn_frame, text="Close", bg='#757575', fg='white',
                 font=("Arial", 10, "bold"), width=12,
                 command=log_window.destroy).pack(side=tk.LEFT, padx=5)
        
        def refresh_logs(text_widget):
            if file_path and os.path.exists(file_path):
                with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                    new_content = f.read()
                text_widget.config(state=tk.NORMAL)
                text_widget.delete(1.0, tk.END)
                text_widget.insert(1.0, new_content if new_content else "No logs available.")
                text_widget.config(state=tk.DISABLED)
    else:
        messagebox.showwarning("No Logs", "No log file found.")

def open_path(path):
    """Open a file or folder with the system default application."""
    path = os.path.abspath(path)
    if sys.platform == "win32":
        os.startfile(path)
    elif sys.platform == "darwin":
        subprocess.call(['open', path])
    else:
        subprocess.call(['xdg-open', path])

def open_data_folder():
    """Open the folder holding the capture logs (.txt) and Wireshark files (.pcap)."""
    os.makedirs(DATA_DIR, exist_ok=True)
    open_path(DATA_DIR)

def show_project_info():
    info_file = resource_path("project_info.html")
    if os.path.exists(info_file):
        webbrowser.open(info_file)
    else:
        messagebox.showwarning("Info", "Project info file not found.")

def generate_incident_report():
    if not file_path or not os.path.exists(file_path):
        messagebox.showwarning("No Data", "No captured data available for report generation.")
        return
    
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    os.makedirs(REPORTS_DIR, exist_ok=True)
    report_filename = os.path.join(REPORTS_DIR, f"incident_report_{timestamp}.txt")
    
    report_content = []
    report_content.append("=" * 80)
    report_content.append("NETWORK SECURITY INCIDENT REPORT")
    report_content.append("=" * 80)
    report_content.append(f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report_content.append(f"Capture Session: {ctimestamp}")
    report_content.append(f"Network Interface: {selected_interface['name'] if selected_interface else 'Default (auto)'}")
    report_content.append("=" * 80)
    report_content.append("")

    report_content.append("EXECUTIVE SUMMARY")
    report_content.append("-" * 80)
    report_content.append(f"Total Packets Captured: {network_stats['total_packets']}")
    report_content.append(f"TCP Packets: {network_stats['tcp_packets']}")
    report_content.append(f"UDP Packets: {network_stats['udp_packets']}")
    report_content.append(f"ICMP Packets: {network_stats['icmp_packets']}")
    report_content.append(f"Suspicious Packets: {network_stats['suspicious_packets']}")
    report_content.append(f"Unique IP Addresses: {len(network_stats['unique_ips'])}")
    report_content.append(f"Anomalies Detected: {len(anomaly_log)}")
    report_content.append("")

    if anomaly_log:
        report_content.append("DETECTED ANOMALIES")
        report_content.append("-" * 80)
        
        high_severity = [a for a in anomaly_log if a['severity'] == 'HIGH']
        medium_severity = [a for a in anomaly_log if a['severity'] == 'MEDIUM']
        
        if high_severity:
            report_content.append(f"\nHIGH SEVERITY INCIDENTS ({len(high_severity)}):")
            for i, anomaly in enumerate(high_severity[:10], 1):
                report_content.append(f"\n  {i}. Type: {anomaly['type']}")
                report_content.append(f"     Time: {anomaly['timestamp']}")
                report_content.append(f"     Description: {anomaly['description']}")
                if 'source' in anomaly:
                    report_content.append(f"     Source: {anomaly['source']}")
        
        if medium_severity:
            report_content.append(f"\nMEDIUM SEVERITY INCIDENTS ({len(medium_severity)}):")
            for i, anomaly in enumerate(medium_severity[:10], 1):
                report_content.append(f"\n  {i}. Type: {anomaly['type']}")
                report_content.append(f"     Time: {anomaly['timestamp']}")
                report_content.append(f"     Description: {anomaly['description']}")
        
        report_content.append("")
    scan_view = detector.port_scan_view(min_ports=detector.thresholds['port_scan_threshold'] // 2)
    if scan_view:
        report_content.append("PORT SCAN ANALYSIS")
        report_content.append("-" * 80)
        for ip, ports in list(scan_view.items())[:10]:
            report_content.append(f"Source IP: {ip}")
            report_content.append(f"Ports Scanned: {len(ports)}")
            report_content.append(f"Port List: {', '.join(map(str, ports[:20]))}")
            report_content.append("")
    
    report_content.append("SECURITY RECOMMENDATIONS")
    report_content.append("-" * 80)
    
    if network_stats['suspicious_packets'] > 0:
        report_content.append("1. IMMEDIATE ACTION REQUIRED:")
        report_content.append("   - Investigate suspicious packet sources")
        report_content.append("   - Review firewall rules")
        report_content.append("   - Consider blocking suspicious IPs")
        report_content.append("")
    
    if any(a['type'] == 'PORT_SCAN' for a in anomaly_log):
        report_content.append("2. PORT SCAN DETECTED:")
        report_content.append("   - Enable port scan detection on firewall")
        report_content.append("   - Implement rate limiting")
        report_content.append("   - Monitor affected systems")
        report_content.append("")
    
    report_content.append("3. GENERAL RECOMMENDATIONS:")
    report_content.append("   - Continue network monitoring")
    report_content.append("   - Update intrusion detection systems")
    report_content.append("   - Review and update security policies")
    report_content.append("")
    
    report_content.append("=" * 80)
    report_content.append("END OF REPORT")
    report_content.append("=" * 80)
    
    report_text = "\n".join(report_content)
    with open(report_filename, 'w', encoding='utf-8') as f:
        f.write(report_text)
    
    show_report_window(report_text, report_filename)

def show_report_window(report_text, filename):
    report_window = tk.Toplevel()
    report_window.title("Incident Report")
    report_window.geometry("900x700")
    report_window.configure(bg='white')
    
    header = tk.Label(report_window, text="Network Security Incident Report", 
                     font=("Arial", 16, "bold"), bg='white', fg='#d32f2f')
    header.pack(pady=10)
    
    text_frame = tk.Frame(report_window)
    text_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    
    scrollbar = tk.Scrollbar(text_frame)
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
    
    text_area = tk.Text(text_frame, wrap=tk.WORD, yscrollcommand=scrollbar.set,
                       font=("Courier", 10), bg='#f5f5f5')
    text_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    scrollbar.config(command=text_area.yview)
    
    text_area.insert(1.0, report_text)
    text_area.config(state=tk.DISABLED)
    
    btn_frame = tk.Frame(report_window, bg='white')
    btn_frame.pack(pady=10)
    
    tk.Button(btn_frame, text="Open File", bg='#4CAF50', fg='white',
             font=("Arial", 10, "bold"), command=lambda: open_path(filename)).pack(side=tk.LEFT, padx=5)
    
    tk.Button(btn_frame, text="Email Report", bg='#2196F3', fg='white',
             font=("Arial", 10, "bold"), command=lambda: email_report_dialog(filename)).pack(side=tk.LEFT, padx=5)
    
    tk.Button(btn_frame, text="Close", bg='#757575', fg='white',
             font=("Arial", 10, "bold"), command=report_window.destroy).pack(side=tk.LEFT, padx=5)

def send_realtime_anomaly_alert(anomaly):
    global last_email_alert_time
    current_time = datetime.now()
    if last_email_alert_time:
        time_diff = (current_time - last_email_alert_time).total_seconds()
        if time_diff < EMAIL_ALERT_COOLDOWN:
            print(f"Email alert cooldown active. Next alert in {EMAIL_ALERT_COOLDOWN - time_diff:.0f} seconds.")
            return
    
    config = load_email_config()
    if not config:
        print("No email configuration found. Skipping real-time anomaly alert.")
        return
    
    msg = MIMEMultipart()
    msg['From'] = config['email']
    msg['To'] = config['email']
    msg['Subject'] = f"🚨 URGENT: High-Severity Network Anomaly Detected - {anomaly['type']}"
    
    body = f"""⚠️ REAL-TIME SECURITY ALERT ⚠️

===========================================
HIGH-SEVERITY NETWORK ANOMALY DETECTED
===========================================

An immediate security threat has been detected in your network traffic.

ANOMALY DETAILS:
-----------------
Type: {anomaly['type']}
Severity: {anomaly['severity']}
Time Detected: {anomaly['timestamp']}
Description: {anomaly['description']}
"""
    
    if 'source' in anomaly:
        body += f"Source IP: {anomaly['source']}\n"
    if 'destination' in anomaly:
        body += f"Destination IP: {anomaly['destination']}\n"
    if 'port' in anomaly:
        body += f"Port: {anomaly['port']}\n"
    
    body += f"\n\nSESSION INFORMATION:\n"
    body += f"Session Started: {ctimestamp}\n"
    body += f"Total Packets Captured: {network_stats['total_packets']}\n"
    body += f"Total Anomalies Detected: {len(anomaly_log)}\n"
    body += f"Suspicious Packets: {network_stats['suspicious_packets']}\n"
    
    body += f"\n\nRECOMMENDED ACTIONS:\n"
    body += f"1. Review the source IP address immediately\n"
    body += f"2. Check firewall logs for related activity\n"
    body += f"3. Consider blocking the source IP if threat is confirmed\n"
    body += f"4. Generate full incident report for detailed analysis\n"
    
    body += f"\n\nThis is an automated alert from your Network Packet Sniffer.\n"
    body += f"Alert sent: {current_time.strftime('%Y-%m-%d %H:%M:%S')}\n"
    body += f"\n⚠️ Please take immediate action to investigate this threat.\n"
    
    msg.attach(MIMEText(body, 'plain'))
    
    def send_email_thread():
        try:
            server = smtplib.SMTP(config['smtp_server'], config['smtp_port'], timeout=15)
            server.starttls()
            server.login(config['email'], config['password'])
            server.send_message(msg)
            server.quit()
            print(f"✅ Real-time anomaly alert sent to {config['email']}")
        except Exception as e:
            print(f"❌ Failed to send real-time alert: {str(e)}")
    
    threading.Thread(target=send_email_thread, daemon=True).start()
    last_email_alert_time = current_time

def send_anomaly_alert_email():
    """Send email summary for all high-severity anomalies when sniffing stops"""
    if not high_severity_anomalies:
        return

    config = load_email_config()
    if not config:
        print("No email configuration found. Skipping anomaly summary email.")
        return

    try:
        msg = MIMEMultipart()
        msg['From'] = config['email']
        msg['To'] = config['email']
        msg['Subject'] = f"Network Security Summary - {len(high_severity_anomalies)} High-Severity Anomalies Detected"

        body = f"High-severity network anomalies detected during packet sniffing session.\n\n"
        body += f"Session Timestamp: {ctimestamp}\n"
        body += f"Total High-Severity Anomalies: {len(high_severity_anomalies)}\n\n"

        for i, anomaly in enumerate(high_severity_anomalies, 1):
            body += f"Anomaly #{i}:\n"
            body += f"  Type: {anomaly['type']}\n"
            body += f"  Time: {anomaly['timestamp']}\n"
            body += f"  Description: {anomaly['description']}\n"
            if 'source' in anomaly:
                body += f"  Source: {anomaly['source']}\n"
            body += "\n"

        body += "Please review the incident report for more details.\n"
        body += f"Generated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"

        msg.attach(MIMEText(body, 'plain'))

        server = smtplib.SMTP(config['smtp_server'], config['smtp_port'], timeout=15)
        server.starttls()
        server.login(config['email'], config['password'])
        server.send_message(msg)
        server.quit()

        print(f"Anomaly summary email sent successfully to {config['email']}.")
        high_severity_anomalies.clear()

    except Exception as e:
        print(f"Failed to send anomaly summary email: {str(e)}")

def email_report_dialog(report_file):
    """Dialog for sending email report"""
    email_window = tk.Toplevel()
    email_window.title("Email Report")
    email_window.geometry("500x650")
    email_window.configure(bg='#1a1a1a')
    
    tk.Label(email_window, text="Send Incident Report via Email", 
            font=("Arial", 14, "bold"), bg='#1a1a1a', fg='white').pack(pady=10)
    
    saved_config = load_email_config()
    
    tk.Label(email_window, text="From Email:", bg='#1a1a1a', fg='white').pack(pady=5)
    from_email = tk.Entry(email_window, width=40, font=("Arial", 10))
    from_email.pack(pady=5)
    if saved_config:
        from_email.insert(0, saved_config['email'])
    
    tk.Label(email_window, text="Email Password:", bg='#1a1a1a', fg='white').pack(pady=5)
    password_frame = tk.Frame(email_window, bg='#1a1a1a')
    password_frame.pack(pady=5)
    
    password_entry = tk.Entry(password_frame, width=30, show='*', font=("Arial", 10))
    password_entry.pack(side=tk.LEFT, padx=5)
    if saved_config:
        password_entry.insert(0, saved_config['password'])
    
    def generate_and_fill_password():
        new_pass = generate_random_password()
        password_entry.delete(0, tk.END)
        password_entry.insert(0, new_pass)
        messagebox.showinfo("Password Generated", f"Random password generated!\n\nPassword: {new_pass}\n\nPlease save this password securely.")
    
    tk.Button(password_frame, text="Generate Random", bg='#FF9800', fg='white',
             command=generate_and_fill_password).pack(side=tk.LEFT)
    
    tk.Label(email_window, text="SMTP Server:", bg='#1a1a1a', fg='white').pack(pady=5)
    smtp_server = tk.Entry(email_window, width=40, font=("Arial", 10))
    smtp_server.pack(pady=5)
    smtp_server.insert(0, saved_config['smtp_server'] if saved_config else 'smtp.gmail.com')
    
    tk.Label(email_window, text="SMTP Port:", bg='#1a1a1a', fg='white').pack(pady=5)
    smtp_port = tk.Entry(email_window, width=40, font=("Arial", 10))
    smtp_port.pack(pady=5)
    smtp_port.insert(0, saved_config['smtp_port'] if saved_config else '587')
    
    tk.Label(email_window, text="To Email:", bg='#1a1a1a', fg='white').pack(pady=5)
    to_email = tk.Entry(email_window, width=40, font=("Arial", 10))
    to_email.pack(pady=5)
    
    tk.Label(email_window, text="Subject:", bg='#1a1a1a', fg='white').pack(pady=5)
    subject = tk.Entry(email_window, width=40, font=("Arial", 10))
    subject.pack(pady=5)
    subject.insert(0, f"Network Security Incident Report - {datetime.now().strftime('%Y-%m-%d')}")
    
    save_config_var = tk.BooleanVar(value=True)
    tk.Checkbutton(email_window, text="Save email configuration", variable=save_config_var,
                  bg='#1a1a1a', fg='white', selectcolor='#333').pack(pady=5)
    
    def send_email():
        try:
            from_addr = from_email.get()
            password = password_entry.get()
            to_addr = to_email.get()
            smtp_srv = smtp_server.get()
            smtp_prt = int(smtp_port.get())
            subj = subject.get()
            
            if not all([from_addr, password, to_addr]):
                messagebox.showerror("Error", "Please fill all required fields.")
                return
            
            if save_config_var.get():
                save_email_config(from_addr, password, smtp_srv, smtp_prt)
            
            msg = MIMEMultipart()
            msg['From'] = from_addr
            msg['To'] = to_addr
            msg['Subject'] = subj
            
            body = f"Please find attached the network security incident report.\n\nGenerated: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            msg.attach(MIMEText(body, 'plain'))
            
            with open(report_file, 'rb') as f:
                part = MIMEBase('application', 'octet-stream')
                part.set_payload(f.read())
                encoders.encode_base64(part)
                part.add_header('Content-Disposition', f'attachment; filename={os.path.basename(report_file)}')
                msg.attach(part)
            
            server = smtplib.SMTP(smtp_srv, smtp_prt, timeout=15)
            server.starttls()
            server.login(from_addr, password)
            server.send_message(msg)
            server.quit()
            
            messagebox.showinfo("Success", "Email sent successfully!")
            email_window.destroy()
            
        except Exception as e:
            messagebox.showerror("Error", f"Failed to send email:\n{str(e)}")
    
    btn_frame = tk.Frame(email_window, bg='#1a1a1a')
    btn_frame.pack(pady=20)
    
    tk.Button(btn_frame, text="Send Email", bg='#4CAF50', fg='white',
             font=("Arial", 12, "bold"), width=12, command=send_email).pack(side=tk.LEFT, padx=5)
    
    tk.Button(btn_frame, text="Cancel", bg='#757575', fg='white',
             font=("Arial", 12, "bold"), width=12, command=email_window.destroy).pack(side=tk.LEFT, padx=5)

def show_statistics():
    """Show network statistics"""
    stats_window = tk.Toplevel()
    stats_window.title("Network Statistics")
    stats_window.geometry("600x500")
    stats_window.configure(bg='white')
    
    tk.Label(stats_window, text="Network Statistics", 
            font=("Arial", 16, "bold"), bg='white').pack(pady=10)
    
    stats_text = f"""
Total Packets: {network_stats['total_packets']}
TCP Packets: {network_stats['tcp_packets']}
UDP Packets: {network_stats['udp_packets']}
ICMP Packets: {network_stats['icmp_packets']}
ARP Packets: {network_stats['arp_packets']}
Suspicious Packets: {network_stats['suspicious_packets']}
Unique IP Addresses: {len(network_stats['unique_ips'])}
Anomalies Detected: {len(anomaly_log)}
Port Scans Detected: {len([a for a in anomaly_log if a['type'] == 'PORT_SCAN'])}
SYN Floods Detected: {len([a for a in anomaly_log if a['type'] == 'SYN_FLOOD'])}
ARP Spoofing Alerts: {len([a for a in anomaly_log if a['type'] == 'ARP_SPOOFING'])}
    """
    
    tk.Label(stats_window, text=stats_text, font=("Courier", 12), 
            bg='white', justify=tk.LEFT).pack(pady=20)
    
    tk.Button(stats_window, text="Close", bg='#757575', fg='white',
             font=("Arial", 10, "bold"), command=stats_window.destroy).pack(pady=10)

def show_anomalies():
    """Show detected anomalies"""
    anomaly_window = tk.Toplevel()
    anomaly_window.title("Detected Anomalies")
    anomaly_window.geometry("900x650")
    anomaly_window.configure(bg='white')
    
    tk.Label(anomaly_window, text="🚨 Detected Network Anomalies", 
            font=("Arial", 16, "bold"), bg='white', fg='#d32f2f').pack(pady=10)
    
    text_frame = tk.Frame(anomaly_window)
    text_frame.pack(fill=tk.BOTH, expand=True, padx=10, pady=10)
    
    v_scrollbar = tk.Scrollbar(text_frame, orient=tk.VERTICAL)
    v_scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
    
    h_scrollbar = tk.Scrollbar(text_frame, orient=tk.HORIZONTAL)
    h_scrollbar.pack(side=tk.BOTTOM, fill=tk.X)
    
    text_area = tk.Text(text_frame, wrap=tk.NONE,
                       yscrollcommand=v_scrollbar.set,
                       xscrollcommand=h_scrollbar.set,
                       font=("Courier", 9), bg='#f5f5f5', fg='#333')
    text_area.pack(side=tk.LEFT, fill=tk.BOTH, expand=True) 
    v_scrollbar.config(command=text_area.yview)
    h_scrollbar.config(command=text_area.xview)
    if anomaly_log:
        for i, anomaly in enumerate(anomaly_log, 1):
            text_area.insert(tk.END, f"\n{'='*70}\n")
            text_area.insert(tk.END, f"Anomaly #{i}\n")
            text_area.insert(tk.END, f"Type: {anomaly['type']}\n")
            text_area.insert(tk.END, f"Severity: {anomaly['severity']}\n")
            text_area.insert(tk.END, f"Time: {anomaly['timestamp']}\n")
            text_area.insert(tk.END, f"Description: {anomaly['description']}\n")
            if 'source' in anomaly:
                text_area.insert(tk.END, f"Source: {anomaly['source']}\n")
    else:
        text_area.insert(1.0, "No anomalies detected yet.")
    
    text_area.config(state=tk.DISABLED)
    
    tk.Button(anomaly_window, text="Close", bg='#757575', fg='white',
             font=("Arial", 10, "bold"), command=anomaly_window.destroy).pack(pady=10)

def select_network_interface():
    """Dialog to select network interface"""
    interfaces = get_available_interfaces()
    
    if not interfaces:
        messagebox.showerror("Error", "No network interfaces found.")
        return
    
    interface_window = tk.Toplevel()
    interface_window.title("Select Network Interface")
    interface_window.geometry("500x400")
    interface_window.configure(bg='#1a1a1a')
    
    tk.Label(interface_window, text="Select Network Interface", 
            font=("Arial", 14, "bold"), bg='#1a1a1a', fg='white').pack(pady=10)
    
    listbox_frame = tk.Frame(interface_window, bg='#1a1a1a')
    listbox_frame.pack(pady=10, padx=20, fill=tk.BOTH, expand=True)
    
    scrollbar = tk.Scrollbar(listbox_frame)
    scrollbar.pack(side=tk.RIGHT, fill=tk.Y)
    
    interface_listbox = tk.Listbox(listbox_frame, yscrollcommand=scrollbar.set,
                                   font=("Courier", 10), bg='#2d2d2d', fg='white',
                                   selectmode=tk.SINGLE, height=10)
    interface_listbox.pack(side=tk.LEFT, fill=tk.BOTH, expand=True)
    scrollbar.config(command=interface_listbox.yview)
    
    for iface in interfaces:
        interface_listbox.insert(tk.END, f"{iface['name']} - {iface['ip']}")
    
    def on_select():
        global selected_interface
        selection = interface_listbox.curselection()
        if selection:
            selected_interface = interfaces[selection[0]]
            messagebox.showinfo("Interface Selected", 
                              f"Selected: {selected_interface['name']}\nIP: {selected_interface['ip']}")
            interface_window.destroy()
        else:
            messagebox.showerror("Error", "Please select an interface.")
    
    btn_frame = tk.Frame(interface_window, bg='#1a1a1a')
    btn_frame.pack(pady=10)
    
    tk.Button(btn_frame, text="Select", bg='#4CAF50', fg='white',
             font=("Arial", 12, "bold"), width=12, command=on_select).pack(side=tk.LEFT, padx=5)
    
    tk.Button(btn_frame, text="Cancel", bg='#757575', fg='white',
             font=("Arial", 12, "bold"), width=12, command=interface_window.destroy).pack(side=tk.LEFT, padx=5)

class PacketSnifferApp:
    def __init__(self, master):
        self.master = master
        master.title("Packet Sniffer")
        master.geometry("900x700")  
        master.resizable(True, True)
        master.configure(bg='black')

        self._build_ui()

    def _build_ui(self):
        main_canvas = tk.Canvas(self.master, bg='black', highlightthickness=0)
        scrollbar = tk.Scrollbar(self.master, orient="vertical", command=main_canvas.yview)
        scrollable_frame = tk.Frame(main_canvas, bg='black')
        self.main_canvas = main_canvas
        self.canvas_window = None
        
        scrollable_frame.bind(
            "<Configure>",
            lambda e: main_canvas.configure(scrollregion=main_canvas.bbox("all"))
        )
        self.canvas_window = main_canvas.create_window((0, 0), window=scrollable_frame, anchor="n")
        main_canvas.configure(yscrollcommand=scrollbar.set)
        
  
        scrollbar.pack(side="right", fill="y")
        main_canvas.pack(side="left", fill="both", expand=True)
     
        def _on_mousewheel(event):
            main_canvas.yview_scroll(int(-1*(event.delta/120)), "units")
        main_canvas.bind_all("<MouseWheel>", _on_mousewheel)
   
        def center_content(event=None):
            canvas_width = main_canvas.winfo_width()
            main_canvas.coords(self.canvas_window, canvas_width//2, 0)
        
        main_canvas.bind("<Configure>", center_content)
        self.master.after(100, center_content)
        container = scrollable_frame
        
        
        btn_project_info = tk.Button(container, text="Project Info", bg="red", fg="white", 
                                     font=("Arial", 10, "bold"), command=show_project_info)
        btn_project_info.pack(pady=10)

        header = tk.Label(container, text="Network Packet Sniffer", 
                         font=("Helvetica", 18, "bold"), bg="black", fg="White")
        header.pack(pady=10)
        subtitle = tk.Label(container, text="With Anomaly Detection", 
                           font=("Arial", 10), bg="black", fg="#00FF00")
        subtitle.pack()
        try:
            image_files = ["network_security_logo.jpeg", "network_security_logo.jpg", 
                          "network_security_logo.png", "supraja_logo.png"]
            
            for image_file in image_files:
                img_path = resource_path(image_file)
                if os.path.exists(img_path):
                    img = Image.open(img_path)
                    img = img.resize((400, 225), Image.Resampling.LANCZOS)
                    photo = ImageTk.PhotoImage(img)
                    img_label = tk.Label(container, image=photo, bg="black")
                    img_label.image = photo
                    img_label.pack(pady=10)
                    break
        except Exception as e:
            print(f"Could not load image: {e}")

        filter_frame = tk.Frame(container, bg="black")
        filter_frame.pack(pady=15)
        
        tk.Label(filter_frame, text="📡 Select Packet Filter", bg="black", fg="white", 
                font=("Arial", 11, "bold")).pack(pady=5)
        
        global filter_var
        filter_var = tk.StringVar(value="All")
        filters = ["All", "tcp port 80", "tcp port 443", "udp", "icmp"]
        filter_combobox = ttk.Combobox(filter_frame, textvariable=filter_var, values=filters,
                                       font=("Arial", 11), width=30, state="readonly")
        filter_combobox.pack(pady=5)
        tk.Label(filter_frame, text="Tip: port-scan and ARP-spoofing detection work best with the 'All' filter",
                 bg="black", fg="#888888", font=("Arial", 9, "italic")).pack()

        control_frame = tk.Frame(container, bg="gray")
        control_frame.pack(pady=15, fill="x", padx=50)

        # First row - Start and Stop buttons (aligned)
        btn_frame1 = tk.Frame(control_frame, bg="gray")
        btn_frame1.pack(pady=5)
        
        tk.Button(btn_frame1, text="Start Sniffing", bg="#4CAF50", fg="white",
                 font=("Arial", 12, "bold"), width=20, command=start_sniffing).pack(side=tk.LEFT, padx=5)
        
        tk.Button(btn_frame1, text="Stop Sniffing", bg="#f44336", fg="white",
                 font=("Arial", 12, "bold"), width=20, command=stop_sniffing).pack(side=tk.LEFT, padx=5)

        # Second row - View Logs, Captured Data, Statistics (aligned)
        btn_frame2 = tk.Frame(control_frame, bg="gray")
        btn_frame2.pack(pady=5)
        
        tk.Button(btn_frame2, text="View Logs", bg="#009688", fg="white",
                 font=("Arial", 11, "bold"), width=18, command=view_logs).pack(side=tk.LEFT, padx=5)
        
        tk.Button(btn_frame2, text="Open Data Folder", bg="#2196F3", fg="white",
                 font=("Arial", 11, "bold"), width=18, command=open_data_folder).pack(side=tk.LEFT, padx=5)
        
        tk.Button(btn_frame2, text="Statistics", bg="#9C27B0", fg="white",
                 font=("Arial", 11, "bold"), width=18, command=show_statistics).pack(side=tk.LEFT, padx=5)

        # Third row - View Anomalies and Generate Report (aligned)
        btn_frame3 = tk.Frame(control_frame, bg="gray")
        btn_frame3.pack(pady=5)
        
        tk.Button(btn_frame3, text="View Anomalies", bg="#FF5722", fg="white",
                 font=("Arial", 11, "bold"), width=18, command=show_anomalies).pack(side=tk.LEFT, padx=5)
        
        tk.Button(btn_frame3, text="Generate Report", bg="#FF9800", fg="white",
                 font=("Arial", 11, "bold"), width=18, command=generate_incident_report).pack(side=tk.LEFT, padx=5)

        tk.Button(btn_frame3, text="Export Anomalies", bg="#009688", fg="white",
                 font=("Arial", 11, "bold"), width=18, command=export_anomalies).pack(side=tk.LEFT, padx=5)
   
        btn_frame4 = tk.Frame(control_frame, bg="gray")
        btn_frame4.pack(pady=5)

        tk.Button(btn_frame4, text="Select Interface", bg="grey", fg="white",
                 font=("Arial", 11, "bold"), width=18, command=select_network_interface).pack(side=tk.LEFT, padx=5)

        status_frame = tk.Frame(container, bg="black")
        status_frame.pack(pady=10, fill="x", padx=20)
        
        tk.Label(status_frame, text="Status Information", bg="black", fg="white",
                font=("Arial", 11, "bold")).pack()
        
        self.status_text = tk.Text(status_frame, height=6, width=90, bg="#1a1a1a", fg="#00FF00",
                                   font=("Courier", 10), state=tk.DISABLED)
        self.status_text.pack(pady=5)
        
     
        self.update_status()
    
    def update_status(self):
        """Update status display"""
        status_info = f"""
Interface: {selected_interface['name'] if selected_interface else 'Default'}
Filter: {filter_var.get() if filter_var else 'All'}
Sniffing: {'Active' if sniffing_active else 'Stopped'}
Total Packets: {network_stats['total_packets']}
Anomalies: {len(anomaly_log)}
Suspicious: {network_stats['suspicious_packets']}
        """
        
        self.status_text.config(state=tk.NORMAL)
        self.status_text.delete(1.0, tk.END)
        self.status_text.insert(1.0, status_info.strip())
        self.status_text.config(state=tk.DISABLED)
        
       
        self.master.after(1000, self.update_status)


if __name__ == '__main__':
    root = tk.Tk()
    root.withdraw()
    
    generate_and_email_session_password()
    
    root.deiconify()
    app = PacketSnifferApp(root)
    root.mainloop()