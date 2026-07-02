# NetGuardian-AI
from scapy.all import sniff, IP, TCP, UDP, ICMP, DNS
import os
import subprocess
import re
from datetime import datetime
from collections import Counter, defaultdict
import struct

def handle_0x01():
    os_name = os.name

    if os_name == "nt" :
        output = subprocess.getoutput("netsh wlan show interfaces")

        if re.search(r'802\.11ax', output):
            wifi_type = "WiFi 6 (802.11ax)"
        elif re.search(r'802\.11ac', output):
            wifi_type = "WiFi 5 (802.11ac)"
        elif re.search(r'802\.11n', output):
            wifi_type = "WiFi 4 (802.11n)"
        elif re.search(r'802\.11g', output):
            wifi_type = "WiFi 3 (802.11g)"
        elif re.search(r'802\.11b', output):
            wifi_type = "WiFi 1 (802.11b)"
        else:
            wifi_type = "Unknown or legacy WiFi"

        match = re.search(r'bitrate[: ]+([\d\.]+)\s*MBit/s', output)
        

        if match  or wifi_type:
            return [float(match.group(1)) , wifi_type , output]

    elif os_name == "posix" :
        output = subprocess.getoutput("iw dev wlan0 link")

        if re.search(r'\bHE\b', output):
            wifi_type = "WiFi 6 (802.11ax)"
        elif re.search(r'\bVHT\b', output):
            wifi_type = "WiFi 5 (802.11ac)"
        elif re.search(r'\bHT\b', output):
            wifi_type = "WiFi 4 (802.11n)"
        elif re.search(r'\bERP\b', output) or re.search(r'802\.11g', output):
            wifi_type = "WiFi 3 (802.11g)"
        elif re.search(r'802\.11b', output):
            wifi_type = "WiFi 1 (802.11b)"
        else:
            wifi_type = "Unknown or legacy WiFi"

        match = re.search(r'Receive rate.*?:\s*(\d+)', output)
        
        if match:
            return [float(match.group(1)) , wifi_type , output]
    else :
        output = "Unknown"
        return output



internal_ranges = [
    re.compile(r'^10\.'),                 
    re.compile(r'^192\.168\.'),           
    re.compile(r'^172\.(1[6-9]|2[0-9]|3[0-1])\.'),  
]

def is_internal(ip):
    return any(r.match(ip) for r in internal_ranges)

internal_count = 0
external_count = 0
def handle_0x02(src_ips , dst_ips):
    global internal_count , external_count
    for ip in src_ips :
        if is_internal(ip) == ip:
            internal_count += 1
        else :
            external_count += 1
    return [internal_count,external_count]



def handle_0x03(bandwidth_mbps, packet_size=1500):
    throughput_bps = (bandwidth_mbps * 1e6) / 8  
    return throughput_bps / packet_size


class Network_Features:
    def __init__(self, filters=None, iface=None):
        self.filters = filters
        self.iface = iface
    
    def detect_data_exfiltration(self, packets_summary, bytes_total, src_ips, dst_ips):
        """Detect suspicious data exfiltration - unusually large data transfers to external IPs"""
        exfiltration_risk = 0
        suspicious_transfers = {}
        
        if not bytes_total or len(bytes_total) == 0:
            return False, 0, {}
        
        avg_bytes = sum(bytes_total) / len(bytes_total)
        threshold = avg_bytes * 3  # 3x average is suspicious
        
        for i, (src, dst) in enumerate(zip(src_ips, dst_ips)):
            if i < len(bytes_total):
                if bytes_total[i] > threshold and not is_internal(dst):
                    exfiltration_risk += 1
                    suspicious_transfers[f"{src}->{dst}"] = bytes_total[i]
        
        return exfiltration_risk > 0, exfiltration_risk, suspicious_transfers

    def detect_protocol_anomalies(self, packets_summary):
        """Detect unusual protocol combinations and anomalies"""
        unusual_patterns = []
        
        for p in packets_summary:
            # Check for ICMP with data payload (Covert Channel)
            if re.search(r'ICMP.*echo\s+\w{10,}', p):
                unusual_patterns.append("ICMP_COVERT_CHANNEL")
            
            # Check for DNS with unusually large payload (DNS Exfiltration)
            if re.search(r'DNS.*\d{1000,}', p):
                unusual_patterns.append("DNS_EXFILTRATION")
            
            # Check for TCP with no flags set (anomalous)
            if re.search(r'TCP.*seq=\d+.*ack=\d+.*flags=0x00', p):
                unusual_patterns.append("TCP_NO_FLAGS")
            
            # Check for fragmented UDP (unusual)
            if re.search(r'Fragment.*UDP', p):
                unusual_patterns.append("UDP_FRAGMENTATION")
        
        return len(unusual_patterns) > 0, unusual_patterns

    def detect_port_anomalies(self, packets_summary):
        """Detect anomalous port usage patterns"""
        port_usage = defaultdict(int)
        anomalies = []
        
        for p in packets_summary:
            # Extract port numbers
            ports = re.findall(r':(\d{4,5})\b', p)
            for port in ports:
                port_num = int(port)
                port_usage[port_num] += 1
        
        # Flag non-standard ports with high traffic
        for port, count in port_usage.items():
            if port > 1024 and count > 10:  # High port with unusual traffic
                anomalies.append(f"port_{port}_high_traffic")
            elif port in [23, 69, 135, 445]:  # Known vulnerable ports
                anomalies.append(f"port_{port}_vulnerable_detected")
        
        return len(anomalies) > 0, anomalies

    def detect_ttl_anomalies(self, packets_summary):
        """Detect TTL anomalies - indicator of routing manipulation or spoofing"""
        ttl_values = []
        anomalies = []
        
        for p in packets_summary:
            ttl_match = re.search(r'ttl=(\d+)', p)
            if ttl_match:
                ttl_values.append(int(ttl_match.group(1)))
        
        if len(ttl_values) > 5:
            avg_ttl = sum(ttl_values) / len(ttl_values)
            # Flag unusual TTL values (spoofing indicator)
            for ttl in ttl_values:
                if abs(ttl - avg_ttl) > 50:  # Significant deviation
                    anomalies.append(f"suspicious_ttl_{ttl}")
        
        return len(anomalies) > 0, anomalies

    def detect_data_entropy_anomalies(self, packets_summary):
        """Detect high-entropy payloads - indicator of encryption/encoding"""
        encrypted_packets = 0
        
        for p in packets_summary:
            # Look for hex patterns indicating encrypted/random data
            if re.search(r'0x[0-9a-f]{40,}|\\x[0-9a-f]{20,}', p):
                encrypted_packets += 1
        
        encryption_ratio = encrypted_packets / len(packets_summary) if packets_summary else 0
        
        return encryption_ratio > 0.3, encryption_ratio

    def detect_connection_state_anomalies(self, packets_summary):
        """Detect connection state anomalies - SYN floods, RST storms, etc."""
        flags_detected = defaultdict(int)
        anomalies = []
        
        for p in packets_summary:
            if 'SYN' in p:
                flags_detected['SYN'] += 1
            if 'RST' in p:
                flags_detected['RST'] += 1
            if 'FIN' in p:
                flags_detected['FIN'] += 1
            if 'ACK' in p:
                flags_detected['ACK'] += 1
        
        total_flags = sum(flags_detected.values())
        
        # Detect SYN flood
        if flags_detected['SYN'] > total_flags * 0.6:
            anomalies.append("SYN_FLOOD")
        
        # Detect RST flood
        if flags_detected['RST'] > total_flags * 0.5:
            anomalies.append("RST_FLOOD")
        
        # Detect FIN flood
        if flags_detected['FIN'] > total_flags * 0.5:
            anomalies.append("FIN_FLOOD")
        
        return len(anomalies) > 0, anomalies

    def detect_ip_reputation_anomalies(self, src_ips, dst_ips):
        """Detect suspicious IP patterns - rapid IP cycling, geographic anomalies"""
        ip_frequency = Counter(src_ips)
        anomalies = []
        
        # Detect rapid IP cycling (spoofing/botnet)
        unique_ips_per_packet = len(ip_frequency)
        total_packets = len(src_ips)
        
        if unique_ips_per_packet > total_packets * 0.7:  # Too many unique IPs
            anomalies.append("RAPID_IP_CYCLING")
        
        # Detect reserved/private IP anomalies
        reserved_ranges = [
            (r'^127\.', "LOOPBACK"),
            (r'^169\.254\.', "LINK_LOCAL"),
            (r'^255\.', "BROADCAST"),
            (r'^0\.', "THIS_NETWORK"),
        ]
        
        for ip in src_ips:
            for pattern, name in reserved_ranges:
                if re.match(pattern, ip):
                    anomalies.append(f"RESERVED_IP_{name}_{ip}")
        
        return len(anomalies) > 0, anomalies

    def detect_network_scan_patterns(self, src_ips, dst_ips):
        """Detect network scanning patterns - sequential IPs, port scanning"""
        scan_patterns = []
        
        # Check for sequential IP addresses (network scanning)
        dst_ip_nums = []
        for ip in dst_ips:
            try:
                parts = ip.split('.')
                ip_num = int(parts[0]) * 256**3 + int(parts[1]) * 256**2 + int(parts[2]) * 256 + int(parts[3])
                dst_ip_nums.append(ip_num)
            except:
                pass
        
        if len(dst_ip_nums) > 10:
            dst_ip_nums.sort()
            sequential_count = 0
            for i in range(len(dst_ip_nums) - 1):
                if dst_ip_nums[i+1] - dst_ip_nums[i] < 256:  # Within same subnet
                    sequential_count += 1
            
            if sequential_count > len(dst_ip_nums) * 0.6:
                scan_patterns.append("NETWORK_SCAN_DETECTED")
        
        # Check for single source to many destinations
        src_ip_count = Counter(src_ips)
        for src, count in src_ip_count.items():
            if count > 20 and len(set(dst_ips)) > 10:
                scan_patterns.append(f"HORIZONTAL_SCAN_FROM_{src}")
        
        return len(scan_patterns) > 0, scan_patterns
    def sniffNet(self):
        timestamp_start = datetime.now()
        
        output = handle_0x01()
        interface_name = self.iface
        
        # Capture actual packet objects, not just summaries
        sniff_kwargs = {"filter": self.filters, "count": 100, "store": True}
        if interface_name:
            sniff_kwargs["iface"] = interface_name
        captured_packets = sniff(**sniff_kwargs)
        packets = [p.summary() for p in captured_packets]
        
        timestamp_end = datetime.now()
        
        # Calculate packet rate using actual packet count
        packet_count = len(packets)
        
        # Calculate bytes from actual packet objects
        bytes_total = []
        tcp_count = 0
        icmp_count = 0
        udp_count = 0
        
        for pkt in captured_packets:
            bytes_total.append(len(pkt))
            if pkt.haslayer(TCP):
                tcp_count += 1
            elif pkt.haslayer(ICMP):
                icmp_count += 1
            elif pkt.haslayer(UDP):
                udp_count += 1
        
        avg_packet_size = sum(bytes_total) / packet_count if packet_count > 0 else 0
        
        tcp_ratio = tcp_count / packet_count if packet_count > 0 else 0
        icmp_ratio = icmp_count / packet_count if packet_count > 0 else 0
        udp_ratio = udp_count / packet_count if packet_count > 0 else 0
        
        bandwidth_mbps = output[0] if output and len(output) > 0 else 100
        packet_rate = handle_0x03(bandwidth_mbps, packet_count)

        src_ips = []
        dst_ips = []
        dns_count = 0
        http_count = 0
        https_count = 0
        parsed_packets = 0
        
        for p in packets:
            match = re.search(r'(\d+\.\d+\.\d+\.\d+).*?>\s*(\d+\.\d+\.\d+\.\d+)', p)
            if match:
                src_ip = match.group(1)
                dst_ip = match.group(2)
                src_ips.append(src_ip)
                dst_ips.append(dst_ip)
                parsed_packets += 1
            
            if re.search(r':53\b', p) or re.search(r'> \d+\.\d+\.\d+\.\d+\.53', p):
                dns_count += 1
            if re.search(r':80\b', p) or re.search(r'> \d+\.\d+\.\d+\.\d+\.80', p):
                http_count += 1
            if re.search(r':443\b', p) or re.search(r'> \d+\.\d+\.\d+\.\d+\.443', p):
                https_count += 1

        traffic_ratio = handle_0x02(src_ips, dst_ips)
        
        packet_loss_percentage = ((packet_count - parsed_packets) / packet_count * 100) if packet_count > 0 else 0
        capture_duration = (timestamp_end - timestamp_start).total_seconds()

        # Cyber Attack Detection Analysis
        exfiltration_detected, exfil_count, exfil_transfers = self.detect_data_exfiltration(packets, bytes_total, src_ips, dst_ips)
        protocol_anomaly_detected, protocol_anomalies = self.detect_protocol_anomalies(packets)
        port_anomaly_detected, port_anomalies = self.detect_port_anomalies(packets)
        ttl_anomaly_detected, ttl_anomalies = self.detect_ttl_anomalies(packets)
        encryption_detected, encryption_ratio = self.detect_data_entropy_anomalies(packets)
        connection_anomaly_detected, connection_anomalies = self.detect_connection_state_anomalies(packets)
        ip_reputation_anomaly_detected, ip_anomalies = self.detect_ip_reputation_anomalies(src_ips, dst_ips)
        network_scan_detected, scan_patterns = self.detect_network_scan_patterns(src_ips, dst_ips)

        # Calculate overall network threat score
        threat_indicators = sum([
            exfiltration_detected,
            protocol_anomaly_detected,
            port_anomaly_detected,
            ttl_anomaly_detected,
            connection_anomaly_detected,
            ip_reputation_anomaly_detected,
            network_scan_detected
        ])
        network_threat_level = min(threat_indicators / 7.0, 1.0)  # Normalize to 0-1

        payload_net = {
            "packet_count": packet_count,
            "bytes_total": bytes_total,
            "packet_rate": packet_rate,
            "avg_packet_size": avg_packet_size,

            "tcp_ratio": tcp_ratio,
            "udp_ratio": udp_ratio,
            "icmp_ratio": icmp_ratio,

            "unique_src_ips": src_ips,
            "unique_dst_ips": dst_ips,

            "internal_traffic_ratio": traffic_ratio[0],
            "external_traffic_ratio": traffic_ratio[1],
            
            "timestamp_start": timestamp_start.isoformat(),
            "timestamp_end": timestamp_end.isoformat(),
            "capture_duration_seconds": capture_duration,
            "packet_loss_percentage": packet_loss_percentage,
            "dns_traffic_count": dns_count,
            "http_traffic_count": http_count,
            "https_traffic_count": https_count,

            # Cyber Attack Detection Features
            "security": {
                "data_exfiltration_detected": exfiltration_detected,
                "exfiltration_count": exfil_count,
                "suspicious_transfers": exfil_transfers,

                "protocol_anomalies_detected": protocol_anomaly_detected,
                "protocol_anomalies": protocol_anomalies,

                "port_anomalies_detected": port_anomaly_detected,
                "port_anomalies": port_anomalies,

                "ttl_anomalies_detected": ttl_anomaly_detected,
                "ttl_anomalies": ttl_anomalies,

                "high_entropy_data_detected": encryption_detected,
                "encryption_ratio": encryption_ratio,

                "connection_state_anomalies_detected": connection_anomaly_detected,
                "connection_anomalies": connection_anomalies,

                "ip_reputation_anomalies_detected": ip_reputation_anomaly_detected,
                "ip_anomalies": ip_anomalies,

                "network_scan_patterns_detected": network_scan_detected,
                "scan_patterns": scan_patterns,

                "overall_network_threat_level": network_threat_level
            }
        }
        
        return payload_net
