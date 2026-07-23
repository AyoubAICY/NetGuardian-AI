from scapy.all import sniff , DNS , IP , TCP , UDP , ARP , ICMP
from .network import handle_0x01 , handle_0x03
import subprocess , re , os
from collections import Counter, defaultdict
import netifaces


interface = None

class RouterInfo:
    def __init__(self,interface=interface, filters=None):
        self.interface = interface
        self.filters = filters
    
    #def get_router_ip(self):
        #os_name = os.name
        #if os_name == "posix":
            #router_ip = subprocess.check_output("ip route | grep default | awk '{print $3}'", shell=True).decode().strip()
        #else:
            #router_ip = subprocess.check_output("ipconfig | findstr /i 'Default Gateway'", shell=True).decode().strip().split()[-1]
        #return router_ip
    
    

    def get_router_ip(self):
        try:
        # Get default gateway map for IPv4 (af_inet)
            gateways = netifaces.gateways()
            default_gateway = gateways.get('default', {}).get(netifaces.AF_INET)
            if default_gateway:
                return default_gateway[0]  # Returns IP address string
        except Exception as e:
            print(f"Error retrieving router IP: {e}")
        return None

    def get_router_mac(self, router_ip):
        os_name = os.name
        if os_name == "posix":
            arp_output = subprocess.check_output(f"arp -n {router_ip}", shell=True).decode()
            match = re.search(r'(([0-9A-Fa-f]{2}[:\-]){5}([0-9A-Fa-f]{2}))', arp_output)
            return match.group(1) if match else None
        else:
            arp_output = subprocess.check_output(f"arp -a {router_ip}", shell=True).decode()
            match = re.search(r'(([0-9A-Fa-f]{2}[:\-]){5}([0-9A-Fa-f]{2}))', arp_output)
            return match.group(1) if match else None

    def calculate_packet_rate(self, packets):
        bd = handle_0x01()
        bandwidth_mbps = bd[0] if bd else 100
        return handle_0x03(bandwidth_mbps,len(packets))

    def calculate_bytes_rate(self, packets):
        total_bytes = sum(len(p) for p in packets)
        timestamp_start = packets[0].time
        timestamp_end = packets[-1].time
        duration_seconds = timestamp_end - timestamp_start
        return total_bytes / duration_seconds if duration_seconds > 0 else 0

    def calculate_outgoing_ratio(self, packets, router_ip):
        outgoing_packets = [p for p in packets if p[0][1].dst == router_ip]
        return len(outgoing_packets) / len(packets) if packets else 0

    def check_dns_change(self, packets):
        dns_server = set()
        if packets.haslayer(DNS):
            for pkt in packets[DNS]:
                if pkt[DNS].qd:
                    dns_server.add(pkt[DNS].qd.qname.decode())
        return len(dns_server) > 1

    def count_connected_devices(self, packets, router_ip):
        if packets.haslayer(IP):
            ip_addresses = set()
            for pkt in packets[IP]:
                if pkt[IP].src != router_ip:
                    ip_addresses.add(pkt[IP].src)
                if pkt[IP].dst != router_ip:
                    ip_addresses.add(pkt[IP].dst)
            return len(ip_addresses)

    def detect_port_scanning(self, packets):
        """Detect potential port scanning attempts - multiple ports accessed from same IP"""
        port_attempts = defaultdict(set)
        for pkt in packets:
            if pkt.haslayer(TCP):
                src_ip = pkt[IP].src
                dst_port = pkt[TCP].dport
                port_attempts[src_ip].add(dst_port)
        
        # Flag if single IP scans more than 5 ports
        suspicious_ips = {ip: len(ports) for ip, ports in port_attempts.items() if len(ports) > 5}
        return len(suspicious_ips) > 0, suspicious_ips

    def detect_ddos_patterns(self, packets):
        """Detect DDoS attack patterns - abnormal packet rates and spike detection"""
        if len(packets) < 2:
            return False, 0
        
        timestamp_start = packets[0].time
        timestamp_end = packets[-1].time
        duration = timestamp_end - timestamp_start if timestamp_end > timestamp_start else 1
        
        packet_rate = len(packets) / duration
        threshold = 100  # packets per second threshold
        
        # Check for unusual packet patterns from same source
        src_ips = [pkt[IP].src for pkt in packets if pkt.haslayer(IP)]
        ip_counts = Counter(src_ips)
        max_packets_from_single_ip = max(ip_counts.values()) if ip_counts else 0
        
        is_ddos = packet_rate > threshold or max_packets_from_single_ip > 50
        return is_ddos, packet_rate

    def detect_arp_spoofing(self, packets):
        """Detect ARP spoofing attempts - duplicate MAC addresses for same IP"""
        arp_table = {}
        suspicious_arp = False
        
        for pkt in packets:
            if pkt.haslayer(ARP):
                src_ip = pkt[ARP].psrc
                src_mac = pkt[ARP].hwsrc
                
                if src_ip in arp_table:
                    if arp_table[src_ip] != src_mac:
                        suspicious_arp = True
                else:
                    arp_table[src_ip] = src_mac
        
        return suspicious_arp, len(arp_table)

    def detect_dns_tunneling(self, packets):
        """Detect DNS tunneling - excessive DNS queries or suspicious queries"""
        dns_queries = []
        query_domains = Counter()
        
        for pkt in packets:
            if pkt.haslayer(DNS):
                dns_queries.append(pkt)
                if pkt[DNS].qd:
                    try:
                        domain = pkt[DNS].qd.qname.decode()
                        query_domains[domain] += 1
                    except:
                        pass
        
        # Flag if > 20% of packets are DNS or single domain queried excessively
        dns_ratio = len(dns_queries) / len(packets) if packets else 0
        max_domain_queries = max(query_domains.values()) if query_domains else 0
        
        is_suspicious = dns_ratio > 0.2 or max_domain_queries > 10
        return is_suspicious, len(dns_queries)

    def detect_brute_force_attempts(self, packets):
        """Detect brute force attacks - repeated connection attempts from same IP to same port"""
        connection_attempts = defaultdict(lambda: defaultdict(int))
        
        for pkt in packets:
            if pkt.haslayer(TCP):
                src_ip = pkt[IP].src
                dst_port = pkt[TCP].dport
                # TCP SYN flag = 0x02
                if pkt[TCP].flags & 0x02:
                    connection_attempts[src_ip][dst_port] += 1
        
        # Flag if single IP makes > 10 connection attempts to same port
        brute_force_detected = False
        suspicious_attempts = {}
        for src_ip, ports in connection_attempts.items():
            for port, count in ports.items():
                if count > 10:
                    brute_force_detected = True
                    suspicious_attempts[f"{src_ip}:{port}"] = count
        
        return brute_force_detected, suspicious_attempts

    def detect_packet_fragmentation_anomalies(self, packets):
        """Detect unusual packet fragmentation - indicator of evasion techniques"""
        fragmented_packets = 0
        
        for pkt in packets:
            if pkt.haslayer(IP):
                # MF flag (More Fragments) = 0x2000
                if pkt[IP].flags & 0x2000 or pkt[IP].frag > 0:
                    fragmented_packets += 1
        
        fragmentation_ratio = fragmented_packets / len(packets) if packets else 0
        is_suspicious = fragmentation_ratio > 0.1  # > 10% fragments is suspicious
        
        return is_suspicious, fragmentation_ratio

    def detect_unusual_traffic_ratio(self, packets, router_ip):
        """Detect unusual incoming/outgoing traffic ratio"""
        incoming = 0
        outgoing = 0
        
        for pkt in packets:
            if pkt.haslayer(IP):
                if pkt[IP].dst == router_ip:
                    incoming += 1
                elif pkt[IP].src == router_ip:
                    outgoing += 1
        
        total = incoming + outgoing
        if total == 0:
            return False, 0.5
        
        incoming_ratio = incoming / total
        # Flag if extremely one-sided (< 20% or > 80% in one direction)
        is_suspicious = incoming_ratio < 0.2 or incoming_ratio > 0.8
        
        return is_suspicious, incoming_ratio

    def detect_icmp_anomalies(self, packets):
        """Detect ICMP flood or unusual ICMP patterns"""
        icmp_packets = 0
        
        for pkt in packets:
            if pkt.haslayer(ICMP):
                icmp_packets += 1
        
        icmp_ratio = icmp_packets / len(packets) if packets else 0
        is_suspicious = icmp_ratio > 0.2  # > 20% ICMP is suspicious
        
        return is_suspicious, icmp_packets


    def sniff_packets(self):
        packets = sniff(iface=self.interface, filter=self.filters, count=100)
        
        router_ip = self.get_router_ip()
        router_mac = self.get_router_mac(router_ip)
        packet_rate = self.calculate_packet_rate(packets)
        bytes_rate = self.calculate_bytes_rate(packets)
        outgoing_ratio = self.calculate_outgoing_ratio(packets, router_ip)
        dns_changed = self.check_dns_change(packets)
        num_connected_devices = self.count_connected_devices(packets, router_ip)

        
        port_scan_detected, scan_details = self.detect_port_scanning(packets)
        ddos_detected, ddos_rate = self.detect_ddos_patterns(packets)
        arp_spoof_detected, arp_table_size = self.detect_arp_spoofing(packets)
        dns_tunnel_detected, dns_query_count = self.detect_dns_tunneling(packets)
        brute_force_detected, brute_force_details = self.detect_brute_force_attempts(packets)
        fragmentation_detected, frag_ratio = self.detect_packet_fragmentation_anomalies(packets)
        unusual_ratio_detected, incoming_ratio = self.detect_unusual_traffic_ratio(packets, router_ip)
        icmp_anomaly_detected, icmp_count = self.detect_icmp_anomalies(packets)

        # Overall threat level
        threat_indicators = sum([
            port_scan_detected,
            ddos_detected,
            arp_spoof_detected,
            dns_tunnel_detected,
            brute_force_detected,
            fragmentation_detected,
            unusual_ratio_detected,
            icmp_anomaly_detected
        ])
        threat_level = min(threat_indicators / 8.0, 1.0)  # Normalize to 0-1
        
        payload_router = {
            "router": {
                # Basic Router Info
                "router_ip": router_ip,
                "router_mac": router_mac,

                # Traffic Metrics
                "router_packet_rate": packet_rate,
                "router_bytes_rate": bytes_rate,
                "router_outgoing_ratio": outgoing_ratio,

                # Network Status
                "dns_changed": dns_changed,
                "num_connected_devices": num_connected_devices,

                # Cyber Attack Detection Features
                "security": {
                    "port_scan_detected": port_scan_detected,
                    "port_scan_details": scan_details,
                    
                    "ddos_detected": ddos_detected,
                    "ddos_packet_rate": ddos_rate,
                    
                    "arp_spoofing_detected": arp_spoof_detected,
                    "arp_table_size": arp_table_size,
                    
                    "dns_tunneling_detected": dns_tunnel_detected,
                    "dns_query_count": dns_query_count,
                    
                    "brute_force_detected": brute_force_detected,
                    "brute_force_details": brute_force_details,
                    
                    "packet_fragmentation_anomaly": fragmentation_detected,
                    "fragmentation_ratio": frag_ratio,
                    
                    "unusual_traffic_ratio": unusual_ratio_detected,
                    "incoming_traffic_ratio": incoming_ratio,
                    
                    "icmp_anomaly_detected": icmp_anomaly_detected,
                    "icmp_packet_count": icmp_count,
                    
                    "overall_threat_level": threat_level
                }
            }
        }
        
        return payload_router
