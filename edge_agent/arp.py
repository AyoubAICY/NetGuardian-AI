from scapy.all import sniff, ARP, IP
import subprocess
import os
from collections import Counter, defaultdict
from datetime import datetime
import netifaces

class ARPMonitor:
    def __init__(self):
        self.router_ip = self.get_router_ip()
        self.router_mac = self.get_router_mac(self.router_ip)
        self.arp_table = {}  # Track IP-MAC mappings

    def get_router_ip(self):
        try:
        # Get default gateway map for IPv4 (af_inet)
            gateways = netifaces.gateways()
            default_gateway = gateways.get('default', {}).get(netifaces.AF_INET)
            if default_gateway:
                return default_gateway[0]  # Returns IP address string
        except Exception as e:
            print(f"Error retrieving router IP: {e}")
        return " "
        #"""Get router IP address"""
        #os_name = os.name
        #try:
            #if os_name == "posix":
                #output = subprocess.check_output("ip route | grep default | awk '{print $3}'", shell=True).decode().strip()
            #else:
                #output = subprocess.check_output("ipconfig | findstr /i 'Default Gateway'", shell=True).decode().strip().split()[-1]
            #return output
        #except:
            #return "192.168.1.1"

    def get_router_mac(self, router_ip):
        """Get router MAC address"""
        os_name = os.name
        try:
            if os_name == "posix":
                arp_output = subprocess.check_output(f"arp -n {router_ip}", shell=True).decode()
            else:
                arp_output = subprocess.check_output(f"arp -a {router_ip}", shell=True).decode()
            
            import re
            match = re.search(r'(([0-9A-Fa-f]{2}[:\-]){5}([0-9A-Fa-f]{2}))', arp_output)
            return match.group(1) if match else None
        except:
            return None

    def get_arp_request_rate(self, packets):
        """Calculate ARP request rate"""
        if not packets:
            return 0
        
        arp_requests = [p for p in packets if p.haslayer(ARP) and p[ARP].op == 1]
        if len(packets) > 0:
            duration = packets[-1].time - packets[0].time if packets[-1].time != packets[0].time else 1
            return len(arp_requests) / duration
        return 0

    def get_arp_reply_rate(self, packets):
        """Calculate ARP reply rate"""
        if not packets:
            return 0
        
        arp_replies = [p for p in packets if p.haslayer(ARP) and p[ARP].op == 2]
        if len(packets) > 0:
            duration = packets[-1].time - packets[0].time if packets[-1].time != packets[0].time else 1
            return len(arp_replies) / duration
        return 0

    def detect_ip_mac_changes(self, packets):
        """Detect IP-MAC binding changes (spoofing indicator)"""
        ip_mac_mapping = {}
        changes_detected = False
        change_count = 0

        for pkt in packets:
            if pkt.haslayer(ARP):
                arp_pkt = pkt[ARP]
                if arp_pkt.op in [1, 2]:  # ARP request or reply
                    ip = arp_pkt.psrc
                    mac = arp_pkt.hwsrc
                    
                    if ip in ip_mac_mapping:
                        if ip_mac_mapping[ip] != mac:
                            changes_detected = True
                            change_count += 1
                    ip_mac_mapping[ip] = mac

        return changes_detected, change_count, ip_mac_mapping

    def detect_arp_spoofing(self, packets):
        """Detect ARP spoofing attacks"""
        spoofing_detected = False
        suspicious_ips = []
        
        ip_mac_mapping = {}
        for pkt in packets:
            if pkt.haslayer(ARP):
                arp_pkt = pkt[ARP]
                ip = arp_pkt.psrc
                mac = arp_pkt.hwsrc
                
                if ip in ip_mac_mapping:
                    if ip_mac_mapping[ip] != mac:
                        spoofing_detected = True
                        suspicious_ips.append(f"{ip} ({mac})")
                ip_mac_mapping[ip] = mac
        
        return spoofing_detected, suspicious_ips

    def detect_arp_flooding(self, packets):
        """Detect ARP flood attacks - excessive ARP requests"""
        if not packets:
            return False, 0
        
        arp_request_count = sum(1 for p in packets if p.haslayer(ARP) and p[ARP].op == 1)
        duration = packets[-1].time - packets[0].time if packets[-1].time != packets[0].time else 1
        
        # More than 100 ARP requests per second is suspicious
        arp_rate = arp_request_count / duration if duration > 0 else 0
        is_flood = arp_rate > 100
        
        return is_flood, arp_rate

    def detect_gratuitous_arp(self, packets):
        """Detect gratuitous ARP (used in some attacks and network management)"""
        gratuitous_count = 0
        
        for pkt in packets:
            if pkt.haslayer(ARP):
                arp_pkt = pkt[ARP]
                # Gratuitous ARP: sender IP == target IP
                if arp_pkt.psrc == arp_pkt.pdst or (arp_pkt.op == 1 and arp_pkt.pdst == "0.0.0.0"):
                    gratuitous_count += 1
        
        return gratuitous_count > 10, gratuitous_count

    def detect_arp_request_storm(self, packets):
        """Detect ARP request storms - single IP sending many requests"""
        request_sources = Counter()
        
        for pkt in packets:
            if pkt.haslayer(ARP):
                arp_pkt = pkt[ARP]
                if arp_pkt.op == 1:  # ARP request
                    request_sources[arp_pkt.hwsrc] += 1
        
        # Flag if single source sends > 20 requests
        storm_detected = any(count > 20 for count in request_sources.values())
        top_requesters = dict(request_sources.most_common(5))
        
        return storm_detected, top_requesters

    def detect_suspicious_target_ips(self, packets):
        """Detect suspicious ARP targets - broadcast or reserved IPs"""
        suspicious_targets = []
        reserved_patterns = [
            (r'^255\.255\.255\.255', "broadcast"),
            (r'^0\.0\.0\.', "this_network"),
            (r'^127\.', "loopback"),
            (r'^255\.', "reserved"),
        ]
        
        import re
        for pkt in packets:
            if pkt.haslayer(ARP):
                arp_pkt = pkt[ARP]
                target_ip = arp_pkt.pdst
                
                for pattern, name in reserved_patterns:
                    if re.match(pattern, target_ip):
                        suspicious_targets.append(f"{target_ip} ({name})")
                        break
        
        return len(suspicious_targets) > 0, suspicious_targets

    def detect_duplicate_broadcasts(self, packets):
        """Detect duplicate ARP packets (potential spoofing/DoS)"""
        arp_signatures = Counter()
        duplicates = 0
        
        for pkt in packets:
            if pkt.haslayer(ARP):
                arp_pkt = pkt[ARP]
                # Create signature: src_ip->dst_ip with operation
                sig = f"{arp_pkt.psrc}->{arp_pkt.pdst}:op{arp_pkt.op}"
                arp_signatures[sig] += 1
        
        # Count duplicate signatures
        duplicates = sum(1 for count in arp_signatures.values() if count > 5)
        
        return duplicates > 0, duplicates

    def detect_arp_reply_without_request(self, packets):
        """Detect unsolicited ARP replies (potential spoofing)"""
        requests = set()
        unsolicited_replies = 0
        
        # First pass: collect all ARP requests
        for pkt in packets:
            if pkt.haslayer(ARP) and pkt[ARP].op == 1:
                requests.add((pkt[ARP].psrc, pkt[ARP].pdst))
        
        # Second pass: check for replies without requests
        for pkt in packets:
            if pkt.haslayer(ARP) and pkt[ARP].op == 2:
                # Check if there was a corresponding request
                if (pkt[ARP].pdst, pkt[ARP].psrc) not in requests:
                    unsolicited_replies += 1
        
        return unsolicited_replies > 5, unsolicited_replies

    def detect_arp_cache_poisoning(self, packets):
        """Detect ARP cache poisoning attempts"""
        ip_mac_changes = defaultdict(set)
        poisoning_detected = False
        suspicious_ips = []
        
        for pkt in packets:
            if pkt.haslayer(ARP):
                arp_pkt = pkt[ARP]
                ip = arp_pkt.psrc
                mac = arp_pkt.hwsrc
                ip_mac_changes[ip].add(mac)
        
        # Flag IPs with multiple MAC addresses
        for ip, mac_set in ip_mac_changes.items():
            if len(mac_set) > 1:
                poisoning_detected = True
                suspicious_ips.append(ip)
        
        return poisoning_detected, suspicious_ips

    def sniff_arp(self, interface=None, timeout=10):
        """Main method to sniff ARP packets and analyze threats"""
        timestamp_start = datetime.now()
        
        # Capture ARP packets
        packets = sniff(filter="arp", timeout=timeout, store=True)
        
        timestamp_end = datetime.now()
        capture_duration = (timestamp_end - timestamp_start).total_seconds()
        
        if not packets:
            return {"arp": {"error": "No ARP packets captured"}}
        
        # Analyze all threats
        arp_request_rate = self.get_arp_request_rate(packets)
        arp_reply_rate = self.get_arp_reply_rate(packets)
        
        ip_mac_changes, change_count, ip_mac_mapping = self.detect_ip_mac_changes(packets)
        spoofing_detected, suspicious_ips = self.detect_arp_spoofing(packets)
        flooding_detected, arp_rate = self.detect_arp_flooding(packets)
        gratuitous_detected, gratuitous_count = self.detect_gratuitous_arp(packets)
        storm_detected, top_requesters = self.detect_arp_request_storm(packets)
        suspicious_targets_detected, suspicious_targets = self.detect_suspicious_target_ips(packets)
        duplicates_detected, duplicate_count = self.detect_duplicate_broadcasts(packets)
        unsolicited_replies_detected, unsolicited_count = self.detect_arp_reply_without_request(packets)
        poisoning_detected, poisoned_ips = self.detect_arp_cache_poisoning(packets)
        
        # Calculate threat level
        threat_indicators = sum([
            spoofing_detected,
            flooding_detected,
            gratuitous_detected,
            storm_detected,
            suspicious_targets_detected,
            duplicates_detected,
            unsolicited_replies_detected,
            poisoning_detected
        ])
        arp_threat_level = min(threat_indicators / 8.0, 1.0)
        
        payload_arp = {
            "arp": {
                # Basic Metrics
                "packet_count": len(packets),
                "arp_request_rate": arp_request_rate,
                "arp_reply_rate": arp_reply_rate,
                "capture_duration_seconds": capture_duration,
                
                # IP-MAC Mappings
                "ip_mac_mapping": ip_mac_mapping,
                
                # Cyber Attack Detection Features
                "security": {
                    "arp_spoofing_detected": spoofing_detected,
                    "suspicious_ips": suspicious_ips,
                    
                    "arp_flooding_detected": flooding_detected,
                    "arp_request_rate_per_second": arp_rate,
                    
                    "gratuitous_arp_detected": gratuitous_detected,
                    "gratuitous_arp_count": gratuitous_count,
                    
                    "arp_request_storm_detected": storm_detected,
                    "top_requesters": top_requesters,
                    
                    "ip_mac_changes_detected": ip_mac_changes,
                    "ip_mac_change_count": change_count,
                    
                    "suspicious_target_ips_detected": suspicious_targets_detected,
                    "suspicious_targets": suspicious_targets,
                    
                    "duplicate_broadcasts_detected": duplicates_detected,
                    "duplicate_count": duplicate_count,
                    
                    "unsolicited_replies_detected": unsolicited_replies_detected,
                    "unsolicited_reply_count": unsolicited_count,
                    
                    "arp_cache_poisoning_detected": poisoning_detected,
                    "poisoned_ips": poisoned_ips,
                    
                    "overall_arp_threat_level": arp_threat_level
                }
            }
        }
        
        return payload_arp