import ipaddress
import os
import re
import subprocess
from collections import Counter, defaultdict

import netifaces
from scapy.all import ARP, Ether, srp


RISKY_PORTS = {
    21: "ftp",
    23: "telnet",
    69: "tftp",
    135: "rpc",
    137: "netbios-ns",
    138: "netbios-dgm",
    139: "netbios-ssn",
    445: "smb",
    3389: "rdp",
    5900: "vnc",
}


class DeviceMonitor:
    def __init__(self, interface=None, known_devices=None, target_subnet=None, scan_timeout=2):
        self.interface = interface
        self.known_devices = set(known_devices or [])
        self.target_subnet = target_subnet
        self.scan_timeout = scan_timeout

    def _run_command(self, command):
        try:
            completed = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=False,
                shell=os.name == "nt",
            )
            return completed.stdout, completed.returncode
        except Exception:
            return "", 1

    def _normalize_mac(self, mac_address):
        if not mac_address:
            return None
        return mac_address.strip().upper().replace("-", ":")

    def _detect_local_interface(self):
        if self.interface:
            return self.interface

        gateways = netifaces.gateways()
        default_gateway = gateways.get("default", {}).get(netifaces.AF_INET)
        if default_gateway and len(default_gateway) > 1:
            return default_gateway[1]

        for iface in netifaces.interfaces():
            addrs = netifaces.ifaddresses(iface)
            inet_entries = addrs.get(netifaces.AF_INET, [])
            for entry in inet_entries:
                address = entry.get("addr", "")
                if address and not address.startswith("127."):
                    return iface

        return None

    def _get_subnet(self):
        if self.target_subnet:
            return self.target_subnet

        interface = self._detect_local_interface()
        if not interface:
            return None

        addrs = netifaces.ifaddresses(interface)
        inet_entries = addrs.get(netifaces.AF_INET, [])
        for entry in inet_entries:
            address = entry.get("addr")
            netmask = entry.get("netmask")
            if not address or not netmask:
                continue

            try:
                network = ipaddress.IPv4Network(f"{address}/{netmask}", strict=False)
                return str(network)
            except ValueError:
                continue

        return None

    def _arp_scan(self, subnet):
        if not subnet:
            return []

        try:
            answered, _ = srp(
                Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=subnet),
                timeout=self.scan_timeout,
                iface=self._detect_local_interface(),
                verbose=False,
            )
        except Exception:
            return []

        devices = []
        for _, received in answered:
            devices.append(
                {
                    "ip": received.psrc,
                    "mac": self._normalize_mac(received.hwsrc),
                    "source": "arp_scan",
                }
            )

        return devices

    def _parse_nmap_hosts(self, output):
        devices = []
        current_ip = None

        for raw_line in output.splitlines():
            line = raw_line.strip()
            host_match = re.search(r"Nmap scan report for\s+([0-9.]+)", line)
            if host_match:
                current_ip = host_match.group(1)
                continue

            mac_match = re.search(r"MAC Address:\s+([0-9A-Fa-f:\-]+)(?:\s+\((.*?)\))?", line)
            if current_ip and mac_match:
                devices.append(
                    {
                        "ip": current_ip,
                        "mac": self._normalize_mac(mac_match.group(1)),
                        "vendor": mac_match.group(2) or "unknown",
                        "source": "nmap_host_discovery",
                    }
                )
                current_ip = None

        return devices

    def _scan_hosts_with_nmap(self, subnet):
        if not subnet:
            return [], False

        stdout, returncode = self._run_command(["nmap", "-sn", subnet])
        if returncode != 0:
            return [], False

        return self._parse_nmap_hosts(stdout), True

    def _parse_nmap_services(self, output):
        services_by_ip = defaultdict(list)
        current_ip = None

        for raw_line in output.splitlines():
            line = raw_line.strip()

            host_match = re.search(r"Nmap scan report for\s+([0-9.]+)", line)
            if host_match:
                current_ip = host_match.group(1)
                continue

            if not current_ip or "/tcp" not in line and "/udp" not in line:
                continue

            service_match = re.match(
                r"(\d+)/(tcp|udp)\s+(open|filtered|closed)\s+([^\s]+)(?:\s+(.*))?",
                line,
            )
            if not service_match:
                continue

            port = int(service_match.group(1))
            protocol = service_match.group(2)
            state = service_match.group(3)
            service_name = service_match.group(4)
            version = (service_match.group(5) or "").strip()

            services_by_ip[current_ip].append(
                {
                    "port": port,
                    "protocol": protocol,
                    "state": state,
                    "service": service_name,
                    "version": version,
                }
            )

        return dict(services_by_ip)

    def _scan_services_with_nmap(self, subnet):
        if not subnet:
            return {}, False

        stdout, returncode = self._run_command(["nmap", "-sV", subnet])
        if returncode != 0:
            return {}, False

        return self._parse_nmap_services(stdout), True

    def _merge_devices(self, arp_devices, nmap_devices):
        merged = {}

        for device in arp_devices + nmap_devices:
            ip_address = device.get("ip")
            if not ip_address:
                continue

            entry = merged.setdefault(
                ip_address,
                {
                    "ip": ip_address,
                    "mac": None,
                    "vendor": "unknown",
                    "sources": [],
                    "services": [],
                },
            )

            if device.get("mac"):
                entry["mac"] = device["mac"]
            if device.get("vendor"):
                entry["vendor"] = device["vendor"]
            if device.get("source"):
                entry["sources"].append(device["source"])

        for entry in merged.values():
            entry["sources"] = sorted(set(entry["sources"]))

        return merged

    def _attach_services(self, devices, services_by_ip):
        for ip_address, services in services_by_ip.items():
            device = devices.setdefault(
                ip_address,
                {
                    "ip": ip_address,
                    "mac": None,
                    "vendor": "unknown",
                    "sources": [],
                    "services": [],
                },
            )
            device["services"] = services

        return devices

    def _detect_unknown_devices(self, devices):
        if not self.known_devices:
            return False, []

        unknown = []
        for device in devices:
            ip_address = device.get("ip")
            mac_address = device.get("mac")
            if ip_address not in self.known_devices and mac_address not in self.known_devices:
                unknown.append({"ip": ip_address, "mac": mac_address})

        return len(unknown) > 0, unknown

    def _detect_risky_services(self, devices):
        risky_devices = {}

        for device in devices:
            risky = []
            for service in device.get("services", []):
                port = service["port"]
                if port in RISKY_PORTS and service["state"] == "open":
                    risky.append(
                        {
                            "port": port,
                            "protocol": service["protocol"],
                            "service": RISKY_PORTS[port],
                        }
                    )

            if risky:
                risky_devices[device["ip"]] = {
                    "mac": device.get("mac"),
                    "risky_services": risky,
                }

        return len(risky_devices) > 0, risky_devices

    def _detect_port_scan_targets(self, devices):
        suspicious_targets = {}

        for device in devices:
            open_ports = [svc for svc in device.get("services", []) if svc["state"] == "open"]
            if len(open_ports) > 15:
                suspicious_targets[device["ip"]] = {
                    "mac": device.get("mac"),
                    "open_port_count": len(open_ports),
                }

        return len(suspicious_targets) > 0, suspicious_targets

    def _detect_service_sprawl(self, devices):
        suspicious_devices = {}

        for device in devices:
            service_names = {svc["service"] for svc in device.get("services", []) if svc["state"] == "open"}
            if len(service_names) > 8:
                suspicious_devices[device["ip"]] = {
                    "mac": device.get("mac"),
                    "service_count": len(service_names),
                    "services": sorted(service_names),
                }

        return len(suspicious_devices) > 0, suspicious_devices

    def _detect_mac_vendor_duplication(self, devices):
        vendor_groups = defaultdict(list)

        for device in devices:
            vendor = device.get("vendor") or "unknown"
            if vendor != "unknown":
                vendor_groups[vendor].append(device["ip"])

        duplicated = {vendor: ips for vendor, ips in vendor_groups.items() if len(ips) >= 5}
        return len(duplicated) > 0, duplicated

    def _detect_subnet_growth_anomaly(self, devices, subnet):
        if not subnet:
            return False, {"device_density_ratio": 0}

        try:
            network = ipaddress.IPv4Network(subnet, strict=False)
        except ValueError:
            return False, {"device_density_ratio": 0}

        host_count = max(network.num_addresses - 2, 1)
        density_ratio = len(devices) / host_count
        return density_ratio > 0.6, {"device_density_ratio": density_ratio, "device_count": len(devices)}

    def _detect_duplicate_mac_usage(self, devices):
        mac_to_ips = defaultdict(list)

        for device in devices:
            mac_address = device.get("mac")
            if mac_address:
                mac_to_ips[mac_address].append(device["ip"])

        duplicates = {mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 1}
        return len(duplicates) > 0, duplicates

    def _detect_vendorless_devices(self, devices):
        vendorless = []

        for device in devices:
            vendor = device.get("vendor") or "unknown"
            if vendor == "unknown":
                vendorless.append({"ip": device["ip"], "mac": device.get("mac")})

        return len(vendorless) > 0, vendorless

    def _summarize_devices(self, devices):
        summarized = []

        for device in devices:
            open_ports = [
                f"{service['port']}/{service['protocol']}"
                for service in device.get("services", [])
                if service["state"] == "open"
            ]
            summarized.append(
                {
                    "ip": device["ip"],
                    "mac": device.get("mac"),
                    "vendor": device.get("vendor", "unknown"),
                    "sources": device.get("sources", []),
                    "open_ports": open_ports,
                    "service_count": len(device.get("services", [])),
                }
            )

        return summarized

    def scan_devices(self):
        subnet = self._get_subnet()

        arp_devices = self._arp_scan(subnet)
        nmap_devices, nmap_host_scan_available = self._scan_hosts_with_nmap(subnet)
        services_by_ip, nmap_service_scan_available = self._scan_services_with_nmap(subnet)

        devices = self._merge_devices(arp_devices, nmap_devices)
        devices = self._attach_services(devices, services_by_ip)
        device_list = sorted(devices.values(), key=lambda item: tuple(int(part) for part in item["ip"].split(".")))

        unknown_detected, unknown_devices = self._detect_unknown_devices(device_list)
        risky_services_detected, risky_services = self._detect_risky_services(device_list)
        scan_target_detected, scan_targets = self._detect_port_scan_targets(device_list)
        service_sprawl_detected, service_sprawl = self._detect_service_sprawl(device_list)
        vendor_duplication_detected, duplicated_vendors = self._detect_mac_vendor_duplication(device_list)
        subnet_growth_detected, subnet_growth = self._detect_subnet_growth_anomaly(device_list, subnet)
        duplicate_mac_detected, duplicate_mac_usage = self._detect_duplicate_mac_usage(device_list)
        vendorless_detected, vendorless_devices = self._detect_vendorless_devices(device_list)

        threat_indicators = sum(
            [
                unknown_detected,
                risky_services_detected,
                scan_target_detected,
                service_sprawl_detected,
                vendor_duplication_detected,
                subnet_growth_detected,
                duplicate_mac_detected,
                vendorless_detected,
            ]
        )
        threat_level = min(threat_indicators / 8.0, 1.0)

        payload_devices = {
            "devices": {
                "interface": self._detect_local_interface(),
                "subnet": subnet,
                "device_count": len(device_list),
                "nmap_host_scan_available": nmap_host_scan_available,
                "nmap_service_scan_available": nmap_service_scan_available,
                "device_inventory": self._summarize_devices(device_list),
                "security": {
                    "unknown_devices_detected": unknown_detected,
                    "unknown_devices": unknown_devices,
                    "risky_services_detected": risky_services_detected,
                    "risky_services": risky_services,
                    "high_open_port_density_detected": scan_target_detected,
                    "high_open_port_targets": scan_targets,
                    "service_sprawl_detected": service_sprawl_detected,
                    "service_sprawl_devices": service_sprawl,
                    "vendor_duplication_detected": vendor_duplication_detected,
                    "duplicated_vendors": duplicated_vendors,
                    "subnet_growth_anomaly_detected": subnet_growth_detected,
                    "subnet_growth": subnet_growth,
                    "duplicate_mac_usage_detected": duplicate_mac_detected,
                    "duplicate_mac_usage": duplicate_mac_usage,
                    "vendorless_devices_detected": vendorless_detected,
                    "vendorless_devices": vendorless_devices,
                    "overall_device_threat_level": threat_level,
                },
            }
        }

        return payload_devices

    def sniffDevices(self):
        return self.scan_devices()
