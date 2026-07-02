from collections import Counter, defaultdict

from scapy.all import Dot11, Dot11Elt, IP, RadioTap, sniff

from .router import RouterInfo
from .network import handle_0x01


wifi_info = handle_0x01()
interface = wifi_info[2] if wifi_info else None



class WifiSniffer:
    def __init__(self, interface, known_ssids=None, packet_count=100, timeout=10):
        self.interface = interface
        self.known_ssids = set(known_ssids or [])
        self.packet_count = packet_count
        self.timeout = timeout

    def _decode_ssid(self, packet):
        if not packet.haslayer(Dot11):
            return None

        raw_ssid = getattr(packet[Dot11], "info", b"")
        if not raw_ssid:
            return "hidden"

        return raw_ssid.decode("utf-8", errors="ignore").strip() or "hidden"

    def _get_detected_ssids(self, packets):
        detected_ssids = []
        seen = set()

        for packet in packets:
            ssid = self._decode_ssid(packet)
            if ssid and ssid not in seen:
                seen.add(ssid)
                detected_ssids.append(ssid)

        return detected_ssids

    def _get_unknown_ssids(self, detected_ssids):
        if not self.known_ssids:
            return []

        return [ssid for ssid in detected_ssids if ssid not in self.known_ssids]

    def _get_num_connected_aps(self, packets, router_ip):
        if not router_ip:
            return 0

        connected_clients = set()
        for packet in packets:
            if packet.haslayer(IP) and packet[IP].src == router_ip and packet[IP].dst != router_ip:
                connected_clients.add(packet[IP].dst)

        return len(connected_clients)

    def _get_roaming_events(self, packets):
        ssid_to_bssid = {}
        roaming_events = 0

        for packet in packets:
            if not packet.haslayer(Dot11):
                continue

            ssid = self._decode_ssid(packet)
            bssid = getattr(packet[Dot11], "addr3", None)
            if not ssid or ssid == "hidden" or not bssid:
                continue

            previous_bssid = ssid_to_bssid.get(ssid)
            if previous_bssid and previous_bssid != bssid:
                roaming_events += 1

            ssid_to_bssid[ssid] = bssid

        return roaming_events

    def _get_signal_strength(self, packets):
        signal_values = []

        for packet in packets:
            if not (packet.haslayer(RadioTap) and packet.haslayer(Dot11)):
                continue

            signal = getattr(packet[RadioTap], "dBm_AntSignal", None)
            if signal is not None:
                signal_values.append(signal)

        if not signal_values:
            return {
                "samples": [],
                "average_dbm": None,
                "max_dbm": None,
                "min_dbm": None,
            }

        return {
            "samples": signal_values,
            "average_dbm": sum(signal_values) / len(signal_values),
            "max_dbm": max(signal_values),
            "min_dbm": min(signal_values),
        }

    def _capture_duration(self, packets):
        if len(packets) < 2:
            return 0

        start_time = getattr(packets[0], "time", 0)
        end_time = getattr(packets[-1], "time", start_time)
        duration = end_time - start_time
        return duration if duration > 0 else 0

    def _get_frame_counts(self, packets):
        frame_counts = Counter()

        for packet in packets:
            if not packet.haslayer(Dot11):
                continue

            dot11 = packet[Dot11]
            frame_counts[f"type_{dot11.type}_subtype_{dot11.subtype}"] += 1

        return dict(frame_counts)

    def _detect_deauth_flood(self, packets):
        deauth_sources = Counter()

        for packet in packets:
            if packet.haslayer(Dot11) and packet[Dot11].type == 0 and packet[Dot11].subtype == 12:
                src = packet[Dot11].addr2 or "unknown"
                deauth_sources[src] += 1

        total_deauth = sum(deauth_sources.values())
        flood_detected = total_deauth > 20 or any(count > 10 for count in deauth_sources.values())

        return flood_detected, total_deauth, dict(deauth_sources.most_common(5))

    def _detect_disassociation_flood(self, packets):
        disassociation_sources = Counter()

        for packet in packets:
            if packet.haslayer(Dot11) and packet[Dot11].type == 0 and packet[Dot11].subtype == 10:
                src = packet[Dot11].addr2 or "unknown"
                disassociation_sources[src] += 1

        total_disassociation = sum(disassociation_sources.values())
        flood_detected = total_disassociation > 20 or any(
            count > 10 for count in disassociation_sources.values()
        )

        return flood_detected, total_disassociation, dict(disassociation_sources.most_common(5))

    def _detect_probe_flood(self, packets):
        probe_requests = Counter()

        for packet in packets:
            if packet.haslayer(Dot11) and packet[Dot11].type == 0 and packet[Dot11].subtype == 4:
                src = packet[Dot11].addr2 or "unknown"
                probe_requests[src] += 1

        total_probe_requests = sum(probe_requests.values())
        flood_detected = total_probe_requests > 50 or any(count > 20 for count in probe_requests.values())

        return flood_detected, total_probe_requests, dict(probe_requests.most_common(5))

    def _detect_auth_association_flood(self, packets):
        auth_sources = Counter()
        association_sources = Counter()

        for packet in packets:
            if not packet.haslayer(Dot11) or packet[Dot11].type != 0:
                continue

            src = packet[Dot11].addr2 or "unknown"
            if packet[Dot11].subtype == 11:
                auth_sources[src] += 1
            elif packet[Dot11].subtype in {0, 2}:
                association_sources[src] += 1

        total_auth = sum(auth_sources.values())
        total_association = sum(association_sources.values())
        flood_detected = (
            total_auth > 20
            or total_association > 20
            or any(count > 10 for count in auth_sources.values())
            or any(count > 10 for count in association_sources.values())
        )

        return flood_detected, total_auth, total_association, {
            "top_auth_sources": dict(auth_sources.most_common(5)),
            "top_association_sources": dict(association_sources.most_common(5)),
        }

    def _extract_encryption_details(self, packet):
        if not packet.haslayer(Dot11Elt):
            return {"privacy_enabled": False, "rsn_present": False, "wpa_present": False}

        privacy_enabled = False
        rsn_present = False
        wpa_present = False

        capabilities = getattr(packet, "cap", None)
        if capabilities is not None:
            privacy_enabled = bool(int(capabilities) & 0x0010)

        element = packet.getlayer(Dot11Elt)
        while element is not None:
            if getattr(element, "ID", None) == 48:
                rsn_present = True
            elif getattr(element, "ID", None) == 221 and b"\x00P\xf2\x01\x01\x00" in bytes(element.info):
                wpa_present = True
            element = element.payload.getlayer(Dot11Elt)

        return {
            "privacy_enabled": privacy_enabled,
            "rsn_present": rsn_present,
            "wpa_present": wpa_present,
        }

    def _collect_access_points(self, packets):
        access_points = {}

        for packet in packets:
            if not packet.haslayer(Dot11):
                continue

            dot11 = packet[Dot11]
            if dot11.type != 0 or dot11.subtype not in {8, 5}:
                continue

            bssid = dot11.addr3 or dot11.addr2 or "unknown"
            ssid = self._decode_ssid(packet)
            signal = None
            if packet.haslayer(RadioTap):
                signal = getattr(packet[RadioTap], "dBm_AntSignal", None)

            ap_entry = access_points.setdefault(
                bssid,
                {
                    "ssid": ssid,
                    "signals": [],
                    "beacon_count": 0,
                    "probe_response_count": 0,
                    "privacy_enabled": False,
                    "rsn_present": False,
                    "wpa_present": False,
                },
            )

            ap_entry["ssid"] = ssid
            if signal is not None:
                ap_entry["signals"].append(signal)

            if dot11.subtype == 8:
                ap_entry["beacon_count"] += 1
            elif dot11.subtype == 5:
                ap_entry["probe_response_count"] += 1

            encryption = self._extract_encryption_details(packet)
            ap_entry["privacy_enabled"] = ap_entry["privacy_enabled"] or encryption["privacy_enabled"]
            ap_entry["rsn_present"] = ap_entry["rsn_present"] or encryption["rsn_present"]
            ap_entry["wpa_present"] = ap_entry["wpa_present"] or encryption["wpa_present"]

        return access_points

    def _detect_evil_twin(self, access_points):
        ssid_to_bssids = defaultdict(set)
        suspicious_networks = {}

        for bssid, details in access_points.items():
            ssid = details["ssid"]
            if ssid and ssid != "hidden":
                ssid_to_bssids[ssid].add(bssid)

        for ssid, bssids in ssid_to_bssids.items():
            if len(bssids) <= 1:
                continue

            insecure_bssids = [
                bssid
                for bssid in bssids
                if not (
                    access_points[bssid]["privacy_enabled"]
                    or access_points[bssid]["rsn_present"]
                    or access_points[bssid]["wpa_present"]
                )
            ]

            suspicious_networks[ssid] = {
                "bssid_count": len(bssids),
                "bssids": sorted(bssids),
                "insecure_bssids": insecure_bssids,
            }

        evil_twin_detected = any(
            network["bssid_count"] > 2 or network["insecure_bssids"]
            for network in suspicious_networks.values()
        )

        return evil_twin_detected, suspicious_networks

    def _detect_beacon_flood(self, access_points):
        hidden_networks = 0
        noisy_bssids = {}

        for bssid, details in access_points.items():
            if details["ssid"] == "hidden":
                hidden_networks += 1

            beacon_count = details["beacon_count"]
            if beacon_count > 15:
                noisy_bssids[bssid] = beacon_count

        beacon_flood_detected = hidden_networks > 10 or len(noisy_bssids) > 10
        return beacon_flood_detected, hidden_networks, noisy_bssids

    def _detect_weak_security_networks(self, access_points):
        weak_networks = {}

        for bssid, details in access_points.items():
            has_security = (
                details["privacy_enabled"] or details["rsn_present"] or details["wpa_present"]
            )
            if not has_security:
                weak_networks[bssid] = {
                    "ssid": details["ssid"],
                    "security": "open_or_unknown",
                }

        return len(weak_networks) > 0, weak_networks

    def _detect_suspicious_signal_variation(self, access_points):
        suspicious_signals = {}

        for bssid, details in access_points.items():
            signals = details["signals"]
            if len(signals) < 3:
                continue

            signal_spread = max(signals) - min(signals)
            if signal_spread >= 25:
                suspicious_signals[bssid] = {
                    "ssid": details["ssid"],
                    "signal_spread_dbm": signal_spread,
                    "sample_count": len(signals),
                }

        return len(suspicious_signals) > 0, suspicious_signals

    def _summarize_access_points(self, access_points):
        summary = {}

        for bssid, details in access_points.items():
            signals = details["signals"]
            average_signal = sum(signals) / len(signals) if signals else None
            summary[bssid] = {
                "ssid": details["ssid"],
                "beacon_count": details["beacon_count"],
                "probe_response_count": details["probe_response_count"],
                "average_signal_dbm": average_signal,
                "privacy_enabled": details["privacy_enabled"],
                "rsn_present": details["rsn_present"],
                "wpa_present": details["wpa_present"],
            }

        return summary

    def sniff_wifi(self):
        packets = sniff(
            iface=self.interface,
            count=self.packet_count,
            timeout=self.timeout,
            store=True,
        )

        detected_ssids = self._get_detected_ssids(packets)
        unknown_ssids = self._get_unknown_ssids(detected_ssids)
        access_points = self._collect_access_points(packets)
        capture_duration = self._capture_duration(packets)
        frame_counts = self._get_frame_counts(packets)

        router_info = RouterInfo(interface=self.interface)
        try:
            router_ip = router_info.get_router_ip()
        except Exception:
            router_ip = None

        deauth_detected, deauth_count, deauth_sources = self._detect_deauth_flood(packets)
        disassociation_detected, disassociation_count, disassociation_sources = self._detect_disassociation_flood(
            packets
        )
        probe_flood_detected, probe_request_count, probe_sources = self._detect_probe_flood(packets)
        auth_flood_detected, auth_count, association_count, auth_sources = self._detect_auth_association_flood(
            packets
        )
        evil_twin_detected, evil_twin_networks = self._detect_evil_twin(access_points)
        beacon_flood_detected, hidden_network_count, noisy_bssids = self._detect_beacon_flood(access_points)
        weak_security_detected, weak_networks = self._detect_weak_security_networks(access_points)
        suspicious_signal_detected, suspicious_signals = self._detect_suspicious_signal_variation(access_points)

        threat_indicators = sum(
            [
                deauth_detected,
                disassociation_detected,
                probe_flood_detected,
                auth_flood_detected,
                evil_twin_detected,
                beacon_flood_detected,
                weak_security_detected,
                suspicious_signal_detected,
            ]
        )
        wifi_threat_level = min(threat_indicators / 8.0, 1.0)

        payload_wifi = {
            "wifi": {
                "interface": self.interface,
                "packet_count": len(packets),
                "capture_duration_seconds": capture_duration,
                "info_detected": detected_ssids,
                "num_ssids_detected": len(detected_ssids),
                "unknown_ssid_detected": len(unknown_ssids),
                "unknown_ssids": unknown_ssids,
                "num_connected_aps": self._get_num_connected_aps(packets, router_ip),
                "roaming_events": self._get_roaming_events(packets),
                "signal_strength": self._get_signal_strength(packets),
                "frame_counts": frame_counts,
                "access_points": self._summarize_access_points(access_points),
                "security": {
                    "deauthentication_flood_detected": deauth_detected,
                    "deauthentication_frame_count": deauth_count,
                    "deauthentication_sources": deauth_sources,
                    "disassociation_flood_detected": disassociation_detected,
                    "disassociation_frame_count": disassociation_count,
                    "disassociation_sources": disassociation_sources,
                    "probe_request_flood_detected": probe_flood_detected,
                    "probe_request_count": probe_request_count,
                    "probe_request_sources": probe_sources,
                    "authentication_flood_detected": auth_flood_detected,
                    "authentication_frame_count": auth_count,
                    "association_frame_count": association_count,
                    "authentication_sources": auth_sources,
                    "evil_twin_detected": evil_twin_detected,
                    "evil_twin_networks": evil_twin_networks,
                    "beacon_flood_detected": beacon_flood_detected,
                    "hidden_network_count": hidden_network_count,
                    "noisy_bssids": noisy_bssids,
                    "weak_security_networks_detected": weak_security_detected,
                    "weak_security_networks": weak_networks,
                    "suspicious_signal_variation_detected": suspicious_signal_detected,
                    "suspicious_signal_variations": suspicious_signals,
                    "overall_wifi_threat_level": wifi_threat_level,
                },
            }
        }

        return payload_wifi

    def sniffWifi(self):
        return self.sniff_wifi()
