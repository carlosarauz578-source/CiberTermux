"""Bounded static parsers. Read-only; no extraction, network access, or execution."""
import hashlib

def _num(b,o,n,e="little"):
    if o<0 or o+n>len(b): raise ValueError("truncated")
    return int.from_bytes(b[o:o+n],e)


def inspect_pcapng(data, max_blocks=5000):
    """Parse PCAPNG block metadata only; packet payloads are never decoded."""
    pos = blocks = sections = interfaces = packets = captured = 0
    malformed = False
    byte_orders = []
    while pos < len(data) and blocks < max_blocks:
        if pos + 12 > len(data):
            malformed = True
            break
        if data[pos:pos+4] == b"\x0a\x0d\x0d\x0a":
            if pos + 16 > len(data):
                malformed = True
                break
            bom = data[pos+8:pos+12]
            if bom == b"\x1a\x2b\x3c\x4d":
                endian = "big"
            elif bom == b"\x4d\x3c\x2b\x1a":
                endian = "little"
            else:
                malformed = True
                break
            block_type = 0x0A0D0D0A
            sections += 1
            interfaces = 0
            byte_orders.append(endian)
        else:
            if not byte_orders:
                malformed = True
                break
            endian = byte_orders[-1]
            block_type = _num(data, pos, 4, endian)
        length = _num(data, pos+4, 4, endian)
        if length < 12 or length % 4 or length > len(data)-pos:
            malformed = True
            break
        if _num(data, pos+length-4, 4, endian) != length:
            malformed = True
            break
        if block_type == 1:
            if length < 20:
                malformed = True
                break
            interfaces += 1
        elif block_type == 6:
            if length < 32:
                malformed = True
                break
            caplen = _num(data, pos+20, 4, endian)
            origlen = _num(data, pos+24, 4, endian)
            padded = (caplen + 3) & ~3
            if caplen > origlen or 28 + padded + 4 > length:
                malformed = True
                break
            packets += 1
            captured += caplen
        elif block_type == 3:
            if length < 16:
                malformed = True
                break
            origlen = _num(data, pos+8, 4, endian)
            caplen = min(origlen, length-16)
            packets += 1
            captured += caplen
        pos += length
        blocks += 1
    return {
        "blocks_scanned": blocks, "block_limit": max_blocks,
        "sections": sections, "interfaces": interfaces,
        "packets_scanned": packets, "captured_bytes_scanned": captured,
        "byte_orders": byte_orders, "malformed_block": malformed,
        "unscanned_bytes": len(data)-pos,
        "scan_truncated_by_limit": blocks >= max_blocks and pos < len(data)
    }




def _tcp_app_metadata(data):
    """Inspect a single TCP segment's application prefix; never return payload bytes."""
    if not data:
        return {}
    methods = (b"GET ", b"POST ", b"HEAD ", b"PUT ", b"DELETE ", b"OPTIONS ", b"PATCH ", b"CONNECT ")
    if any(data.startswith(m) for m in methods):
        head = data[:8192].split(b"\r\n\r\n", 1)[0]
        lines = head.split(b"\r\n")
        first = lines[0][:512].decode("ascii", "replace")
        headers = {}
        for line in lines[1:65]:
            if b":" in line:
                k, v = line.split(b":", 1)
                key = k.decode("ascii", "ignore").strip().lower()
                if key in ("host", "user-agent", "content-type", "content-length", "transfer-encoding", "connection"):
                    headers[key] = v.decode("ascii", "replace").strip()[:256]
        out = {"application": "HTTP", "http_start_line": first,
               "http_headers": headers, "http_header_bytes_capped": len(data) > 8192}
        if "host" in headers:
            out["http_host"] = headers["host"]
        return out
    if len(data) >= 9 and data[0] == 22 and data[1] == 3:
        rec_len = int.from_bytes(data[3:5], "big")
        if data[5] != 1:
            return {"application": "TLS", "tls_record_version": str(data[1]) + "." + format(data[2], "02x"),
                    "tls_handshake_type": data[5]}
        end = min(len(data), 5 + rec_len)
        p = 9
        if end < 9 or p + 34 > end:
            return {"application": "TLS", "tls_client_hello": "truncated"}
        legacy_version = data[p:p+2]
        p += 34
        sid_len = data[p]
        p += 1 + sid_len
        if p + 2 > end:
            return {"application": "TLS", "tls_client_hello": "truncated"}
        cipher_len = int.from_bytes(data[p:p+2], "big")
        p += 2 + cipher_len
        if p >= end:
            return {"application": "TLS", "tls_client_hello": "truncated"}
        comp_len = data[p]
        p += 1 + comp_len
        sni = None
        versions = []
        if p + 2 <= end:
            ext_total = int.from_bytes(data[p:p+2], "big")
            p += 2
            ext_end = min(end, p + ext_total)
            while p + 4 <= ext_end:
                et = int.from_bytes(data[p:p+2], "big")
                el = int.from_bytes(data[p+2:p+4], "big")
                p += 4
                if p + el > ext_end:
                    break
                ext = data[p:p+el]
                if et == 0 and len(ext) >= 5:
                    name_len = int.from_bytes(ext[3:5], "big")
                    if ext[2] == 0 and 5 + name_len <= len(ext):
                        sni = ext[5:5+name_len].decode("ascii", "replace")[:253]
                elif et == 43 and len(ext) >= 3:
                    n = ext[0]
                    versions = [format(ext[i], "02x") + format(ext[i+1], "02x") for i in range(1, min(1+n, len(ext)-1), 2)]
                p += el
        result = {"application": "TLS", "tls_client_hello": "parsed",
                  "tls_legacy_version": format(legacy_version[0], "02x") + format(legacy_version[1], "02x")}
        if sni:
            result["tls_sni"] = sni
        if versions:
            result["tls_supported_versions"] = versions[:8]
        return result
    return {}


def _dhcp_app_metadata(data, sport, dport):
    """Return bounded DHCP/DHCPv6 protocol metadata; omit client identifiers and names."""
    if sport in (67, 68) or dport in (67, 68):
        if len(data) < 240 or data[236:240] != b"\x63\x82\x53\x63":
            return {"application": "DHCP", "dhcp_valid": False}
        msg_names = {1:"discover", 2:"offer", 3:"request", 4:"decline",
                     5:"ack", 6:"nak", 7:"release", 8:"inform", 9:"force_renew"}
        opts, p, count = {}, 240, 0
        while p < len(data) and count < 128:
            code = data[p]; p += 1; count += 1
            if code == 255: break
            if code == 0: continue
            if p + 1 > len(data): return {"application":"DHCP","dhcp_valid":False}
            size = data[p]; p += 1
            if p + size > len(data): return {"application":"DHCP","dhcp_valid":False}
            value = data[p:p+size]; p += size
            if code in (51, 54) and size == 4:
                opts[code] = int.from_bytes(value, "big")
            elif code == 53 and size == 1:
                opts[code] = value[0]
            elif code in (1, 3, 6) and size % 4 == 0:
                opts[code] = [".".join(str(x) for x in value[i:i+4]) for i in range(0,size,4)][:8]
        if count >= 128 and p < len(data):
            return {"application":"DHCP","dhcp_valid":False,"option_limit":True}
        result = {"application":"DHCP","dhcp_valid":True,
                  "dhcp_message_type":msg_names.get(opts.get(53),"other"),
                  "dhcp_hops":data[3], "dhcp_options_scanned":count,
                  "client_identifier_exposed":False,"hostname_exposed":False}
        if len(data) >= 16:
            result["dhcp_client_ip"] = ".".join(str(x) for x in data[12:16])
        if 51 in opts: result["dhcp_lease_seconds"] = opts[51]
        if 54 in opts: result["dhcp_server_id"] = ".".join(str(x) for x in opts[54].to_bytes(4,"big"))
        if 1 in opts: result["dhcp_subnet_mask"] = ".".join(str(x) for x in opts[1])
        if 3 in opts: result["dhcp_routers"] = opts[3]
        if 6 in opts: result["dhcp_dns_servers"] = opts[6]
        return result
    if sport in (546, 547) or dport in (546, 547):
        if len(data) < 4:
            return {"application":"DHCPv6","dhcpv6_valid":False}
        msg_names = {1:"solicit",2:"advertise",3:"request",4:"confirm",5:"renew",
                     6:"rebind",7:"reply",8:"release",9:"decline",11:"information_request",
                     12:"relay_forward",13:"relay_reply"}
        msg = data[0]
        p = 34 if msg in (12,13) else 4
        if len(data) < p:
            return {"application":"DHCPv6","dhcpv6_valid":False}
        opts, count, client_id, server_id = [], 0, False, False
        dns = []
        while p + 4 <= len(data) and count < 128:
            code = int.from_bytes(data[p:p+2],"big")
            size = int.from_bytes(data[p+2:p+4],"big"); p += 4
            if p + size > len(data):
                return {"application":"DHCPv6","dhcpv6_valid":False}
            value = data[p:p+size]; p += size; count += 1
            if code == 1: client_id = True
            elif code == 2: server_id = True
            elif code == 23 and size % 16 == 0:
                dns.extend([":".join(f"{int.from_bytes(value[i+j:i+j+2],'big'):x}" for j in range(0,16,2))
                            for i in range(0,size,16)][:8])
            elif code in (3,4,5,6,8,14,20,24):
                opts.append(code)
        if count >= 128 and p < len(data):
            return {"application":"DHCPv6","dhcpv6_valid":False,"option_limit":True}
        result = {"application":"DHCPv6","dhcpv6_valid":True,
                  "dhcpv6_message_type":msg_names.get(msg,"other"),
                  "dhcpv6_transaction_id":data[1:4].hex() if msg not in (12,13) else None,
                  "dhcpv6_options_scanned":count,"dhcpv6_option_types":opts[:24],
                  "client_identifier_exposed":False,"server_identifier_exposed":False,
                  "dhcpv6_client_id_present":client_id,"dhcpv6_server_id_present":server_id}
        if dns: result["dhcpv6_dns_servers"] = dns
        return result
    return {}

def _network_frame(frame, link_type):
    """Return protocol metadata only; never retain or expose packet payloads."""
    result = {"link_type": link_type, "network": "unsupported"}
    off = 0
    ethertype = None
    if link_type == 1:  # Ethernet
        if len(frame) < 14:
            return {**result, "malformed": True}
        ethertype = int.from_bytes(frame[12:14], "big")
        off = 14
        vlan_depth = 0
        while ethertype in (0x8100, 0x88A8, 0x9100) and vlan_depth < 4:
            if off + 4 > len(frame):
                return {**result, "malformed": True}
            ethertype = int.from_bytes(frame[off+2:off+4], "big")
            off += 4
            vlan_depth += 1
        result["vlan_tags"] = vlan_depth
    elif link_type == 101:  # raw IP
        if not frame:
            return {**result, "malformed": True}
        ethertype = 0x0800 if frame[0] >> 4 == 4 else 0x86DD if frame[0] >> 4 == 6 else None
    elif link_type == 113:  # Linux cooked capture v1
        if len(frame) < 16:
            return {**result, "malformed": True}
        ethertype = int.from_bytes(frame[14:16], "big")
        off = 16
    elif link_type == 276:  # Linux cooked capture v2
        if len(frame) < 20:
            return {**result, "malformed": True}
        ethertype = int.from_bytes(frame[0:2], "big")
        off = 20
    else:
        return result

    if ethertype == 0x0806:
        result["network"] = "ARP"
        if off + 8 > len(frame): return {**result, "malformed": True}
        htype = int.from_bytes(frame[off:off+2], "big")
        ptype = int.from_bytes(frame[off+2:off+4], "big")
        hlen, plen = frame[off+4], frame[off+5]
        oper = int.from_bytes(frame[off+6:off+8], "big")
        need = 8 + 2 * hlen + 2 * plen
        if hlen != 6 or plen != 4 or off + need > len(frame) or htype != 1 or ptype != 0x0800:
            return {**result, "malformed": True}
        p = off + 8
        sha = ":".join(f"{x:02x}" for x in frame[p:p+6]); p += 6
        spa = ".".join(str(x) for x in frame[p:p+4]); p += 4
        tha = ":".join(f"{x:02x}" for x in frame[p:p+6]); p += 6
        tpa = ".".join(str(x) for x in frame[p:p+4])
        result.update({"arp_operation": {1: "request", 2: "reply"}.get(oper, "other"),
                       "arp_operation_code": oper, "arp_sender_mac": sha,
                       "arp_sender_ip": spa, "arp_target_mac": tha, "arp_target_ip": tpa})
        return result

    if ethertype == 0x0800:
        result["network"] = "IPv4"
        if off + 20 > len(frame) or frame[off] >> 4 != 4:
            return {**result, "malformed": True}
        ihl = (frame[off] & 15) * 4
        total = int.from_bytes(frame[off+2:off+4], "big")
        if ihl < 20 or off + ihl > len(frame) or total < ihl:
            return {**result, "malformed": True}
        proto = frame[off+9]
        result.update({"src": ".".join(str(x) for x in frame[off+12:off+16]),
                       "dst": ".".join(str(x) for x in frame[off+16:off+20]),
                       "ip_protocol": proto, "ip_bytes": total})
        frag = int.from_bytes(frame[off+6:off+8], "big")
        if frag & 0x1fff:
            result["fragment"] = True
            return result
        trans = off + ihl
        end = min(len(frame), off + total)
    elif ethertype == 0x86DD:
        result["network"] = "IPv6"
        if off + 40 > len(frame) or frame[off] >> 4 != 6:
            return {**result, "malformed": True}
        payload_len = int.from_bytes(frame[off+4:off+6], "big")
        proto = frame[off+6]
        result.update({"src": ":".join(f"{int.from_bytes(frame[off+i:off+i+2], 'big'):x}" for i in range(8,24,2)),
                       "dst": ":".join(f"{int.from_bytes(frame[off+i:off+i+2], 'big'):x}" for i in range(24,40,2)),
                       "ip_bytes": 40 + payload_len, "ipv6_hop_limit": frame[off+7],
                       "ipv6_payload_length": payload_len})
        trans = off + 40
        end = min(len(frame), trans + payload_len)
        ext_count = 0
        while proto in (0, 43, 60, 44, 51) and ext_count < 8:
            if trans + 2 > end:
                return {**result, "malformed": True}
            next_proto = frame[trans]
            ext_len = (8 if proto == 44 else (frame[trans+1] + 2) * 4 if proto == 51 else (frame[trans+1] + 1) * 8)
            if ext_len < 8 or trans + ext_len > end:
                return {**result, "malformed": True}
            if proto == 44:
                frag = int.from_bytes(frame[trans+2:trans+4], "big")
                if frag & 0xfff8:
                    result["fragment"] = True
                    return result
            trans += ext_len
            proto = next_proto
            ext_count += 1
        if proto in (0, 43, 44, 51, 60):
            result["extension_limit"] = True
            return result
        result["ip_protocol"] = proto
    else:
        return result

    if proto in (1, 58):
        is_v6 = proto == 58
        result["transport"] = "ICMPv6" if is_v6 else "ICMP"
        if trans + 4 > end:
            return {**result, "malformed": True}
        icmp_type, icmp_code = frame[trans], frame[trans+1]
        names = (
            {1: "destination_unreachable", 2: "packet_too_big",
             3: "time_exceeded", 4: "parameter_problem",
             128: "echo_request", 129: "echo_reply",
             130: "multicast_listener_query", 131: "multicast_listener_report",
             132: "multicast_listener_done", 133: "router_solicitation",
             134: "router_advertisement", 135: "neighbor_solicitation",
             136: "neighbor_advertisement", 137: "redirect",
             143: "multicast_listener_report_v2"} if is_v6 else
            {0: "echo_reply", 3: "destination_unreachable",
             4: "source_quench_obsolete", 5: "redirect",
             8: "echo_request", 9: "router_advertisement",
             10: "router_solicitation", 11: "time_exceeded",
             12: "parameter_problem", 13: "timestamp_request",
             14: "timestamp_reply", 17: "address_mask_request",
             18: "address_mask_reply"}
        )
        result.update({"icmp_type": icmp_type, "icmp_code": icmp_code,
                       "icmp_message": names.get(icmp_type, "other")})
        if is_v6 and icmp_type in (135, 136):
            if trans + 24 > end: return {**result, "malformed": True}
            target = frame[trans+8:trans+24]
            result["nd_target"] = ":".join(f"{int.from_bytes(target[i:i+2], 'big'):x}" for i in range(0, 16, 2))
            result["nd_options"] = []
            p = trans + 24
            while p + 2 <= end and len(result["nd_options"]) < 16:
                opt_type, units = frame[p], frame[p+1]
                opt_len = units * 8
                if units == 0 or p + opt_len > end: return {**result, "malformed": True}
                opt = {"type": opt_type, "length": opt_len}
                if opt_type in (1, 2) and opt_len >= 8:
                    opt["link_layer_address"] = ":".join(f"{x:02x}" for x in frame[p+2:p+8])
                    opt["meaning"] = "source_link_layer" if opt_type == 1 else "target_link_layer"
                result["nd_options"].append(opt)
                p += opt_len
            result["nd_options_truncated"] = p < end
        return result

    if proto == 6:
        result["transport"] = "TCP"
        if trans + 20 > end:
            return {**result, "malformed": True}
        sport = int.from_bytes(frame[trans:trans+2], "big")
        dport = int.from_bytes(frame[trans+2:trans+4], "big")
        hlen = (frame[trans+12] >> 4) * 4
        if hlen < 20 or trans + hlen > end:
            return {**result, "malformed": True}
        flags = frame[trans+13]
        result.update({"src_port": sport, "dst_port": dport,
                       "tcp_payload_bytes": max(0, end - (trans + hlen)),
                       "tcp_sequence": int.from_bytes(frame[trans+4:trans+8], "big"),
                       "tcp_acknowledgment": int.from_bytes(frame[trans+8:trans+12], "big"),
                       "tcp_header_bytes": hlen,
                       "tcp_flags": [name for bit, name in ((0x02,"SYN"),(0x10,"ACK"),(0x01,"FIN"),(0x04,"RST"),(0x08,"PSH"),(0x20,"URG")) if flags & bit]})
        app = trans + hlen
        result.update(_tcp_app_metadata(frame[app:end]))
    elif proto == 17:
        result["transport"] = "UDP"
        if trans + 8 > end:
            return {**result, "malformed": True}
        sport = int.from_bytes(frame[trans:trans+2], "big")
        dport = int.from_bytes(frame[trans+2:trans+4], "big")
        udp_len = int.from_bytes(frame[trans+4:trans+6], "big")
        if udp_len < 8:
            return {**result, "malformed": True}
        udp_services = {53:"DNS",67:"DHCP",68:"DHCP",123:"NTP",161:"SNMP",500:"IKE",546:"DHCPv6",547:"DHCPv6",1900:"SSDP",5353:"mDNS"}
        result.update({"src_port": sport, "dst_port": dport,
                       "udp_service_hint": udp_services.get(dport) or udp_services.get(sport, "unknown")})
        app = trans + 8
        end = min(end, trans + udp_len)
        result.update(_dhcp_app_metadata(frame[app:end], sport, dport))
    else:
        return result

    if (sport == 53 or dport == 53) and app + 12 <= end:
        dns = frame[app:end]
        result["dns_detail"] = inspect_dns_message(dns)
        flags = int.from_bytes(dns[2:4], "big")
        qd = int.from_bytes(dns[4:6], "big")
        result["dns"] = {"id": int.from_bytes(dns[0:2], "big"),
                         "response": bool(flags & 0x8000),
                         "rcode": flags & 15, "questions": min(qd, 16)}
        if qd and app + 12 < end:
            labels, p, total = [], app + 12, 0
            while p < end and len(labels) < 32:
                n = frame[p]
                p += 1
                if n == 0:
                    break
                if n & 0xc0 or n > 63 or p + n > end or total + n > 253:
                    labels = []
                    break
                labels.append(frame[p:p+n].decode("ascii", "replace"))
                p += n
                total += n + 1
            if labels:
                result["dns"]["first_question"] = ".".join(labels)[:253]
    return result



def _network_anomaly_summary(parsed):
    """Capture-wide bounded heuristics. Counts only; no DNS names or client IDs."""
    dns = [x.get("dns", {}) for x in parsed if isinstance(x.get("dns"), dict)]
    dhcp4 = [x for x in parsed if x.get("application") == "DHCP" and x.get("dhcp_valid")]
    dhcp6 = [x for x in parsed if x.get("application") == "DHCPv6" and x.get("dhcpv6_valid")]
    ipv6 = [x for x in parsed if x.get("network") == "IPv6"]
    dns_nxdomain = sum(1 for x in dns if x.get("response") and x.get("rcode") == 3)
    dns_servfail = sum(1 for x in dns if x.get("response") and x.get("rcode") == 2)
    dns_large_rrsets = sum(1 for x in dns if sum(x.get("counts", {}).get(k, 0) for k in ("answers", "authority", "additional")) >= 32)
    dns_txt_rrs = sum(1 for x in dns for rr in x.get("records", []) if rr.get("type") == 16)
    dhcp_naks = sum(1 for x in dhcp4 if x.get("dhcp_message_type") == "nak")
    dhcp_declines = sum(1 for x in dhcp4 if x.get("dhcp_message_type") == "decline")
    dhcp_servers = {x.get("dhcp_server_id") for x in dhcp4 if x.get("dhcp_server_id")}
    dhcp6_relays = sum(1 for x in dhcp6 if x.get("dhcpv6_message_type") in ("relay_forward", "relay_reply"))
    ipv6_ext_limited = sum(1 for x in ipv6 if x.get("extension_limit"))
    ipv6_fragments = sum(1 for x in ipv6 if x.get("fragment"))
    nd_messages = [x for x in ipv6 if x.get("icmp_message") in (
        "router_solicitation", "router_advertisement", "neighbor_solicitation",
        "neighbor_advertisement", "redirect")]
    return {
        "dns": {"messages": len(dns), "nxdomain_responses": dns_nxdomain,
                "servfail_responses": dns_servfail, "large_rrset_messages": dns_large_rrsets,
                "txt_record_count": dns_txt_rrs},
        "dhcp": {"dhcpv4_messages": len(dhcp4), "nak_messages": dhcp_naks,
                 "decline_messages": dhcp_declines, "distinct_server_ids": len(dhcp_servers),
                 "dhcpv6_messages": len(dhcp6), "dhcpv6_relay_messages": dhcp6_relays},
        "ipv6": {"packets": len(ipv6), "extension_limit_packets": ipv6_ext_limited,
                 "fragment_packets": ipv6_fragments, "neighbor_discovery_messages": len(nd_messages),
                 "router_advertisements": sum(1 for x in nd_messages if x.get("icmp_message") == "router_advertisement"),
                 "redirect_messages": sum(1 for x in nd_messages if x.get("icmp_message") == "redirect")},
        "cross_protocol_presence": {
            "dns_and_tcp": bool(dns) and any(x.get("transport") == "TCP" for x in parsed),
            "dhcp_and_dns": bool(dhcp4 or dhcp6) and bool(dns),
            "ipv6_nd_and_dhcpv6": bool(nd_messages) and bool(dhcp6)
        },
        "privacy": {"dns_names_in_summary": False, "client_identifiers_in_summary": False}
    }




def _capture_integrity(data, fmt):
    """Validate capture record boundaries and lengths without decoding payloads."""
    if fmt == "PCAP":
        if len(data) < 24:
            return {"format_valid": False, "reason": "truncated_global_header", "records_scanned": 0}
        magic = data[:4]
        valid = (bytes.fromhex("d4c3b2a1"), bytes.fromhex("a1b2c3d4"),
                 bytes.fromhex("4d3cb2a1"), bytes.fromhex("a1b23c4d"))
        if magic not in valid:
            return {"format_valid": False, "reason": "invalid_magic", "records_scanned": 0}
        endian = "little" if magic in (valid[0], valid[2]) else "big"
        pos, count, bad, truncated = 24, 0, 0, False
        while pos < len(data) and count < 5000:
            if pos + 16 > len(data):
                truncated = True
                break
            cap, orig = _num(data,pos+8,4,endian), _num(data,pos+12,4,endian)
            if cap > orig:
                bad += 1
                break
            if cap > len(data)-pos-16:
                truncated = True
                break
            pos += 16 + cap
            count += 1
        return {"format_valid": bad == 0, "records_scanned": count,
                "length_inconsistencies": bad, "truncated_record": truncated,
                "trailing_bytes": len(data)-pos,
                "record_limit_reached": count >= 5000 and pos < len(data)}
    if fmt == "PCAPNG":
        meta = inspect_pcapng(data)
        return {"format_valid": not meta["malformed_block"],
                "blocks_scanned": meta["blocks_scanned"],
                "truncated_or_malformed_block": meta["malformed_block"],
                "unscanned_bytes": meta["unscanned_bytes"],
                "record_limit_reached": meta["scan_truncated_by_limit"]}
    return {"format_valid": False, "reason": "unsupported_format"}


def _pcap_temporal_summary(data, max_records=5000):
    """Summarize classic-PCAP timestamp intervals; never returns packet contents."""
    if len(data) < 24:
        return {"available": False, "reason": "truncated_global_header"}
    layouts = {
        bytes.fromhex("d4c3b2a1"): ("little", 1000000),
        bytes.fromhex("a1b2c3d4"): ("big", 1000000),
        bytes.fromhex("4d3cb2a1"): ("little", 1000000000),
        bytes.fromhex("a1b23c4d"): ("big", 1000000000)}
    magic = data[:4]
    if magic not in layouts:
        return {"available": False, "reason": "unsupported_magic"}
    endian, scale = layouts[magic]
    pos, stamps, malformed = 24, [], False
    while pos + 16 <= len(data) and len(stamps) < max_records:
        sec, frac = _num(data,pos,4,endian), _num(data,pos+4,4,endian)
        cap, orig = _num(data,pos+8,4,endian), _num(data,pos+12,4,endian)
        if frac >= scale or cap > orig or cap > len(data)-pos-16:
            malformed = True
            break
        stamps.append(sec + frac / scale)
        pos += 16 + cap
    intervals = [stamps[i]-stamps[i-1] for i in range(1,len(stamps))]
    ordered = sorted(max(0.0,x) for x in intervals)
    return {"available": True, "timestamp_records": len(stamps),
            "intervals_scanned": len(intervals),
            "timestamps_monotonic": all(x >= 0 for x in intervals),
            "negative_time_jumps": sum(x < 0 for x in intervals),
            "median_interval_seconds": ordered[len(ordered)//2] if ordered else None,
            "max_interval_seconds": max(ordered) if ordered else None,
            "burst_intervals_below_10ms": sum(x < 0.01 for x in intervals if x >= 0),
            "time_scope": "classic_pcap_record_timestamps_only",
            "malformed_timestamp_record": malformed,
            "record_limit_reached": len(stamps) >= max_records and pos < len(data)}


def _tcp_flow_summary(parsed, max_flows=512):
    """Summarize directional TCP sequence continuity; no payload or endpoint values returned."""
    flows = {}
    for index, item in enumerate(parsed):
        if item.get("transport") != "TCP" or item.get("malformed"):
            continue
        src, dst = item.get("src"), item.get("dst")
        sport, dport, seq = item.get("src_port"), item.get("dst_port"), item.get("tcp_sequence")
        if None in (src, dst, sport, dport, seq):
            continue
        key = (src, dst, sport, dport)
        if key not in flows:
            if len(flows) >= max_flows:
                continue
            flows[key] = {"packets": 0, "payload_bytes": 0, "syn": 0, "fin": 0, "rst": 0,
                          "retransmission_candidates": 0, "sequence_gaps": 0,
                          "sequence_overlaps": 0, "expected_next": None, "seen_segments": set()}
        flow = flows[key]
        flags = set(item.get("tcp_flags", []))
        payload_len = max(0, min(int(item.get("tcp_payload_bytes", 0)), 16 * 1024 * 1024))
        flow["packets"] += 1
        flow["payload_bytes"] += payload_len
        flow["syn"] += int("SYN" in flags)
        flow["fin"] += int("FIN" in flags)
        flow["rst"] += int("RST" in flags)
        expected = flow["expected_next"]
        segment = (seq, payload_len)
        if payload_len and segment in flow["seen_segments"]:
            flow["retransmission_candidates"] += 1
        if payload_len:
            flow["seen_segments"].add(segment)
        if expected is not None and payload_len:
            delta = (seq - expected) & 0xffffffff
            if 0 < delta < 0x80000000:
                flow["sequence_gaps"] += 1
            elif delta >= 0x80000000:
                flow["sequence_overlaps"] += 1
        next_seq = (seq + payload_len + int("SYN" in flags) + int("FIN" in flags)) & 0xffffffff
        flow["expected_next"] = next_seq
    totals = {"flows": len(flows), "packets": 0, "payload_bytes": 0,
              "retransmission_candidates": 0, "sequence_gaps": 0,
              "sequence_overlaps": 0, "syn_packets": 0, "fin_packets": 0,
              "rst_packets": 0, "flow_limit_reached": len(flows) >= max_flows,
              "ordering_scope": "capture_packet_order_not_wall_clock",
              "payload_contents_exposed": False}
    for flow in flows.values():
        for source, target in (("packets","packets"),("payload_bytes","payload_bytes"),
                               ("retransmission_candidates","retransmission_candidates"),
                               ("sequence_gaps","sequence_gaps"),("sequence_overlaps","sequence_overlaps"),
                               ("syn","syn_packets"),("fin","fin_packets"),("rst","rst_packets")):
            totals[target] += flow[source]
    return totals

def inspect_network_capture(data, fmt, max_packets=2000, max_packet_bytes=8*1024*1024):
    """Summarize bounded packet headers from classic PCAP or PCAPNG."""
    frames = []
    total_bytes = 0
    truncated = False
    if fmt == "PCAP":
        endian = "little" if data[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else "big"
        link_type = _num(data, 20, 4, endian)
        pos = 24
        while pos + 16 <= len(data) and len(frames) < max_packets and total_bytes < max_packet_bytes:
            cap = _num(data, pos+8, 4, endian)
            if cap > len(data)-pos-16 or cap > _num(data, pos+12, 4, endian):
                break
            if total_bytes + cap > max_packet_bytes:
                truncated = True
                break
            frames.append((data[pos+16:pos+16+cap], link_type))
            total_bytes += cap
            pos += 16 + cap
        truncated = truncated or pos < len(data) and len(frames) >= max_packets
    elif fmt == "PCAPNG":
        pos = 0
        endian = None
        interfaces = []
        while pos + 12 <= len(data) and len(frames) < max_packets and total_bytes < max_packet_bytes:
            if data[pos:pos+4] == b"\x0a\x0d\x0d\x0a":
                if pos + 16 > len(data):
                    break
                bom = data[pos+8:pos+12]
                endian = "big" if bom == b"\x1a\x2b\x3c\x4d" else "little" if bom == b"\x4d\x3c\x2b\x1a" else None
                if endian is None:
                    break
                interfaces = []
            if endian is None:
                break
            block_type = _num(data, pos, 4, endian)
            length = _num(data, pos+4, 4, endian)
            if length < 12 or length % 4 or length > len(data)-pos or _num(data,pos+length-4,4,endian) != length:
                break
            if block_type == 1 and length >= 20:
                interfaces.append(_num(data,pos+8,2,endian))
            elif block_type == 6 and length >= 32:
                iid = _num(data,pos+8,4,endian)
                cap = _num(data,pos+20,4,endian)
                if iid < len(interfaces) and cap <= length-32 and total_bytes + cap <= max_packet_bytes:
                    frames.append((data[pos+28:pos+28+cap], interfaces[iid]))
                    total_bytes += cap
                elif total_bytes + cap > max_packet_bytes:
                    truncated = True
                    break
            elif block_type == 3 and length >= 16 and interfaces:
                orig = _num(data,pos+8,4,endian)
                cap = min(orig,length-16)
                if total_bytes + cap <= max_packet_bytes:
                    frames.append((data[pos+12:pos+12+cap], interfaces[0]))
                    total_bytes += cap
                else:
                    truncated = True
                    break
            pos += length
        truncated = truncated or pos < len(data) and len(frames) >= max_packets
    parsed = [_network_frame(frame, link) for frame, link in frames]
    counts = {}
    for item in parsed:
        key = item.get("transport") or item.get("network", "unknown")
        counts[key] = counts.get(key, 0) + 1
    dns_count = sum(1 for item in parsed if "dns" in item)
    anomaly_summary = _network_anomaly_summary(parsed)
    tcp_flows = _tcp_flow_summary(parsed)
    # Capture-level heuristics: repeated TCP sequence tuples and SYN fan-out.
    tcp_seen = set()
    tcp_repeats = 0
    syn_ports = {}
    for item in parsed:
        if item.get("transport") != "TCP":
            continue
        key = (item.get("src"), item.get("dst"), item.get("src_port"),
               item.get("dst_port"), item.get("tcp_sequence"))
        if key in tcp_seen:
            tcp_repeats += 1
        else:
            tcp_seen.add(key)
        flags = item.get("tcp_flags", [])
        if "SYN" in flags and "ACK" not in flags:
            syn_key = (item.get("src"), item.get("dst"))
            syn_ports.setdefault(syn_key, set()).add(item.get("dst_port"))
    syn_fanout = sum(1 for ports in syn_ports.values() if len(ports) >= 10)
    detections = []
    def add_detection(code, severity, detail, count):
        if count:
            detections.append({"rule_id": code, "severity": severity,
                               "count": count, "description": detail})
    add_detection("NET-CLEARHTTP", "info", "HTTP sin cifrado observado en segmentos TCP", sum(1 for x in parsed if x.get("application") == "HTTP"))
    add_detection("NET-TLS-CLIENTHELLO", "info", "ClientHello TLS identificable; SNI es metadato visible", sum(1 for x in parsed if x.get("tls_client_hello") == "parsed"))
    add_detection("NET-DNS-NXDOMAIN", "low", "Respuestas DNS con RCODE NXDOMAIN", sum(1 for x in parsed if x.get("dns", {}).get("response") and x.get("dns", {}).get("rcode") == 3))
    add_detection("NET-REMOTE-MGMT", "review", "Tráfico hacia puertos de administración remota comunes; validar autorización", sum(1 for x in parsed if x.get("dst_port") in (22, 23, 3389, 5900)))
    add_detection("NET-SMB", "review", "Tráfico hacia puertos SMB; validar exposición y contexto", sum(1 for x in parsed if x.get("dst_port") in (139, 445)))
    add_detection("NET-ICMP-UNREACHABLE", "info", "Mensajes ICMP de destino inalcanzable", sum(1 for x in parsed if x.get("icmp_message") == "destination_unreachable"))
    add_detection("NET-ICMP-ECHO", "info", "Mensajes ICMP de solicitud/respuesta echo", sum(1 for x in parsed if x.get("icmp_message") in ("echo_request", "echo_reply")))
    add_detection("NET-ARP", "info", "Solicitudes y respuestas ARP observadas", sum(1 for x in parsed if x.get("network") == "ARP" and not x.get("malformed")))
    add_detection("NET-IPV6-ND", "info", "Neighbor Solicitation/Advertisement IPv6 observados", sum(1 for x in parsed if x.get("icmp_message") in ("neighbor_solicitation", "neighbor_advertisement")))
    add_detection("NET-DHCP", "info", "Mensajes DHCPv4 observados; opciones de identificación personal omitidas", sum(1 for x in parsed if x.get("application") == "DHCP" and x.get("dhcp_valid")))
    add_detection("NET-DHCPV6", "info", "Mensajes DHCPv6 observados; identificadores de cliente/servidor omitidos", sum(1 for x in parsed if x.get("application") == "DHCPv6" and x.get("dhcpv6_valid")))
    add_detection("NET-TCP-REPEAT-SEQ", "low", "Tuplas TCP con la misma secuencia observadas más de una vez; posible retransmisión o duplicado", tcp_repeats)
    add_detection("NET-TCP-SYN-FANOUT", "review", "Origen con SYN sin ACK hacia diez o más puertos destino distintos; posible sondeo, requiere contexto", syn_fanout)
    add_detection("NET-DNS-SERVFAIL", "low", "Respuestas DNS SERVFAIL observadas; revisar resolutores y contexto", anomaly_summary["dns"]["servfail_responses"])
    add_detection("NET-DNS-LARGE-RRSET", "review", "Respuestas DNS con conjuntos grandes de registros; revisar posible respuesta anómala", anomaly_summary["dns"]["large_rrset_messages"])
    add_detection("NET-DHCP-MULTI-SERVER", "review", "Más de un identificador de servidor DHCPv4 observado; confirmar si todos están autorizados", max(0, anomaly_summary["dhcp"]["distinct_server_ids"] - 1))
    add_detection("NET-DHCP-NAK-DECLINE", "low", "Mensajes DHCP NAK o DECLINE observados; interpretar según el entorno", anomaly_summary["dhcp"]["nak_messages"] + anomaly_summary["dhcp"]["decline_messages"])
    add_detection("NET-IPV6-EXT-LIMIT", "review", "Paquetes IPv6 alcanzaron el límite de cabeceras de extensión del analizador", anomaly_summary["ipv6"]["extension_limit_packets"])
    add_detection("NET-IPV6-FRAGMENT", "info", "Fragmentos IPv6 observados; no se reensamblan", anomaly_summary["ipv6"]["fragment_packets"])
    add_detection("NET-IPV6-REDIRECT", "review", "Mensajes ICMPv6 Redirect observados; validar legitimidad del router", anomaly_summary["ipv6"]["redirect_messages"])
    return {"packets_parsed": len(parsed), "packet_limit": max_packets,
            "header_bytes_parsed": total_bytes, "byte_limit": max_packet_bytes,
            "protocol_counts": counts, "dns_messages": dns_count,
            "anomaly_summary": anomaly_summary,
            "correlation_scope": "capture_wide_co_presence_not_temporal_or_causal",
            "tcp_repeated_sequence_tuples": tcp_repeats,
            "tcp_syn_fanout_sources": syn_fanout,
            "tcp_flow_summary": tcp_flows,
            "malformed_frames": sum(1 for item in parsed if item.get("malformed")),
            "detections": detections, "detection_scope": "heuristic_metadata_only",
            "samples": parsed[:20], "payloads_exposed": False,
            "scan_truncated": truncated}


def inspect(data, filename=""):
    out={"sha256":hashlib.sha256(data).hexdigest(),"size_bytes":len(data)}
    if data.startswith(b"\x7fELF"):
        if len(data)<52: return {**out,"format":"ELF","valid_header":False}
        c,e=data[4],data[5]
        if c not in (1,2) or e not in (1,2): return {**out,"format":"ELF","valid_header":False,"reason":"unsupported_header"}
        en="little" if e==1 else "big"; h=52 if c==1 else 64
        if len(data)<h: return {**out,"format":"ELF","valid_header":False}
        machine=_num(data,18,2,en)
        if c==1: entry,ph,sh=_num(data,24,4,en),_num(data,28,4,en),_num(data,32,4,en); phe,phn,she,shn=(_num(data,x,2,en) for x in (42,44,46,48))
        else: entry,ph,sh=_num(data,24,8,en),_num(data,32,8,en),_num(data,40,8,en); phe,phn,she,shn=(_num(data,x,2,en) for x in (54,56,58,60))
        return {**out,"format":"ELF","valid_header":True,"class_bits":32 if c==1 else 64,"endianness":en,"machine":machine,"entry_point":entry,"program_header_count":min(phn,4096),"section_header_count":min(shn,4096),"program_headers_in_file":ph<=len(data) and (not phn or phe>0 and ph+min(phn,4096)*phe<=len(data)),"section_headers_in_file":sh<=len(data) and (not shn or she>0 and sh+min(shn,4096)*she<=len(data))}
    if data.startswith(b"MZ"):
        if len(data)<64: return {**out,"format":"PE","valid_header":False}
        off=_num(data,60,4)
        if off>len(data)-24 or data[off:off+4]!=b"PE\0\0": return {**out,"format":"PE","valid_header":False,"reason":"invalid_signature"}
        machine=_num(data,off+4,2); sections=_num(data,off+6,2); osz=_num(data,off+20,2); opt=off+24
        magic=_num(data,opt,2) if opt+2<=len(data) else 0
        return {**out,"format":"PE","valid_header":opt+osz<=len(data),"machine":machine,"section_count":min(sections,96),"optional_header_size":osz,"architecture":"PE32" if magic==0x10b else "PE32+" if magic==0x20b else "unknown","section_table_in_file":opt+osz+min(sections,96)*40<=len(data)}
    if data.startswith(b"SQLite format 3\x00"):
        if len(data)<100: return {**out,"format":"SQLite","valid_header":False}
        page=_num(data,16,2,"big"); page=65536 if page==1 else page; enc=_num(data,56,4,"big")
        return {**out,"format":"SQLite","valid_header":512<=page<=65536 and page&(page-1)==0,"page_size":page,"write_version":data[18],"read_version":data[19],"schema_format":_num(data,44,4,"big"),"text_encoding":{1:"UTF-8",2:"UTF-16le",3:"UTF-16be"}.get(enc,"unknown"),"user_version":_num(data,60,4,"big"),"application_id":_num(data,68,4,"big")}
    magic={b"\xd4\xc3\xb2\xa1":"little",b"\xa1\xb2\xc3\xd4":"big",b"\x4d\x3c\xb2\xa1":"little",b"\xa1\xb2\x3c\x4d":"big"}
    if len(data)>=24 and data[:4] in magic:
        en=magic[data[:4]]; pos=24; count=0; malformed=False; total=0
        while pos+16<=len(data) and count<2000:
            cap=_num(data,pos+8,4,en); orig=_num(data,pos+12,4,en)
            if cap>len(data)-pos-16 or cap>orig: malformed=True; break
            total+=cap; pos+=16+cap; count+=1
        return {**out,"format":"PCAP","valid_header":_num(data,4,2,en)==2,"version":str(_num(data,4,2,en))+"."+str(_num(data,6,2,en)),"link_type":_num(data,20,4,en),"packets_scanned":count,"packet_limit":2000,"captured_bytes_scanned":total,"malformed_packet_record":malformed,"unscanned_bytes":len(data)-pos,"network_metadata":inspect_network_capture(data,"PCAP"),"capture_integrity":_capture_integrity(data,"PCAP"),"temporal_metadata":_pcap_temporal_summary(data)}
    if data.startswith(b"\x0a\x0d\x0d\x0a"):
        return {**out,"format":"PCAPNG","recognized":True,**inspect_pcapng(data),"network_metadata":inspect_network_capture(data,"PCAPNG"),"capture_integrity":_capture_integrity(data,"PCAPNG"),"temporal_metadata":{"available":False,"reason":"pcapng_timestamp_resolution_not_normalized","time_scope":"not_analyzed"}}
    return {**out,"format":"unknown","crypto_indicators":{"pem_private_key_marker":b"PRIVATE KEY-----" in data,"pem_certificate_marker":b"-----BEGIN CERTIFICATE-----" in data,"openssh_public_key_marker":b"ssh-ed25519 " in data or b"ssh-rsa " in data,"der_sequence_prefix":data.startswith(b"\x30")}}

def selftest():
    e=bytearray(64); e[:6]=b"\x7fELF\x02\x01"; e[18:20]=(62).to_bytes(2,"little")
    p=bytearray(128); p[:2]=b"MZ"; p[60:64]=(64).to_bytes(4,"little"); p[64:68]=b"PE\0\0"; p[68:70]=(0x8664).to_bytes(2,"little"); p[84:86]=(2).to_bytes(2,"little"); p[88:90]=(0x20b).to_bytes(2,"little")
    q=bytearray(100); q[:16]=b"SQLite format 3\x00"; q[16:18]=(4096).to_bytes(2,"big"); q[56:60]=(1).to_bytes(4,"big")
    c=b"\xd4\xc3\xb2\xa1"+(2).to_bytes(2,"little")+(4).to_bytes(2,"little")+bytes(8)+(65535).to_bytes(4,"little")+(1).to_bytes(4,"little")+bytes(16)
    shb=b"\x0a\x0d\x0d\x0a"+(28).to_bytes(4,"big")+b"\x1a\x2b\x3c\x4d"+(1).to_bytes(2,"big")+bytes(2)+(2**64-1).to_bytes(8,"big")+(28).to_bytes(4,"big")
    idb=(1).to_bytes(4,"big")+(20).to_bytes(4,"big")+(1).to_bytes(2,"big")+bytes(2)+(65535).to_bytes(4,"big")+(20).to_bytes(4,"big")
    epb=(6).to_bytes(4,"big")+(36).to_bytes(4,"big")+bytes(12)+(4).to_bytes(4,"big")+(4).to_bytes(4,"big")+b"ABCD"+(36).to_bytes(4,"big")
    ng=shb+idb+epb
    ng_result=inspect(ng)
    bad_ng=inspect(ng[:-1])
    # Ethernet + IPv4 + UDP + DNS query; only headers are summarized.
    dns = bytes.fromhex("123401000001000000000000") + b"\x03www\x07example\x03com\x00" + bytes.fromhex("00010001")
    udp = (12345).to_bytes(2,"big") + (53).to_bytes(2,"big") + (8+len(dns)).to_bytes(2,"big") + bytes(2) + dns
    ip = bytes([0x45,0]) + (20+len(udp)).to_bytes(2,"big") + bytes(4) + bytes([64,17]) + bytes(2) + bytes([192,0,2,1,8,8,8,8]) + udp
    eth = bytes(12) + bytes.fromhex("0800") + ip
    pcap_net = b"\xd4\xc3\xb2\xa1" + (2).to_bytes(2,"little") + (4).to_bytes(2,"little") + bytes(8) + (65535).to_bytes(4,"little") + (1).to_bytes(4,"little") + bytes(8) + len(eth).to_bytes(4,"little") + len(eth).to_bytes(4,"little") + eth
    net_result = inspect(pcap_net)
    net_meta = net_result.get("network_metadata", {})
    # ICMP metadata fixtures: IPv4 echo request and IPv6 destination unreachable.
    icmp4 = bytes([8, 0, 0, 0]) + bytes(4)
    ip4 = (bytes([0x45, 0]) + (20 + len(icmp4)).to_bytes(2, "big")
           + bytes(4) + bytes([64, 1]) + bytes(2)
           + bytes([192, 0, 2, 10, 198, 51, 100, 20]) + icmp4)
    frame4 = bytes(12) + bytes.fromhex("0800") + ip4
    icmp4_meta = _network_frame(frame4, 1)
    icmp6 = bytes([1, 0, 0, 0]) + bytes(4)
    ip6 = (bytes([0x60, 0, 0, 0]) + len(icmp6).to_bytes(2, "big")
           + bytes([58, 64]) + bytes.fromhex("20010db8000000000000000000000001")
           + bytes.fromhex("20010db8000000000000000000000002") + icmp6)
    frame6 = bytes(12) + bytes.fromhex("86dd") + ip6
    icmp6_meta = _network_frame(frame6, 1)
    arp_body = bytes.fromhex("0001080006040001") + bytes.fromhex("001122334455c000020a") + bytes.fromhex("000000000000c0000201")
    arp_meta = _network_frame(bytes(12) + bytes.fromhex("0806") + arp_body, 1)
    nd_body = bytes([135, 0, 0, 0]) + bytes(4) + bytes.fromhex("20010db8000000000000000000000009")
    nd_ip = (bytes([0x60, 0, 0, 0]) + len(nd_body).to_bytes(2, "big") + bytes([58, 255]) +
             bytes.fromhex("20010db8000000000000000000000001") +
             bytes.fromhex("ff0200000000000000000001ff000009") + nd_body)
    nd_meta = _network_frame(bytes(12) + bytes.fromhex("86dd") + nd_ip, 1)
    # Synthetic DHCPv4 and DHCPv6 messages; identifiers are never surfaced.
    dhcp4 = bytearray(240); dhcp4[0]=1; dhcp4[1]=1; dhcp4[2]=6
    dhcp4[236:240]=bytes.fromhex("63825363")
    dhcp4 += bytes([53,1,1,51,4,0,0,14,16,54,4,192,0,2,1,255])
    dhcp4_meta = _dhcp_app_metadata(bytes(dhcp4), 68, 67)
    dhcp6 = bytes([1,0x12,0x34,0x56]) + bytes([0,23,0,16]) + bytes.fromhex("20010db8000000000000000000000001")
    dhcp6_meta = _dhcp_app_metadata(dhcp6, 546, 547)
    # TCP capture-level heuristics and UDP service metadata fixtures.
    tcp_frames = []
    for port in list(range(80, 90)) + [80]:
        tcp = ((40000).to_bytes(2,"big") + port.to_bytes(2,"big")
               + (100).to_bytes(4,"big") + bytes(4) + bytes([0x50,0x02])
               + bytes(6))
        tcp_ip = (bytes([0x45,0]) + (40).to_bytes(2,"big") + bytes(4)
                  + bytes([64,6]) + bytes(2)
                  + bytes([192,0,2,10,198,51,100,20]) + tcp)
        tcp_frames.append(bytes(12)+bytes.fromhex("0800")+tcp_ip)
    tcp_pcap = (b"\xd4\xc3\xb2\xa1" + (2).to_bytes(2,"little")
                + (4).to_bytes(2,"little") + bytes(8)
                + (65535).to_bytes(4,"little") + (1).to_bytes(4,"little"))
    for index, packet in enumerate(tcp_frames):
        tcp_pcap += (index+1).to_bytes(4,"little") + bytes(4)
        tcp_pcap += len(packet).to_bytes(4,"little") + len(packet).to_bytes(4,"little") + packet
    tcp_capture_meta = inspect(tcp_pcap).get("network_metadata", {})
    tcp_meta = _network_frame(tcp_frames[0],1)
    udp_header = ((12345).to_bytes(2,"big") + (123).to_bytes(2,"big")
                  + (8).to_bytes(2,"big") + bytes(2))
    udp_ip = (bytes([0x45,0]) + (28).to_bytes(2,"big") + bytes(4)
              + bytes([64,17]) + bytes(2)
              + bytes([192,0,2,10,198,51,100,20]) + udp_header)
    udp_meta = _network_frame(bytes(12)+bytes.fromhex("0800")+udp_ip,1)
    dhcp_tests = {
        "dhcpv4_discover_metadata": dhcp4_meta.get("dhcp_valid") and dhcp4_meta.get("dhcp_message_type") == "discover" and dhcp4_meta.get("dhcp_lease_seconds") == 3600,
        "dhcpv4_identifiers_hidden": dhcp4_meta.get("client_identifier_exposed") is False and dhcp4_meta.get("hostname_exposed") is False,
        "dhcpv6_solicit_metadata": dhcp6_meta.get("dhcpv6_valid") and dhcp6_meta.get("dhcpv6_message_type") == "solicit" and dhcp6_meta.get("dhcpv6_transaction_id") == "123456",
        "dhcpv6_identifiers_hidden": dhcp6_meta.get("client_identifier_exposed") is False and dhcp6_meta.get("server_identifier_exposed") is False,
        "dhcpv4_malformed_rejected": _dhcp_app_metadata(bytes(dhcp4[:-2]),68,67).get("dhcp_valid") is False
    }
    dns_query = bytes.fromhex("12348180000100010000000003777777076578616d706c6503636f6d0000010001c00c000100010000003c0004c0000201")
    dns_report = inspect_dns_message(dns_query)
    dns_bad = inspect_dns_message(dns_query[:-1])
    dns_tests = {
        "dns_answer_a_parsed": dns_report.get("valid") and dns_report.get("records", [{}])[0].get("value") == "192.0.2.1",
        "dns_malformed_rdata_rejected": dns_bad.get("valid") is False,
        "dns_payload_content_hidden": dns_report.get("payload_contents_exposed") is False
    }
    integrity_good = _capture_integrity(c, "PCAP")
    integrity_bad = _capture_integrity(c[:-3], "PCAP")
    temporal_good = _pcap_temporal_summary(c)
    return {"pcap_integrity_valid": integrity_good.get("format_valid") is True and integrity_good.get("records_scanned") == 1, "pcap_truncation_detected": integrity_bad.get("truncated_record") is True, "pcap_temporal_metadata": temporal_good.get("available") is True and temporal_good.get("timestamp_records") == 1, **dhcp_tests, "dns_answer_a_parsed": dns_tests["dns_answer_a_parsed"], "dns_malformed_rdata_rejected": dns_tests["dns_malformed_rdata_rejected"], "dns_payload_content_hidden": dns_tests["dns_payload_content_hidden"], "elf_header":inspect(bytes(e))["format"]=="ELF" and inspect(bytes(e))["valid_header"],"pe_header":inspect(bytes(p))["format"]=="PE" and inspect(bytes(p))["architecture"]=="PE32+","sqlite_header":inspect(bytes(q))["format"]=="SQLite" and inspect(bytes(q))["valid_header"],"pcap_header":inspect(c)["format"]=="PCAP" and inspect(c)["packets_scanned"]==1,"pcapng_blocks":ng_result["format"]=="PCAPNG" and ng_result["blocks_scanned"]==3 and ng_result["interfaces"]==1 and ng_result["packets_scanned"]==1 and ng_result["captured_bytes_scanned"]==4,"pcapng_malformed_rejected":bad_ng["format"]=="PCAPNG" and bad_ng["malformed_block"],"network_ipv4_udp_dns":net_meta.get("dns_messages")==1 and net_meta.get("samples",[{}])[0].get("dns",{}).get("first_question")=="www.example.com","network_payloads_hidden":net_meta.get("payloads_exposed") is False,"icmpv4_echo_metadata":icmp4_meta.get("transport")=="ICMP" and icmp4_meta.get("icmp_message")=="echo_request" and "payload" not in icmp4_meta,"icmpv6_unreachable_metadata":icmp6_meta.get("transport")=="ICMPv6" and icmp6_meta.get("icmp_message")=="destination_unreachable","arp_request_metadata":arp_meta.get("network")=="ARP" and arp_meta.get("arp_operation")=="request" and arp_meta.get("arp_target_ip")=="192.0.2.1","ipv6_neighbor_solicitation_metadata":nd_meta.get("icmp_message")=="neighbor_solicitation" and nd_meta.get("nd_target")=="2001:db8:0:0:0:0:0:9","http_metadata_only":_tcp_app_metadata(b"GET /health HTTP/1.1\r\nHost: example.test\r\n\r\nBODY").get("http_host")=="example.test" and "BODY" not in str(_tcp_app_metadata(b"GET /health HTTP/1.1\r\nHost: example.test\r\n\r\nBODY")),"tls_clienthello_metadata":_tcp_app_metadata(bytes.fromhex("160301002f0100002b0303")+bytes(32)+bytes.fromhex("000002130101000000")).get("tls_client_hello")=="parsed",
    "icmpv4_extended_type": _network_frame(frame4[:-8] + bytes([5,0]) + bytes(6),1).get("icmp_message") == "redirect",
    "tcp_sequence_metadata": tcp_meta.get("tcp_sequence") == 100 and "SYN" in tcp_meta.get("tcp_flags",[]),
    "tcp_repeat_and_syn_fanout": tcp_capture_meta.get("tcp_repeated_sequence_tuples") == 1 and tcp_capture_meta.get("tcp_syn_fanout_sources") == 1,
    "udp_ntp_service_hint": udp_meta.get("udp_service_hint") == "NTP",
    "tcp_flow_sequence_gap_and_privacy": (
        _tcp_flow_summary([
            {"transport":"TCP","src":"192.0.2.1","dst":"198.51.100.2","src_port":1234,"dst_port":80,
             "tcp_sequence":100,"tcp_payload_bytes":10,"tcp_flags":["SYN"]},
            {"transport":"TCP","src":"192.0.2.1","dst":"198.51.100.2","src_port":1234,"dst_port":80,
             "tcp_sequence":112,"tcp_payload_bytes":5,"tcp_flags":["ACK"]}
        ])["sequence_gaps"] == 1
        and _tcp_flow_summary([
            {"transport":"TCP","src":"192.0.2.1","dst":"198.51.100.2","src_port":1234,"dst_port":80,
             "tcp_sequence":100,"tcp_payload_bytes":10,"tcp_flags":["SYN"]},
            {"transport":"TCP","src":"192.0.2.1","dst":"198.51.100.2","src_port":1234,"dst_port":80,
             "tcp_sequence":111,"tcp_payload_bytes":5,"tcp_flags":["ACK"]}
        ])["payload_contents_exposed"] is False
    ),
    "dns_dhcp_ipv6_anomaly_summary": (
        _network_anomaly_summary([{"dns": dns_report}, dhcp4_meta, dhcp6_meta, nd_meta])["privacy"] ==
        {"dns_names_in_summary": False, "client_identifiers_in_summary": False}
        and _network_anomaly_summary([{"dns": dns_report}])["dns"]["messages"] == 1
        and _network_anomaly_summary([dhcp4_meta])["dhcp"]["dhcpv4_messages"] == 1
        and _network_anomaly_summary([dhcp6_meta])["dhcp"]["dhcpv6_messages"] == 1
    )}


def inspect_dns_message(data, max_records=64):
    """Bounded DNS metadata parser. Never returns TXT/RDATA contents."""
    if len(data) < 12:
        return {"valid": False, "reason": "short_header"}
    flags = _num(data, 2, 2, "big")
    counts = [_num(data, off, 2, "big") for off in (4, 6, 8, 10)]
    qd, an, ns, ar = counts
    if sum(counts) > max_records:
        return {"valid": False, "reason": "record_limit", "record_count": sum(counts)}
    pos = 12

    def read_name(buf, offset):
        labels, cursor, jumped, seen, consumed = [], offset, False, set(), offset
        total = 0
        for _ in range(128):
            if cursor >= len(buf):
                raise ValueError("name_truncated")
            length = buf[cursor]
            if length & 0xC0 == 0xC0:
                if cursor + 1 >= len(buf):
                    raise ValueError("pointer_truncated")
                pointer = ((length & 0x3F) << 8) | buf[cursor + 1]
                if pointer >= len(buf) or pointer in seen:
                    raise ValueError("pointer_invalid")
                seen.add(pointer)
                if not jumped:
                    consumed = cursor + 2
                cursor, jumped = pointer, True
                continue
            if length & 0xC0:
                raise ValueError("label_type_invalid")
            cursor += 1
            if length == 0:
                if not jumped:
                    consumed = cursor
                return (".".join(labels) or "."), consumed
            if length > 63 or cursor + length > len(buf):
                raise ValueError("label_truncated")
            total += length + 1
            if total > 253:
                raise ValueError("name_too_long")
            labels.append(buf[cursor:cursor + length].decode("ascii", "replace"))
            cursor += length
        raise ValueError("pointer_depth")

    questions = []
    records = []
    try:
        for _ in range(qd):
            name, pos = read_name(data, pos)
            if pos + 4 > len(data):
                raise ValueError("question_truncated")
            qtype, qclass = _num(data, pos, 2, "big"), _num(data, pos + 2, 2, "big")
            pos += 4
            questions.append({"name": name, "type": qtype, "class": qclass})
        for section, count in (("answer", an), ("authority", ns), ("additional", ar)):
            for _ in range(count):
                name, pos = read_name(data, pos)
                if pos + 10 > len(data):
                    raise ValueError("rr_header_truncated")
                rtype = _num(data, pos, 2, "big")
                rclass = _num(data, pos + 2, 2, "big")
                ttl = _num(data, pos + 4, 4, "big")
                rdlen = _num(data, pos + 8, 2, "big")
                pos += 10
                if pos + rdlen > len(data):
                    raise ValueError("rdata_truncated")
                item = {"section": section, "name": name, "type": rtype,
                        "class": rclass, "ttl": ttl, "rdata_length": rdlen}
                if rtype == 1 and rdlen == 4:
                    item["value"] = ".".join(str(x) for x in data[pos:pos+4])
                elif rtype == 28 and rdlen == 16:
                    import ipaddress
                    item["value"] = ipaddress.IPv6Address(data[pos:pos+16]).compressed
                elif rtype == 5:
                    cname, _ = read_name(data, pos)
                    item["value"] = cname
                elif rtype == 15 and rdlen >= 3:
                    exchange, _ = read_name(data, pos + 2)
                    item["preference"] = _num(data, pos, 2, "big")
                    item["value"] = exchange
                elif rtype == 16:
                    item["txt_segments"] = min(data[pos:pos+rdlen].count(b"\x00") + 1, 32)
                    item["content_exposed"] = False
                records.append(item)
                pos += rdlen
    except (ValueError, IndexError):
        return {"valid": False, "reason": "malformed_message",
                "questions_parsed": len(questions), "records_parsed": len(records)}
    rcode = flags & 15
    return {"valid": True, "id": _num(data, 0, 2, "big"),
            "response": bool(flags & 0x8000), "rcode": rcode,
            "truncated": bool(flags & 0x0200), "recursion_desired": bool(flags & 0x0100),
            "recursion_available": bool(flags & 0x0080),
            "counts": {"questions": qd, "answers": an, "authority": ns, "additional": ar},
            "questions": questions[:16], "records": records[:max_records],
            "records_truncated": len(records) > max_records,
            "payload_contents_exposed": False}
