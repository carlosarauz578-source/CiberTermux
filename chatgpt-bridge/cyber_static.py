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
        return {**out,"format":"PCAP","valid_header":_num(data,4,2,en)==2,"version":str(_num(data,4,2,en))+"."+str(_num(data,6,2,en)),"link_type":_num(data,20,4,en),"packets_scanned":count,"packet_limit":2000,"captured_bytes_scanned":total,"malformed_packet_record":malformed,"unscanned_bytes":len(data)-pos}
    if data.startswith(b"\x0a\x0d\x0d\x0a"):
        return {**out,"format":"PCAPNG","recognized":True,**inspect_pcapng(data)}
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
    return {"elf_header":inspect(bytes(e))["format"]=="ELF" and inspect(bytes(e))["valid_header"],"pe_header":inspect(bytes(p))["format"]=="PE" and inspect(bytes(p))["architecture"]=="PE32+","sqlite_header":inspect(bytes(q))["format"]=="SQLite" and inspect(bytes(q))["valid_header"],"pcap_header":inspect(c)["format"]=="PCAP" and inspect(c)["packets_scanned"]==1,"pcapng_blocks":ng_result["format"]=="PCAPNG" and ng_result["blocks_scanned"]==3 and ng_result["interfaces"]==1 and ng_result["packets_scanned"]==1 and ng_result["captured_bytes_scanned"]==4,"pcapng_malformed_rejected":bad_ng["format"]=="PCAPNG" and bad_ng["malformed_block"]}
