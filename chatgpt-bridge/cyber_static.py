"""Bounded static parsers. Read-only; no extraction, network access, or execution."""
import hashlib

def _num(b,o,n,e="little"):
    if o<0 or o+n>len(b): raise ValueError("truncated")
    return int.from_bytes(b[o:o+n],e)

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
        return {**out,"format":"PCAPNG","recognized":True,"block_parser":"not_yet_enabled"}
    return {**out,"format":"unknown","crypto_indicators":{"pem_private_key_marker":b"PRIVATE KEY-----" in data,"pem_certificate_marker":b"-----BEGIN CERTIFICATE-----" in data,"openssh_public_key_marker":b"ssh-ed25519 " in data or b"ssh-rsa " in data,"der_sequence_prefix":data.startswith(b"\x30")}}

def selftest():
    e=bytearray(64); e[:6]=b"\x7fELF\x02\x01"; e[18:20]=(62).to_bytes(2,"little")
    p=bytearray(128); p[:2]=b"MZ"; p[60:64]=(64).to_bytes(4,"little"); p[64:68]=b"PE\0\0"; p[68:70]=(0x8664).to_bytes(2,"little"); p[84:86]=(2).to_bytes(2,"little"); p[88:90]=(0x20b).to_bytes(2,"little")
    q=bytearray(100); q[:16]=b"SQLite format 3\x00"; q[16:18]=(4096).to_bytes(2,"big"); q[56:60]=(1).to_bytes(4,"big")
    c=b"\xd4\xc3\xb2\xa1"+(2).to_bytes(2,"little")+(4).to_bytes(2,"little")+bytes(8)+(65535).to_bytes(4,"little")+(1).to_bytes(4,"little")+bytes(16)
    return {"elf_header":inspect(bytes(e))["format"]=="ELF" and inspect(bytes(e))["valid_header"],"pe_header":inspect(bytes(p))["format"]=="PE" and inspect(bytes(p))["architecture"]=="PE32+","sqlite_header":inspect(bytes(q))["format"]=="SQLite" and inspect(bytes(q))["valid_header"],"pcap_header":inspect(c)["format"]=="PCAP" and inspect(c)["packets_scanned"]==1}
