#AI Usage Declaration:
#I used Claude as an error checking tool once I had written the initial code and to understand the structure of a pcap file

from scapy.all import IP, UDP, DNS, DNSQR, DNSRR, rdpcap, wrpcap


def build_response(packet, spoof_ip, ttl):
    #helper method to construct the packet with the spoofed version of the original details/the details specified in the assignment handout
    return (
        IP(src=packet[IP].dst, dst=packet[IP].src) /
        UDP(sport=packet[UDP].dport, dport = packet[UDP].sport) /
        DNS(
            id = packet[DNS].id,
            qr = 1,
            aa = 1,
            rd = packet[DNS].rd,
            ra = 0,
            opcode = 0,
            rcode = 0,
            qd = DNSQR(qname=packet[DNS].qd.qname, qtype=1),
            an = DNSRR(
                rrname = packet[DNS].qd.qname,
                type="A",
                rclass="IN",
                ttl=ttl,
                rdata=spoof_ip
            )
        )
    )
        
def generate_spoofed_responses(input_pcap, output_pcap, spoof_map, ttl=60):
    packets = rdpcap(input_pcap)
    spoofed_packets = []
    output = {
        "total_packets": len(packets),
        "dns_queries_seen": 0,
        "spoofed": 0,
        "ignored": 0,
        "spoofed_queries": []
        }
    #checks to see if the packet passes every condition required for the spoofed packets, if it does then constructs the spoofed package and appends to a list and updates the output details for the python dictionary
    for packet in packets:
        if not (packet.haslayer(IP) and packet.haslayer(UDP) and packet.haslayer(DNS)):
            continue
        if not packet[UDP].dport == 53:
            continue
        if not packet[DNS].qr == 0:
            continue
        output["dns_queries_seen"] += 1
        if not packet[DNS].opcode == 0:
            continue 
        if not packet[DNS].qdcount == 1:
            continue
        if not packet[DNS].qd.qtype == 1:
            continue
        if not packet[DNS].qd.qclass == 1:
            continue
        domain_name = packet[DNS].qd.qname.decode().rstrip(".").lower()
        if not domain_name in spoof_map:
            continue 
        output["spoofed"] += 1
        output["spoofed_queries"].append({ "qname":domain_name, "answer":spoof_map.get(domain_name), "txid":int(packet[DNS].id)})
        response = build_response(packet, spoof_map.get(domain_name), ttl)
        spoofed_packets.append(response)
    output["ignored"] = output["total_packets"] - output ["spoofed"]
    wrpcap(output_pcap, spoofed_packets)
    return output    