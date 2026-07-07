import sys
from scapy.all import sniff, IP, TCP, UDP, ICMP

def packet_callback(packet):
    # Check if the packet has an IP (Network) layer
    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        proto = packet[IP].proto
        
        # Determine the protocol name
        protocol_name = "Unknown"
        if proto == 6:
            protocol_name = "TCP"
        elif proto == 17:
            protocol_name = "UDP"
        elif proto == 1:
            protocol_name = "ICMP"

        print(f"\n[+] New Packet: {src_ip} -> {dst_ip} | Protocol: {protocol_name}")

        # Check for Transport Layer Payloads
        payload = ""
        if TCP in packet and packet[TCP].payload:
            payload = bytes(packet[TCP].payload)
        elif UDP in packet and packet[UDP].payload:
            payload = bytes(packet[UDP].payload)

        # Print payload if it exists (decoded cleanly, replacing unprintable bytes)
        if payload:
            # Displaying the first 100 characters of the payload for readability
            readable_payload = payload.decode('utf-8', errors='replace')[:100]
            print(f"    Payload Snippet: {readable_payload}")
        else:
            print("    Payload: [Empty or Non-Text]")

def main():
    print("="*60)
    print("        STARTING BASIC NETWORK SNIFFER (Press Ctrl+C to Stop)        ")
    print("="*60)
    
    try:
        # Sniff packets continuously, passing each captured packet to our callback
        sniff(prn=packet_callback, store=False)
    except KeyboardInterrupt:
        print("\n[-] Sniffer stopped by user.")
        sys.exit(0)
    except PermissionError:
        print("\n[!] Error: Please run this script with Administrator/Sudo privileges.")
        sys.exit(1)

if __name__ == "__main__":
    main()