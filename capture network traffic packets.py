from scapy.all import sniff, IP, TCP, UDP, ICMP
import datetime

def get_protocol_name(protocol_number):
    """Helper function to map protocol numbers to names."""
    protocols = {
        1: "ICMP",
        6: "TCP",
        17: "UDP"
    }
    return protocols.get(protocol_number, f"Other ({protocol_number})")

def process_packet(packet):
    """
    Callback function executed for every captured packet.
    Analyzes the packet structure and prints relevant information.
    """
    # Get the current timestamp
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    
    # Check if the packet has an IP layer
    if packet.haslayer(IP):
        ip_layer = packet.getlayer(IP)
        src_ip = ip_layer.src
        dst_ip = ip_layer.dst
        protocol_num = ip_layer.proto
        protocol_name = get_protocol_name(protocol_num)
        
        # Initialize port variables
        src_port = "N/A"
        dst_port = "N/A"
        payload_length = 0
        
        # Check for TCP layer
        if packet.haslayer(TCP):
            tcp_layer = packet.getlayer(TCP)
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport
            payload_length = len(tcp_layer.payload)
            
        # Check for UDP layer
        elif packet.haslayer(UDP):
            udp_layer = packet.getlayer(UDP)
            src_port = udp_layer.sport
            dst_port = udp_layer.dport
            payload_length = len(udp_layer.payload)
            
        # Check for ICMP layer
        elif packet.haslayer(ICMP):
            icmp_layer = packet.getlayer(ICMP)
            src_port = f"Type:{icmp_layer.type}"
            dst_port = f"Code:{icmp_layer.code}"
            payload_length = len(icmp_layer.payload)

        # Print the formatted packet information
        print(f"[{timestamp}] {protocol_name:5} | "
              f"{src_ip:15}:{src_port:<5} -> {dst_ip:15}:{dst_port:<5} | "
              f"Payload: {payload_length} bytes")
              
        # Optional: Print a small hex dump of the payload for deep analysis
        # Be careful with this in production, as it can expose sensitive data
        # if payload_length > 0:
        #     print(packet.getlayer(TCP).payload.hexdump())

def start_sniffing(interface=None):
    """
    Starts the packet capture process.
    """
    print("="*70)
    print("Starting Network Sniffer...")
    print("Press Ctrl+C to stop capturing.")
    print("="*70)
    
    try:
        # sniff() parameters:
        # iface: The network interface to sniff on (e.g., 'eth0', 'Wi-Fi'). 
        #        If None, Scapy chooses the default interface.
        # prn: The callback function to process each packet.
        # store: 0 means don't store packets in memory (prevents memory leaks).
        sniff(iface=interface, prn=process_packet, store=0)
    except KeyboardInterrupt:
        print("\n[!] Sniffer stopped by user.")
    except PermissionError:
        print("\n[!] Error: Insufficient privileges. Please run as Root/Administrator.")
    except Exception as e:
        print(f"\n[!] An error occurred: {e}")

if __name__ == "__main__":
    # You can specify your network interface here, e.g., "eth0", "wlan0", "Wi-Fi"
    # Leave as None to use the system's default interface.
    NETWORK_INTERFACE = None 
    
    start_sniffing(interface=NETWORK_INTERFACE)