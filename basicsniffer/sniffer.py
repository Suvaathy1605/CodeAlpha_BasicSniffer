import socket
import struct

def start_sniffer():
    try:
        sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)

        host_ip = socket.gethostbyname(socket.gethostname())

        sniffer.bind((host_ip, 0))

        sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)

        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)

        print("Sniffer started... Press CTRL+C to stop\n")

        while True:
            raw_data, addr = sniffer.recvfrom(65535)

            ip_header = raw_data[0:20]

            unpacked_data = struct.unpack('!BBHHHBBH4s4s', ip_header)

            version_ihl = unpacked_data[0]
            version = version_ihl >> 4
            ttl = unpacked_data[5]
            protocol = unpacked_data[6]

            source_ip = socket.inet_ntoa(unpacked_data[8])
            dest_ip = socket.inet_ntoa(unpacked_data[9])

            print(f"Version: {version} | TTL: {ttl} | Protocol: {protocol}")
            print(f"Source: {source_ip} -> Destination: {dest_ip}\n")

    except KeyboardInterrupt:
        print("\nSniffer stopped.")
        sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)

    except PermissionError:
        print("Run this program as Administrator!")

start_sniffer()
