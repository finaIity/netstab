import sys
import time
import platform
import subprocess
import stun
from ping3 import ping

def netstab(host, count=5, interval=1):
    print(f"Pinging {host} {count} times every {interval} seconds interval: ")
    for i in range(count):
        delay = ping(host)
        if delay is None:
            print(f"Ping {i+1}: Request timed out.")
        else:
            print(f"Ping {i+1}: Response time = {delay * 1000:.2f} ms.")
        time.sleep(interval)

def nat_type():
    try:
        nat_type, external_ip, external_port = stun.get_ip_info()
        print(f"External IP Address: {external_ip}")
        print(f"External Port: {external_port}")
        return f"NAT Type: {nat_type}"
    except Exception as e:
        print(f"Error determining NAT type: {e}")
        return "NAT Type: Unknown"

if __name__== "__main__":
    if len(sys.argv) != 2:
        print("Usage: python netstab.py <hostname>")
        sys.exit(1)
    
    host = sys.argv[1]
    netstab(host)
    print("\nCHecking NAT type...")
    nat_result = nat_type()
    
