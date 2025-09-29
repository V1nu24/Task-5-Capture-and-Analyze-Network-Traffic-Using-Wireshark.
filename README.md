# Task-5-Capture-and-Analyze-Network-Traffic-Using-Wireshark.
Objective: Capture live network packets and identify basic protocols and traffic types.

### Installation
- **Windows**: Download from [wireshark.org](https://www.wireshark.org/download.html)
- **Linux**: `sudo apt install wireshark` or `sudo yum install wireshark`

### Starting Packet Capture
1. Launch Wireshark as administrator/root
2. Select network interface (Ethernet, Wi-Fi, etc.)
3. Click **Start** to begin capturing packets
4. Click **Stop** to end capture

## Basic Interface Components

### Main Areas
- **Packet List Pane**: Shows captured packets chronologically
- **Packet Details Pane**: Displays protocol layers of selected packet
- **Packet Bytes Pane**: Shows raw hexadecimal and ASCII data
- **Display Filter Bar**: Apply filters to view specific traffic

## Essential Display Filters

### Protocol Filters
```
http              # HTTP traffic only
https             # HTTPS/TLS traffic
tcp               # TCP packets
udp               # UDP packets
icmp              # ICMP packets (ping, etc.)
dns               # DNS queries and responses
dhcp              # DHCP traffic
arp               # ARP packets
```

### IP Address Filters
```
ip.addr == 192.168.1.1          # Traffic to/from specific IP
ip.src == 192.168.1.100         # Traffic from specific source IP
ip.dst == 8.8.8.8               # Traffic to specific destination IP
ip.addr == 192.168.1.0/24       # Traffic within subnet
not ip.addr == 192.168.1.1      # Exclude specific IP
```

### Port Filters
```
tcp.port == 80                   # HTTP traffic (port 80)
tcp.port == 443                  # HTTPS traffic (port 443)
tcp.port == 22                   # SSH traffic
udp.port == 53                   # DNS queries
tcp.srcport == 3389              # RDP source traffic
tcp.dstport == 21                # FTP destination traffic
```

### HTTP-Specific Filters
```
http.request.method == "GET"     # HTTP GET requests
http.request.method == "POST"    # HTTP POST requests
http.response.code == 200        # HTTP 200 OK responses
http.response.code == 404        # HTTP 404 Not Found
http.host contains "google.com"  # Requests to Google domains
http.user_agent contains "curl"  # Requests from curl
```
### Advanced Filtering

#### Logical Operators
```
tcp.port == 80 or tcp.port == 443        # HTTP or HTTPS
ip.src == 192.168.1.1 and tcp.port == 22 # SSH from specific IP
not dns                                   # Exclude DNS traffic
tcp.port == 80 || udp.port == 53         # Alternative OR syntax
```

#### Content Filtering
```
frame contains "password"         # Packets containing "password"
http contains "login"            # HTTP packets with "login"
tcp contains "malware"           # TCP packets containing "malware"
data contains 41:41:41           # Hex search (AAA in ASCII)
```

#### Time-Based Filters
```
frame.time >= "2023-12-01 10:00:00"     # Packets after specific time
frame.time_relative > 10                 # Packets after 10 seconds from start
```

## Cybersecurity Analysis Filters

### Suspicious Activity Detection
```
# Failed login attempts
http.request.method == "POST" and http contains "login"

# Large file transfers
frame.len > 1000

# Unusual ports
tcp.port > 10000 or udp.port > 10000

# Non-standard HTTP methods
http.request.method == "TRACE" or http.request.method == "OPTIONS"

# Potential data exfiltration
dns and frame.len > 100
```

### Malware Analysis
```
# Suspicious DNS queries
dns.qry.name contains ".tk" or dns.qry.name contains ".ml"

# HTTP downloads
http.request.method == "GET" and http.request.uri contains ".exe"

# Encrypted traffic on unusual ports
tls and not (tcp.port == 443 or tcp.port == 993 or tcp.port == 465)

# Beaconing detection (regular intervals)
tcp.flags == 0x18 and tcp.len == 0
```

### Network Security Monitoring
```
# Port scanning detection
tcp.flags.syn == 1 and tcp.flags.ack == 0

# ARP spoofing detection
arp.opcode == 2

# ICMP tunneling
icmp.type == 8 and data.len > 48

# Unusual user agents
http.user_agent contains "scanner" or http.user_agent contains "bot"
```
## Common Analysis Workflows

### 1. Web Traffic Analysis
```
1. Apply filter: http or https
2. Look for POST requests: http.request.method == "POST"
3. Examine response codes: http.response.code
4. Follow HTTP streams for full conversations
```

### 2. DNS Investigation
```
1. Filter DNS traffic: dns
2. Check query types: dns.qry.type
3. Look for suspicious domains: dns.qry.name
4. Analyze response times and errors
```

### 3. Network Troubleshooting
```
1. Filter by host: ip.addr == [target_ip]
2. Check TCP flags: tcp.flags
3. Look for retransmissions: tcp.analysis.retransmission
4. Examine RTT: tcp.analysis.ack_rtt
```
## Troubleshooting

### Common Issues
**No packets captured:**
- Run Wireshark as administrator/root
- Check network interface selection
- Verify network activity exists

**Too many packets:**
- Apply more specific filters
- Use capture filters instead of display filters
- Limit capture duration or packet count


