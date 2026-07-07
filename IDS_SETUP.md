# Network Intrusion Detection System Configuration with Snort

[cite_start]This deployment establishes specialized inspection matrices to evaluate structural behaviors across OSI layers 3 and 4[cite: 42].

## Rules Parsing Mechanics

1. **ICMP Ping Flood Detection (`sid:1000001`):**
   * [cite_start]Tracks standard ICMP Type 8 Echo Requests targeting the inside scope (`$HOME_NET`)[cite: 41, 42].
   * [cite_start]The `detection_filter` flag isolates sources exceeding a frequency threshold of 20 requests within a 5-second interval.

2. **Nmap Port Scan Detection (`sid:1000002`):**
   * [cite_start]Evaluates inbound TCP connections specifically tracking packets with exclusive SYN (`flags:S`) headers active[cite: 41, 42].
   * [cite_start]Triggers an alert when an external device initiates handshakes toward more than 30 separate destination sockets within 10 seconds.

3. **Path Traversal Identification (`sid:1000004`):**
   * [cite_start]Inspects incoming payload layers destined for internal Web Services over port 80[cite: 26, 41, 42].
   * The `content:"../"` pattern matches directory escaping vectors used to compromise systems.

## Run Commands
[cite_start]To launch Snort locally using this rules asset, run[cite: 42]:
```bash
snort -A console -q -c /etc/snort/snort.conf -i eth0