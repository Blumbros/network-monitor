#!/bin/bash

dns_threshold=20
interface="wlp0s20f3"
packet_limit=100
packet_threshold=50
suspicious_ports="21 23 445 3389 5900"

timestamp=$(date +"%Y-%m-%d_%H-%M-%S")

capture_file="/tmp/capture_${timestamp}.pcapng"
report_dir="$HOME/network-monitor/reports"
report_file="$report_dir/report_${timestamp}.txt"
mkdir -p "$report_dir"

show_settings(){
echo "Network Monitor Started"
echo "Interface: $interface"
echo "Packet_limit: $packet_limit"
echo "Timestamp: $timestamp"
echo "Capture_file: $capture_file"
}
start_capture() {
echo
echo "Starting packet capture..."
sudo tshark -i "$interface" -c "$packet_limit" -w "$capture_file"
capture_status=$?
echo "Capture finished."
if [ "$capture_status" -eq 0 ]; then
sudo chown "$USER":"$(id -gn)" "$capture_file"
sudo chmod 640 "$capture_file"
echo "Capture completed successfully."
return 0
else
echo "Capture failed."
return 1
fi
}
analyze_capture()
{
echo
echo "===== Capture Analysis ====="
status="NORMAL"
reasons=""
packet_count=$(tshark -r "$capture_file" 2>/dev/null | wc -l)
echo "Packets captured: $packet_count"
echo
echo "Protocols:"
tshark -r "$capture_file" \
 -T fields \
 -e _ws.col.Protocol \
2>/dev/null |
sort |
uniq -c
echo
echo "Top destination TCP ports:"
tshark -r "$capture_file" \
-T fields \
-e tcp.dstport \
2>/dev/null |
grep -v '^$' |
sort |
uniq -c |
sort -nr
detected_ports=$(tshark -r "$capture_file" \
 -T fields \
 -e tcp.dstport \
2>/dev/null |
grep -v '^$' |
sort -u)
for port in $detected_ports; do
if [[ " $suspicious_ports " == *" $port "* ]]; then
status="WARNING"
reasons="${reasons}Suspicious port detected: $port\n"
reasons="${reasons}High number of DNS queries: $dns_count\n"
echo
echo "WARNING: Suspicious destination port detected: $port"
fi
done
dns_count=$(tshark -r "$capture_file" \
 -Y "dns.flags.response == 0" \
 -T fields \
 -e dns.qry.name \
  2>/dev/null |
  grep -v '^$' |
  wc -l)
echo
echo "DNS queries: $dns_count"
if [ "$dns_count" -gt "$dns_threshold" ]; then
status="WARNING"
echo "WARNING: High number of DNS queries detected!"
fi
if [ "$status" = "WARNING" ]; then
echo
echo "Reasons:"
echo -e "$reasons"
fi
echo
echo "Final status: $status"
echo "===== End Analysis ====="
}
show_settings
if start_capture; then
analyze_capture | tee "$report_file"
final_status=$(grep "Final status:" "$report_file" | awk '{print $3}')
echo
echo "Status read from report: $final_status"
if [ "$final_status" = "WARNING" ]; then
echo "ALERT email will be sent."
else
echo "Normal report email will be sent."
fi
else
echo "Analysis skipped because capture failed." | tee "$report_file"
fi
