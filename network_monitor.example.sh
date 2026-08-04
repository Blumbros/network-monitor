#!/bin/bash

project_dir="/home/YOUR_USERNAME/network-monitor"
log_dir="$project_dir/logs"
log_file="$log_dir/network-monitor.log"
report_dir="$project_dir/reports"
known_devices_file="$project_dir/known_devices.txt"
recipient_email="YOUR_EMAIL@gmail.com"
device_warning_file="/tmp/network_monitor_device_warning"
interface="YOUR_NETWORK_INTERFACE"
packet_limit=100
packet_threshold=50
dns_threshold=20
monitor_interval=300
suspicious_ports="21 23 445 3389 5900"
retention_days=7
mkdir -p "$report_dir"
mkdir -p "$log_dir"
touch "$known_devices_file"

show_settings(){
echo "Network Monitor Started"
echo "Interface: $interface"
echo "Packet_limit: $packet_limit"
echo "Timestamp: $timestamp"
echo "Capture_file: $capture_file"
echo "Report file: $report_file"
}
start_capture() {
echo
echo "Starting packet capture..."
tshark -i "$interface" -c "$packet_limit" -w "$capture_file"
capture_status=$?
echo "Capture finished."
if [ "$capture_status" -eq 0 ]; then
chmod 640 "$capture_file"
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
risk_score=0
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
risk_score=$((risk_score + 2))
reasons="${reasons}Suspicious port detected: $port\n"
echo
echo "WARNING: Suspicious destination port detected: $port"
fi
done
echo
echo "Top source IP addresses:"
tshark -r "$capture_file" \
 -T fields \
 -e ip.src \
 2>/dev/null |
 grep -v '^$' |
 sort |
 uniq -c |
 sort -nr
top_ip_data=$(tshark -r "$capture_file" \
 -T fields \
 -e ip.src \
 2>/dev/null |
 grep -v '^$' |
 sort |
 uniq -c |
 sort -nr |
 head -n 1)
top_ip_count=$(echo "$top_ip_data" | awk '{print $1}')
top_ip_address=$(echo "$top_ip_data" | awk '{print $2}')
if [[ -n "$top_ip_count" && "$top_ip_count" -gt "$packet_threshold" ]]; then
risk_score=$((risk_score + 3))
reasons="${reasons}High activity from IP $top_ip_address: $top_ip_count packets\n"
echo
echo "WARNING: High packet activity from $top_ip_address"
fi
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
risk_score=$((risk_score + 2))
reasons="${reasons}High number of DNS queries: $dns_count\n"
echo
echo "WARNING: High number of DNS queries detected!"
fi
if [ "$risk_score" -ge 5 ]; then
status="HIGH"
elif [ "$risk_score" -ge 3 ]; then
status="MEDIUM"
elif [ "$risk_score" -ge 1 ]; then
status="LOW"
else
status="NORMAL"
fi
echo
echo "Risk score: $risk_score"
echo "Final status: $status"
echo "===== End Analysis ====="
}
scan_devices() {
echo
echo "===== Local Devices ====="
current_devices=$(ip neigh |
 awk '/lladdr/ {print $1, $5}' |
 sort -u)
if [ -z "$current_devices" ]; then
echo "No local devices detected."
return 0
fi
echo "$current_devices"
if [ ! -s "$known_devices_file" ]; then
echo "$current_devices" > "$known_devices_file"
echo "Known devices list created."
return 0
fi
new_devices=$(comm -13 \
<(sort "$known_devices_file") \
<(printf "%s\n" "$current_devices" | sort))
if [ -n "$new_devices" ]; then
echo
echo "WARNING: New local device detected!"
echo "$new_devices"
printf "%s\n" "$new_devices" > "$device_warning_file"
printf "%s\n" "$current_devices" > "$known_devices_file"
else
echo
echo "No new local devices detected."
rm -f "$device_warning_file"
fi
}
send_email() {

if [ -z "$recipient_email" ]; then
echo "Recipient email is not configured."
return 1
fi

local email_subject
local email_status
if [ "$final_status" = "HIGH" ]; then
email_subject="HIGH ALERT - Network Monitor"
elif [ "$final_status" = "MEDIUM" ]; then
email_subject="MEDIUM ALERT - Network Monitor"
else
email_subject="Network Monitor Report"
fi
{
echo "To: $recipient_email"
echo "Subject: $email_subject"
echo "Content-Type: text/plain; charset=UTF-8"
echo
cat "$report_file"
} | msmtp "$recipient_email"
email_status=$?
if [ "$email_status" -eq 0 ]; then
echo "Email sent successfully."
return 0
else
echo "Email sending failed."
return 1
fi
}
write_log() {
local message="$1"
echo "$(date +"%Y-%m-%d %H:%M:%S") | $message" >> "$log_file"
}
cleanup_old_files()
{
  find "$report_dir" \
 -type f \
 -name "report_*.txt" \
 -mtime +"$retention_days" \
 -delete
find /tmp \
 -maxdepth 1 \
 -type f \
 -name "capture_*.pcapng" \
 -mtime +"$retention_days" \
 -delete
write_log "Old files cleanup completed."
}
while true; do
timestamp=$(date +"%Y-%m-%d_%H-%M-%S")
capture_file="/tmp/capture_${timestamp}.pcapng"
report_file="$report_dir/report_${timestamp}.txt"
show_settings
write_log "Scan started. Capture file: $capture_file"
if start_capture; then
analyze_capture | tee "$report_file"
final_status=$(grep "Final status:" "$report_file" |
 tail -n 1 |
 awk '{print $3}')
scan_devices | tee -a "$report_file"
if [ -s "$device_warning_file" ]; then
if [ "$final_status" = "NORMAL" ] ||
[ "$final_status" = "LOW" ]; then
final_status="MEDIUM"
fi
echo >> "$report_file"
echo "New local device detected." >> "$report_file"
fi
echo
echo "Status after all checks: $final_status"
write_log "Scan completed. Final status: $final_status"
if [[ "$final_status" == "MEDIUM" || "$final_status" == "HIGH" ]]; then
if send_email; then
write_log "Alert email sent successfully. Status: $final_status"
else
write_log "Alert email sending failed. Status: $final_status"
fi
else
echo "No serious problems detected. Email was not sent."
write_log "Email was not sent. Status: $final_status"
fi
else
echo "Analysis skipped because capture failed." |
tee "$report_file"
write_log "Packet capture failed."
fi
cleanup_old_files
echo
echo "Next scan in $monitor_interval seconds..."
write_log "Next scan in $monitor_interval seconds."
sleep "$monitor_interval"
done
