import argparse
import re
import json

alerts = []

def read_log(file_path):
    with open(file_path, "r") as f:
        return f.readlines()

# Log parser pattern
log_pattern = re.compile(
    r'(\d+\.\d+\.\d+\.\d+).*?\[(.*?)\] "(.*?) (.*?) .*?" (\d{3})'
)

def parse_logs(lines):
    parsed = []

    for line in lines:
        match = log_pattern.search(line)

        if match:
            ip, time, method, path, status = match.groups()

            parsed.append({
                "ip": ip,
                "time": time,
                "method": method,
                "path": path,
                "status": int(status)
            })

    return parsed

def detect_bruteforce(parsed_logs):
    print("[+] Detecting brute force attempts...")

    counter = {}

    for log in parsed_logs:
        if log["status"] == 401:
            ip = log["ip"]
            counter[ip] = counter.get(ip, 0) + 1

    for ip, count in counter.items():
        if count >= 3:
            message = f"Brute force suspected from {ip} ({count} failed logins)"

            print(f"[ALERT] {message}")

            alerts.append({
                "type": "Brute Force",
                "ip": ip,
                "details": message
            })

def detect_suspicious_paths(parsed_logs):
    print("[+] Detecting suspicious paths...")

    keywords = ["admin", "login", "config", "backup"]

    for log in parsed_logs:
        path = log["path"].lower()

        for word in keywords:
            if word in path:
                message = f"{log['ip']} accessed suspicious path: {path}"

                print(f"[ALERT] {message}")

                alerts.append({
                    "type": "Suspicious Path",
                    "ip": log["ip"],
                    "details": message
                })

def detect_high_requests(parsed_logs):
    print("[+] Detecting high request rates...")

    counter = {}

    for log in parsed_logs:
        ip = log["ip"]
        counter[ip] = counter.get(ip, 0) + 1

    for ip, count in counter.items():
        if count >= 5:
            message = f"High traffic detected from {ip} ({count} requests)"

            print(f"[ALERT] {message}")

            alerts.append({
                "type": "High Traffic",
                "ip": ip,
                "details": message
            })

def detect_server_errors(parsed_logs):
    print("[+] Detecting server errors...")

    errors = {}

    for log in parsed_logs:
        if log["status"] >= 500:
            ip = log["ip"]
            errors[ip] = errors.get(ip, 0) + 1

    for ip, count in errors.items():
        if count >= 2:
            message = f"Multiple server errors caused by {ip} ({count} errors)"

            print(f"[ALERT] {message}")

            alerts.append({
                "type": "Server Errors",
                "ip": ip,
                "details": message
            })

def save_report():
    with open("reports/report.json", "w") as f:
        json.dump(alerts, f, indent=4)

    print("[+] Report saved to reports/report.json")

def main():
    parser = argparse.ArgumentParser(description="SOC Log Analyzer Tool")

    parser.add_argument(
        "-f",
        "--file",
        required=True,
        help="Path to log file"
    )

    args = parser.parse_args()

    print("=" * 50)
    print("[+] Starting Log Analysis")
    print("=" * 50)

    logs = read_log(args.file)

    parsed_logs = parse_logs(logs)

    print(f"[+] Total logs parsed: {len(parsed_logs)}")

    detect_bruteforce(parsed_logs)

    detect_suspicious_paths(parsed_logs)

    detect_high_requests(parsed_logs)

    detect_server_errors(parsed_logs)

    save_report()

    print("=" * 50)
    print("[+] Analysis Complete")
    print("=" * 50)

if __name__ == "__main__":
    main()
