import os

# Define the log file to analyze and the threshold for malicious activity
LOG_FILE = "server_access.log"
FAILED_THRESHOLD = 3

def analyze_logs():
    print("=" * 50)
    print("      BLUE TEAM INCIDENT RESPONSE LOG ANALYZER      ")
    print("=" * 50)
    
    # Check if the log file actually exists
    if not os.path.exists(LOG_FILE):
        print(f"[!] Error: The log file '{LOG_FILE}' was not found.")
        return

    # Dictionary to keep track of failed attempts: { "IP_Address": count }
    failed_attempts = {}

    # Open and read the log file line by line
    with open(LOG_FILE, "r") as file:
        for line in file:
            # Check if the line indicates a failed login
            if "LOGIN_FAILED" in line:
                # Extract the IP address from the line
                # Example line structure splits by spaces, IP is usually at index 5
                parts = line.split()
                if "IP:" in parts:
                    ip_index = parts.index("IP:") + 1
                    ip_address = parts[ip_index]
                    
                    # Track and increment the failure count for this specific IP
                    failed_attempts[ip_address] = failed_attempts.get(ip_address, 0) + 1

    # Flag potential brute force attacks based on our threshold
    triggered_alerts = 0
    print("\n[*] Analyzing traffic signatures...")
    
    for ip, count in failed_attempts.items():
        if count >= FAILED_THRESHOLD:
            print(f"\n[🚨 ALERT] POSSIBLE BRUTE-FORCE ATTACK DETECTED!")
            print(f"    -> Source IP: {ip}")
            print(f"    -> Failed Attempts: {count}")
            print(f"    -> Recommendation: Block this IP at the firewall immediately.")
            triggered_alerts += 1

    if triggered_alerts == 0:
        print("[+] Analysis complete: No malicious brute-force signatures detected.")
    print("\n" + "=" * 50)

if __name__ == "__main__":
    analyze_logs()
