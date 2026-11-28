def print_security_report(suspicious_ips, threshold):
    
    print("=" * 45)
    print("        SentinelAI - Security Analysis Report")
    print("=" * 45)

    # Check whether the dictionary is empty (no attacks)
    if not suspicious_ips:
        print(f"[OK] No suspicious activity detected (Threshold: {threshold} attempts).")
        print("=" * 45)
        return

    print(f"[ALERT] Detected {len(suspicious_ips)} suspicious IP(s) "
          f"(Threshold: >= {threshold} failed attempts):\n")

    # Iterate through each suspicious IP address and print its details
    for ip, details in suspicious_ips.items():
        usernames_str = ", ".join(details["usernames"])
        
        print(f" [!] Attacker IP : {ip}")
        print(f" Attempts : {details['count']}")
        print(f" Usernames : {usernames_str}")
        print(f" Timeframe : {details['first_seen']}  --->  {details['last_seen']}")
        print("-" * 50)