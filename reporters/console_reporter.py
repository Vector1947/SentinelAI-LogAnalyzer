def print_security_report(suspicious_ips, threshold, ai_report=None):
    
    print("=" * 55)
    print("SentinelAI - Security Analysis Report")
    print("=" * 55)

    # Check whether the dictionary is empty (no attacks)
    if not suspicious_ips:
        print(f"[OK] No suspicious activity detected (Threshold: {threshold} attempts).")
        print("=" * 55)
        return

    print(f"[ALERT] Detected {len(suspicious_ips)} suspicious IP(s) "
          f"(Threshold: >= {threshold} failed attempts):\n")

    # Iterate through each suspicious IP address and print its details
    for ip, details in suspicious_ips.items():
        usernames_str = ", ".join(details["usernames"])

        print(f"[!] Attacker IP : {ip}")
        print(f"Attempts : {details['count']}")
        print(f"Usernames : {usernames_str}")
        print(f"Timeframe : {details['first_seen']}  --->  {details['last_seen']}")

        # Checking whether there is an AI-generated analysis for this specific title
        if ai_report and ip in ai_report:
            ai_info = ai_report[ip]
            print("\n--- AI Threat Assessment ---")
            print(f"Attack Type : {ai_info.get('attack_type', 'Unknown')}")
            print(f"Severity : {ai_info.get('severity', 'Unknown')}")
            print(f"Analysis : {ai_info.get('analysis', 'No analysis provided.')}")
            print(f"Action Cmd : {ai_info.get('recommended_command', 'N/A')}")
        else:
            print("\n[INFO] AI analysis not available for this IP.")

        print("-" * 55)