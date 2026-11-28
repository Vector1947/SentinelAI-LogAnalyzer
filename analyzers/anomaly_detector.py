def detect_brute_force(failed_attempts, threshold=3):
    
    ip_data = {}

    # Step 1: Collecting data for each IP address
    for attempt in failed_attempts:
        ip = attempt["ip"]
        username = attempt["username"]
        timestamp = attempt["timestamp"]

        # If this is the first time we have seen this IP, we create a new record for it.
        if ip not in ip_data:
            ip_data[ip] = {
                "count": 0,
                "usernames": set(),
                "timestamps": []
            }

        # Update data for this IP
        ip_data[ip]["count"] += 1
        ip_data[ip]["usernames"].add(username)
        ip_data[ip]["timestamps"].append(timestamp)

    # Step 2: Filter only the suspicious addresses (those that have reached or exceeded the threshold)
    suspicious_ips = {}
    for ip, data in ip_data.items():
        if data["count"] >= threshold:
            suspicious_ips[ip] = {
                "count": data["count"],
                "usernames": list(data["usernames"]),
                "first_seen": data["timestamps"][0],
                "last_seen": data["timestamps"][-1]
            }

    return suspicious_ips