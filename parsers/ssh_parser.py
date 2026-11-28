import re

def parse_ssh_logs(file_path):
   
    failed_attempts = []
    
    # Regex pattern for extracting: timestamp, username, and IP address
    log_pattern = re.compile(
        r"(?P<timestamp>[A-Z][a-z]{2}\s+\d+\s+\d{2}:\d{2}:\d{2}).*"
        r"Failed password for (?:invalid user )?(?P<username>\S+) "
        r"from (?P<ip>\d+\.\d+\.\d+\.\d+)"
    )

    with open(file_path, "r") as file:
        for line in file:
            match = log_pattern.search(line)
            if match:
                failed_attempts.append(match.groupdict())

    return failed_attempts 