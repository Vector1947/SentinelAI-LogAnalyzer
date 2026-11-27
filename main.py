import re

# 1. Create an empty dictionary to store each IP address and its number of failures
failed_ips = {}

# 2. Opening the log file and reading it line by line
with open("sample_auth.log","r") as file :
  for line in file :
    # 3. Check whether the line contains a failed login attempt
    if "Failed password" in line:

      # 4. Searching for an IP address within a line using regular expressions
      match = re.search(r"\d+\.\d+\.\d+\.\d+", line)
      # 5. If we find an IP address, we extract it and increment its counter in the dictionary.
      if match:
        ip = match.group()

        if ip in failed_ips:
          failed_ips[ip] += 1 # If it already exists, we increment the count by 1
        else:
          failed_ips[ip] = 1 # If it's the first time we see it, we make its number 1
print("Failed Login Attempts Report :")
for ip, count in failed_ips.items():
  print(f"{ip} ---> Number of attempts : {count}")