
threat_count = {}
# Generating sample data for analysis.
with open ("access.log", "a") as file:
    file.write("192.168.1.10 - [23/Feb/2026] 'GET /index' 200\n")
    file.write("10.0.0.5 - [23/Feb/2026] 'POST /login' 401\n") # Suspect Entrance
    file.write("10.0.0.5 - [23/Feb/2026] 'POST /login' 401\n") # Suspect Entrance
    file.write("172.16.0.1 - [23/Feb/2026] 'GET /admin' 403\n") 
    file.write("10.0.0.5 - [23/Feb/2026] 'POST /login' 401\n") # Suspect Entrance
# Identifying suspicious IPs by scanning the log file.
with open ("access.log", "r") as file:
    for line in file:
        parts = line.split()
        if parts and parts[-1] == "401":
            ip_address = parts[0]
            if ip_address in threat_count:
                threat_count[ip_address] += 1
            else:
                 threat_count[ip_address] = 1
            print(f"Suspicious activity detected! IP: {ip_address}")
# Using analysis results to ban attackers
with open ("banned_ips.log", "w") as file:
    file.write("Critical threat report\n")
    for ip, count in threat_count.items():
        if count >= 3:
            file.write(f"Banned: {ip} | Number of attempts: {count}\n")
print("\n Final Analysis of Threats:", threat_count)
    
    