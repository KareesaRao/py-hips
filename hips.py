import time
import subprocess
import re
import configparser
from collections import defaultdict

# --- Data Structures ---
# A dictionary to store failed attempt timestamps for each IP
# Example: { '1.2.3.4': [timestamp1, timestamp2], '5.6.7.8': [timestamp1] }
failed_attempts = defaultdict(list)

# A dictionary to store IPs we've banned and when they were banned
# Example: { '1.2.3.4': 1678886400.0 }
banned_ips = {}


def run_command(command):
    """A helper function to run shell commands (like iptables)."""
    try:
        # We must run this as sudo, which is why the main script
        # needs to be run with sudo.
        subprocess.run(command, check=True, shell=True)
    except subprocess.CalledProcessError as e:
        print(f"Error executing command: {command}\n{e}")

def block_ip(ip_address, ban_time):
    """Blocks an IP using iptables."""
    if ip_address not in banned_ips:
        print(f"[-] Blocking IP: {ip_address} for {ban_time} seconds")
        
        # This command inserts a rule at the TOP of the INPUT chain
        # to DROP all packets from the source IP.
        block_cmd = f"iptables -I INPUT 1 -s {ip_address} -j DROP"
        run_command(block_cmd)
        
        # Record the ban
        banned_ips[ip_address] = time.time()
        # Clear their past failed attempts
        if ip_address in failed_attempts:
            del failed_attempts[ip_address]

def unblock_ip(ip_address):
    """Unblocks an IP using iptables."""
    print(f"[+] Unblocking IP: {ip_address}")
    
    # This command DELETES the rule that matches.
    unblock_cmd = f"iptables -D INPUT -s {ip_address} -j DROP"
    run_command(unblock_cmd)
    
    # Remove from our ban list
    if ip_address in banned_ips:
        del banned_ips[ip_address]

def check_for_unbans(ban_time):
    """Iterates through banned IPs and unbans if time is up."""
    now = time.time()
    # We must use list() to create a copy, because we can't
    # modify a dictionary while iterating over it.
    for ip, ban_timestamp in list(banned_ips.items()):
        if (now - ban_timestamp) > ban_time:
            unblock_ip(ip)

def parse_log_line(line, regex_pattern, max_attempts, find_time, ban_time):
    """Parses a log line and takes action if it's a failed attempt."""
    match = re.search(regex_pattern, line)
    
    if match:
        ip_address = match.group(1) # Get the IP from our regex
        now = time.time()
        
        # If the IP is already banned, ignore
        if ip_address in banned_ips:
            return

        print(f"[!] Failed attempt from: {ip_address}")
        
        # Add the current timestamp to this IP's list of failures
        failed_attempts[ip_address].append(now)
        
        # --- This is the core logic ---
        # 1. Get all attempts for this IP
        attempts = failed_attempts[ip_address]
        
        # 2. Filter out old attempts (older than FIND_TIME_SECONDS)
        recent_attempts = [t for t in attempts if (now - t) < find_time]
        failed_attempts[ip_address] = recent_attempts # Update the list
        
        # 3. Check if they have enough recent failures to be banned
        if len(recent_attempts) >= max_attempts:
            block_ip(ip_address, ban_time)

def follow_log(logfile, parser_func):
    """A generator function to 'follow' a log file like 'tail -f'."""
    logfile.seek(0, 2)  # Go to the end of the file
    while True:
        line = logfile.readline()
        if not line:
            # No new line, so we wait and also check for unbans
            time.sleep(0.1)
            parser_func() # This is where we call check_for_unbans
            continue
        yield line

def main():
    print("[+] Starting Py-HIPS (Host Intrusion Prevention System)...")
    
    # --- 1. Load Configuration ---
    config = configparser.ConfigParser()
    config.read('config.ini')
    
    log_file_path = config['DEFAULT']['LOG_FILE']
    regex_pattern = config['DEFAULT']['REGEX']
    max_attempts = int(config['DEFAULT']['MAX_ATTEMPTS'])
    ban_time = int(config['DEFAULT']['BAN_TIME_SECONDS'])
    find_time = int(config['DEFAULT']['FIND_TIME_SECONDS'])

    print(f"    Monitoring log: {log_file_path}")
    print(f"    Ban after: {max_attempts} attempts in {find_time}s")
    print(f"    Ban duration: {ban_time}s")

    # --- 2. Start the Main Loop ---
    try:
        with open(log_file_path, 'r') as logfile:
            # We pass a "lambda" (small anonymous function) to our log follower
            # so it can check for unbans when it's not reading lines.
            log_lines = follow_log(logfile, lambda: check_for_unbans(ban_time))
            
            # This loop runs forever
            for line in log_lines:
                parse_log_line(line, regex_pattern, max_attempts, find_time, ban_time)
                
    except FileNotFoundError:
        print(f"\n[ERROR] Log file not found: {log_file_path}")
        print("Please check your config.ini")
    except PermissionError:
        print(f"\n[ERROR] Permission denied reading: {log_file_path}")
        print("This script must be run with 'sudo'.")
    except KeyboardInterrupt:
        print("\n[+] Shutting down... cleaning up firewall rules.")
        # When you press Ctrl+C, unban everyone
        for ip in list(banned_ips.keys()):
            unblock_ip(ip)
        print("[+] Goodbye.")

if __name__ == "__main__":
    main()
