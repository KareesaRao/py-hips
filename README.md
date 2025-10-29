# Py-HIPS: A Python Host-Based Intrusion Prevention System

This is an educational project that mimics the functionality of tools like "Fail2Ban". It's a Python script that runs as a daemon, actively monitors system logs (`/var/log/auth.log`), and dynamically blocks IPs that show malicious behavior (like repeated failed SSH logins).

**This tool is for educational purposes only and is NOT for production use.**

## Features
* **Log Monitoring:** Continuously "follows" a log file to parse new lines in real-time.
* **Regex Parsing:** Uses a configurable regular expression to find failed login attempts and extract IP addresses.
* **State Management:** Tracks failed attempts per-IP within a set time window.
* **Dynamic Firewalling:** Automatically blocks and unblocks IPs using `iptables` commands.
* **Configurable:** All major settings (log file, attempts, ban time) are in `config.ini`.

## ⚠️ Requirements
* **Linux Only:** This tool interacts with `iptables` and Linux-specific log files. It will not run on Windows (except via WSL).
* **Root (sudo) Privileges:** Required to read system logs and execute `iptables` commands.

## Installation
1.  Clone the repository:
    ```bash
    git clone [https://github.com/KareesaRao/py-hips.git](https://github.com/KareesaRao/py-hips.git)
    cd py-hips
    ```
2.  Create and activate a virtual environment:
    ```bash
    python3 -m venv venv
    source venv/bin/activate
    ```

## Usage
1.  Customize `config.ini` to your needs (the defaults monitor SSH).
2.  Run the script with `sudo`:
    ```bash
    sudo python3 hips.py
    ```
3.  The script will run continuously. Press `Ctrl+C` to stop it and clean up all firewall rules.
