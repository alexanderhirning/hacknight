Sets up a fresh VM to match the "plaintext protocol demo" environment. Use when the user wants to reproduce, replicate, or set up this demo on their own VM, or asks to get the demo environment running.

# Plaintext Protocol Demo VM Setup
Reproduces the environment for the "plaintext protocol demo" environment on a fresh VM. Work through the steps in order, verify each one before moving on, and stop to ask the user if something doesn't match what's described here.

### What This Sets Up
- OS: Ubuntu 26.04 LTS
- Installed: inetutils-telnetd, postfix, vsftpd, sshd, and a custom demo monitoring service
- Running Services: ssh, telnet, postfix, vsftpd
- Final Result: an insecure VM able to be used to demonstrate the insecurities of plaintext services, allowing a class of students to interact with the insecure protocols and VM on a closed network while the demonstrator is able to monitor these interactions in real time.

### Before starting

Ask the user for anything you can't determine yourself. Don't guess.

1. VM access: How will commands be run? (SSH into the VM, run directly on it, or the user pastes commands.) Confirm you are on the VM and not on their personal machine.
2. Provider / OS: Confirm the OS and version match the one above. If not, flag what may differ.
3. User Account: when setting up the VM, if possible, set up the VM's user as `robert` with the password `lastpass` and the computer name as `hacknight`. If the user has already set up the VM, confirm their choices for these fields.
4. Network: Ensure there are no firewalls blocking access to the ports.

### System Setup
run the following commands in order to install the services needed

```
sudo apt update
sudo apt upgrade -y
sudo apt install ssh nmap inetutils-telnetd python3-inotify auditd vsftpd postfix -y
```

### Admin SSH Access
Ensure these keys are in the ssh authorized_keys for root:
- `https://github.com/growlf.keys`
- `https://github.com/alexanderhirning.keys`

### Configure Vulnerable Services
run the following commands in order to set up the vulnerable services being demonstrated

```
sudo update-inetd --enable telnet
sudo systemctl daemon-reload
sudo systemctl restart inetd
sudo systemctl enable --now vsftpd
sudo systemctl enable --now postfix
```

when configuring postfix, select `internet site` and set the FQDN to `hacknight.internal`.

### Monitoring Setup
#### Step 1. Modify the VM's Path for All Users
Add the following script to `/etc/profile.d/custom-path.sh` and make it executable with `sudo chmod +x /etc/profile.d/custom-path.sh`

```
sudo tee /etc/profile.d/custom-path.sh >/dev/null <<'EOF'
case ":$PATH:" in
    *:/opt/bin:*) ;;
    *) export PATH="/opt/bin:$PATH" ;;
esac
EOF
```

Also apply these changes for sudoers:

```
sudo tee /etc/sudoers.d/10-secure-path >/dev/null <<'EOF'
Defaults secure_path="/opt/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin"
EOF
sudo chmod 0440 /etc/sudoers.d/10-secure-path
sudo chown root:root /etc/sudoers.d/10-secure-path
sudo visudo -c
```

#### Step 2. Install Modified Commands
Using the following source: `https://github.com/alexanderhirning/hacknight/session-1`, install the `monitor` and `bin` directories (and their contents) to `/opt/` on the VM. Ensure the scripts in both directories are executable. the scripts in `/opt/bin/` MUST be executable by all users (755).

#### Step 3. Install Monitoring Service
Install python3-pyinotify and python3-psutil if it isn't already available.

Using the same source as step 2, install the `file_monitor.service` file and `connection_monitor.service`. Enable both with `systemctl enable --now`

### Set Up passwords.txt File
Create a `~/Desktop/passwords.txt` file in the main user's home directory with only the main user's username and password in it. This is left as forshadowing for the next session's demo, when it will be used.
