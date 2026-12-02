#!/usr/bin/env bash
set -e

echo "[*] Installing PhoneIntel Pro for Kali Linux..."

# 1. Install required system packages and Redis
sudo apt-get update -y
sudo apt-get install -y python3-venv python3-pip redis-server

# 2. Set up project directory and install Python dependencies
sudo mkdir -p /opt/phoneintel-pro
sudo cp app.py phoneintel.py requirements.txt /opt/phoneintel-pro/
sudo python3 -m venv /opt/phoneintel-pro/venv
sudo /opt/phoneintel-pro/venv/bin/pip install --upgrade pip
sudo /opt/phoneintel-pro/venv/bin/pip install -r /opt/phoneintel-pro/requirements.txt

# 3. Create system-wide 'phoneintel' CLI command
sudo tee /usr/local/bin/phoneintel > /dev/null << 'EOF'
#!/usr/bin/env bash
exec /opt/phoneintel-pro/venv/bin/python3 /opt/phoneintel-pro/phoneintel.py "$@"
EOF

sudo chmod 755 /usr/local/bin/phoneintel

# 4. Create system-wide 'phoneintel-web' server command
sudo tee /usr/local/bin/phoneintel-web > /dev/null << 'EOF'
#!/usr/bin/env bash
sudo service redis-server start
cd /opt/phoneintel-pro && exec /opt/phoneintel-pro/venv/bin/uvicorn app:app --host 0.0.0.0 --port 8000
EOF

sudo chmod 755 /usr/local/bin/phoneintel-web

echo "[+] Installation Complete!"
echo "    -> Run CLI: phoneintel lookup +8801711000000 --offline"
echo "    -> Start Web Dashboard: phoneintel-web"

