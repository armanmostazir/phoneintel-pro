#!/usr/bin/env bash
set -e

echo "[*] Installing PhoneIntel Pro..."

# 1. Install required system packages and Redis
sudo apt-get update -y
sudo apt-get install -y python3-venv python3-pip redis-server

# 2. Set up project directory and install Python dependencies
sudo mkdir -p /opt/phoneintel-pro
sudo cp app.py phoneintel.py requirements.txt /opt/phoneintel-pro/
sudo python3 -m venv /opt/phoneintel-pro/venv
sudo /opt/phoneintel-pro/venv/bin/pip install --upgrade pip
sudo /opt/phoneintel-pro/venv/bin/pip install -r /opt/phoneintel-pro/requirements.txt

# 3. Auto-create .env configuration file if it doesn't exist
if [ ! -f /opt/phoneintel-pro/.env ]; then
    echo ""
    echo "[?] Optional: Enter your API keys to enable live enrichment (or press Enter to skip):"
    read -p "    -> IPQualityScore API Key: " ipqs_key
    read -p "    -> Twilio Account SID: " twilio_sid
    read -p "    -> Twilio Auth Token: " twilio_token
    read -p "    -> Numverify API Key: " numverify_key

    sudo tee /opt/phoneintel-pro/.env > /dev/null << EOF
APP_NAME="PhoneIntel Pro"
API_KEYS=analyst1:secret123,admin:admin123
HMAC_SECRET=$(openssl rand -hex 32)
REDIS_URL=redis://localhost:6379/0
DATABASE_URL=sqlite+aiosqlite:///./phoneintel.db
IPQS_API_KEY=${ipqs_key}
TWILIO_ACCOUNT_SID=${twilio_sid}
TWILIO_AUTH_TOKEN=${twilio_token}
NUMVERIFY_API_KEY=${numverify_key}
EOF
    echo "[+] Configuration saved to /opt/phoneintel-pro/.env"
fi

# 4. Create system-wide 'phoneintel' CLI command
sudo tee /usr/local/bin/phoneintel > /dev/null << 'EOF'
#!/usr/bin/env bash
exec /opt/phoneintel-pro/venv/bin/python3 /opt/phoneintel-pro/phoneintel.py "$@"
EOF
sudo chmod 755 /usr/local/bin/phoneintel

sudo chown -R $USER:$USER /opt/phoneintel-pro

# 5. Create system-wide 'phoneintel-web' server command
sudo tee /usr/local/bin/phoneintel-web > /dev/null << 'EOF'
#!/usr/bin/env bash
sudo service redis-server start
cd /opt/phoneintel-pro && exec /opt/phoneintel-pro/venv/bin/uvicorn app:app --host 0.0.0.0 --port 8000
EOF
sudo chmod 755 /usr/local/bin/phoneintel-web

echo ""
echo "[+] Installation Complete!"
echo "    -> Run CLI: phoneintel lookup +8801711000000"
echo "    -> Start Web Console: phoneintel-web (Default API Key: secret123)"



