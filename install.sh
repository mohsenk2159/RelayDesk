#!/bin/bash
set -euo pipefail
umask 022
cd "$(dirname "$0")"
[[ $EUID = 0 ]] || { echo "Use sudo bash install.sh"; exit 1; }
[[ -d /run/systemd/system ]] || { echo "systemd is required"; exit 1; }
python3 -c 'import sys; assert sys.version_info >= (3,11)' || { echo 'Install Python 3.11+ first'; exit 1; }
base=/opt/relaydesk
state=/var/lib/relaydesk
if [[ -e $base || -e $state ]] || id relaydesk >/dev/null 2>&1; then echo 'Existing install or account found. No overwrite.'; exit 1; fi
case "$(uname -m)" in
x86_64) x=64; arch=amd64
xs=b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82
ss=24cadd90f6907ea0c5786a7dd61a3bfc1aa6b6fd0c4455fcf8737b57f6018f33 ;;
aarch64) x=arm64-v8a; arch=arm64
xs=64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be
ss=4b5430e10694163a03abe0781213a4e1d9120394c21b65edcd6337d1b3a0d505 ;;
*) echo "Requires x86_64 or arm64"; exit 1 ;;
esac
echo 'Use a fresh dedicated server. Point a DNS A record directly to it. Allow inbound TCP 80 and your subscriber port.'
read -rp "Subscriber domain (e.g. vpn.example.org): " host
[[ $host =~ ^([a-z0-9][a-z0-9-]*\.)+[a-z]{2,63}$ ]] || exit 1
read -rp "Email for Let's Encrypt: " email
echo "By continuing you accept the Let's Encrypt subscriber agreement at https://letsencrypt.org/repository/"
read -rp 'Type YES to install: ' yes
[[ $yes = YES ]] || exit 1
apt-get update
apt-get install -y python3-venv ca-certificates curl unzip certbot openssl
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --retry 3 "https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-$x.zip" -o "$tmp/x.zip"
curl -fsSL --retry 3 "https://github.com/SagerNet/sing-box/releases/download/v1.14.9/sing-box-1.14.9-linux-$arch.tar.gz" -o "$tmp/s.tgz"
echo "$xs  $tmp/x.zip" | sha256sum -c
echo "$ss  $tmp/s.tgz" | sha256sum -c
unzip -p "$tmp/x.zip" xray > "$tmp/xray"
tar xzf "$tmp/s.tgz" -C "$tmp" --strip-components=1 "sing-box-1.14.9-linux-$arch/sing-box"
chmod 755 "$tmp"/{xray,sing-box}
python3 -m venv "$tmp/venv"
"$tmp/venv/bin/pip" install --only-binary=:all: -r requirements.txt
mkdir "$tmp/lab"
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$tmp/lab/privkey.pem" -out "$tmp/lab/fullchain.pem" -days 1 -subj /CN=example.com -addext subjectAltName=DNS:example.com 2>/dev/null
cp core.py test_route.py "$tmp"
chmod 711 "$tmp"
chown -R nobody "$tmp/lab"
runuser -u nobody -- env RELAY_BIN="$tmp" RELAY_CERT="$tmp/lab" RELAY_DATA="$tmp/lab" "$tmp/venv/bin/python" -B "$tmp/test_route.py"
certbot certonly --standalone -n --agree-tos -m "$email" --cert-name "$host" -d "$host"
useradd -r -U -d "$state" -s /usr/sbin/nologin relaydesk
install -d -m755 "$base" "$base/static" "$base/templates"
install -m644 app.py core.py requirements.txt "$base/"
install -m644 templates/index.html "$base/templates/"
install -m644 static/{style.css,ui.js} "$base/static/"
install -m755 "$tmp"/{xray,sing-box} "$base/"
python3 -m venv "$base/venv"
cp -a "$tmp"/venv/lib/python*/site-packages/. "$(echo "$base"/venv/lib/python*/site-packages)/"
install -d -m700 -o relaydesk -g relaydesk "$state"
echo "$host" > "$state/domain"
install -m755 menu /usr/local/bin/relaydesk
install -m644 relaydesk.service /etc/systemd/system/
systemctl daemon-reload
install -d -m750 -g relaydesk /etc/relaydesk
hook=/etc/letsencrypt/renewal-hooks/deploy/relaydesk
mkdir -p "$(dirname "$hook")"
cat > "$hook" <<END
#!/bin/bash
set -eu
[[ \$RENEWED_LINEAGE = /etc/letsencrypt/live/$host ]] || exit 0
for name in privkey.pem fullchain.pem; do
  install -m640 -o root -g relaydesk "\$RENEWED_LINEAGE/\$name" "/etc/relaydesk/\$name.new"
  mv -fT "/etc/relaydesk/\$name.new" "/etc/relaydesk/\$name"
done
systemctl try-restart relaydesk
END
chmod 700 "$hook"
RENEWED_LINEAGE="/etc/letsencrypt/live/$host" "$hook"
systemctl enable --now certbot.timer
cd "$base"
until runuser -u relaydesk -- venv/bin/python -B app.py setup; do echo 'Please try again.'; done
systemctl enable --now relaydesk
echo 'Installed. Select 2 for dashboard instructions.'
exec /usr/local/bin/relaydesk
