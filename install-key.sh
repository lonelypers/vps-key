#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "请用 root 运行"; exit 1; }
KEY_URL="https://raw.githubusercontent.com/lonelypers/vps-key/main/id_ed25519.pub"
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
curl -fsSL --retry 3 "$KEY_URL" -o "$TMP"
grep -qE '^ssh-ed25519 [A-Za-z0-9+/=]+' "$TMP" || { echo "公钥格式不对，退出"; exit 1; }
ssh-keygen -lf "$TMP" >/dev/null || { echo "公钥校验失败，退出"; exit 1; }
install -d -m 700 /root/.ssh
touch /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
grep -qxF "$(cat "$TMP")" /root/.ssh/authorized_keys || cat "$TMP" >> /root/.ssh/authorized_keys
cp /etc/ssh/sshd_config "/etc/ssh/sshd_config.bak-$(date +%Y%m%d%H%M%S)"
mkdir -p /etc/ssh/sshd_config.d
cat > /etc/ssh/sshd_config.d/99-key-only.conf <<'EOF'
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitRootLogin prohibit-password
EOF
sshd -t || { echo "配置有误，已保留备份，未重启"; exit 1; }
systemctl restart ssh 2>/dev/null || systemctl restart sshd
echo "完成：已启用密钥登录，关闭密码登录。先别关当前窗口，新开一个窗口测试密钥登录成功后再关。"
