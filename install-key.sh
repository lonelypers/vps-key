#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "请用 root 运行"; exit 1; }
SSH_PORT=55554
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
cat > /etc/ssh/sshd_config.d/99-key-only.conf <<EOF
Port $SSH_PORT
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitRootLogin prohibit-password
EOF
sshd -t || { echo "SSH 配置有误，已保留备份，未重启"; exit 1; }
if ! command -v fail2ban-client >/dev/null 2>&1; then
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update -qq && apt-get install -y -qq fail2ban
  elif command -v dnf >/dev/null 2>&1; then dnf install -y fail2ban
  elif command -v yum >/dev/null 2>&1; then yum install -y fail2ban
  else echo "无法自动安装 fail2ban，请手动安装"; exit 1; fi
fi
mkdir -p /etc/fail2ban/jail.d
cat > /etc/fail2ban/jail.d/sshd.local <<EOF
[sshd]
enabled = true
port = $SSH_PORT
filter = sshd
logpath = %(sshd_log)s
backend = %(sshd_backend)s
maxretry = 3
findtime = 600
bantime = 10800
EOF
systemctl enable fail2ban >/dev/null 2>&1 || true
systemctl restart fail2ban
systemctl restart ssh 2>/dev/null || systemctl restart sshd
sleep 2
fail2ban-client status sshd >/dev/null && echo "fail2ban 已防护端口 $SSH_PORT：3 次失败封 3 小时"
timedatectl set-timezone Asia/Shanghai 2>/dev/null || ln -sf /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
if ! sysctl net.ipv4.tcp_congestion_control 2>/dev/null | grep -q bbr; then
  modprobe tcp_bbr 2>/dev/null || true
  grep -qx 'net.core.default_qdisc=fq' /etc/sysctl.conf || echo 'net.core.default_qdisc=fq' >> /etc/sysctl.conf
  grep -qx 'net.ipv4.tcp_congestion_control=bbr' /etc/sysctl.conf || echo 'net.ipv4.tcp_congestion_control=bbr' >> /etc/sysctl.conf
  sysctl -p >/dev/null 2>&1 || true
fi
echo "时区：$(date +%Z)；拥塞控制：$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)"
echo "完成：SSH 端口 $SSH_PORT，密钥登录，密码登录已关。"
echo "提醒：先别关当前窗口，新开窗口用 ssh -p $SSH_PORT root@<IP> 测试成功后再关；云厂商安全组记得放行 $SSH_PORT。"
