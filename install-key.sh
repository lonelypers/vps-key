#!/usr/bin/env bash
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "请用 root 运行"; exit 1; }
SSH_PORT=55554
KEY_URL="https://raw.githubusercontent.com/lonelypers/vps-key/main/id_ed25519.pub"
TMP=$(mktemp); trap 'rm -f "$TMP"' EXIT
command -v curl >/dev/null || { apt-get update -qq && apt-get install -y -qq curl; }
curl -fsSL --retry 3 --connect-timeout 10 "$KEY_URL" -o "$TMP"
ssh-keygen -lf "$TMP" >/dev/null 2>&1 || { echo "公钥校验失败，退出"; exit 1; }
install -d -m 700 /root/.ssh
touch /root/.ssh/authorized_keys; chmod 600 /root/.ssh/authorized_keys
grep -qxF "$(cat "$TMP")" /root/.ssh/authorized_keys || cat "$TMP" >> /root/.ssh/authorized_keys
mkdir -p /etc/ssh/sshd_config.d
grep -q '^Include /etc/ssh/sshd_config.d/\*.conf' /etc/ssh/sshd_config || sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
cat > /etc/ssh/sshd_config.d/99-key-only.conf <<EOF
Port $SSH_PORT
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
MaxAuthTries 3
EOF
sshd -t || { rm -f /etc/ssh/sshd_config.d/99-key-only.conf; echo "SSH 配置有误，已回滚"; exit 1; }
command -v ufw >/dev/null && ufw allow "$SSH_PORT"/tcp >/dev/null 2>&1 || true
command -v firewall-cmd >/dev/null && { firewall-cmd --permanent --add-port="$SSH_PORT"/tcp >/dev/null 2>&1; firewall-cmd --reload >/dev/null 2>&1; } || true
command -v semanage >/dev/null && semanage port -a -t ssh_port_t -p tcp "$SSH_PORT" 2>/dev/null || true
if ! command -v fail2ban-client >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  if command -v apt-get >/dev/null; then apt-get update -qq && apt-get install -y -qq fail2ban
  elif command -v dnf >/dev/null; then dnf install -y fail2ban
  elif command -v yum >/dev/null; then yum install -y fail2ban
  else echo "无法自动安装 fail2ban"; exit 1; fi
fi
mkdir -p /etc/fail2ban/jail.d
cat > /etc/fail2ban/jail.d/sshd.local <<EOF
[sshd]
enabled = true
port = $SSH_PORT
maxretry = 3
findtime = 600
bantime = 10800
EOF
systemctl enable --now fail2ban >/dev/null 2>&1 || systemctl restart fail2ban
systemctl restart ssh 2>/dev/null || systemctl restart sshd
timedatectl set-timezone Asia/Shanghai 2>/dev/null || ln -sf /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
modprobe tcp_bbr 2>/dev/null || true
printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' > /etc/sysctl.d/99-bbr.conf
sysctl -p /etc/sysctl.d/99-bbr.conf >/dev/null 2>&1 || true
sleep 2
echo "完成：SSH $SSH_PORT 密钥登录，密码已关，fail2ban 3次失败封3小时"
echo "时区 $(date '+%F %T %Z')，拥塞控制 $(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)"
echo "提醒：新开窗口 ssh -p $SSH_PORT root@<IP> 测试成功后再关当前窗口；安全组放行 $SSH_PORT。"
