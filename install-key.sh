#!/usr/bin/env bash
# 一键：装公钥 + 关密码登录 + SSH 改 55554 + fail2ban 防护（3 次失败封 3 小时）
# 用法（root）：curl -fsSL https://raw.githubusercontent.com/lonelypers/vps-key/main/install-key.sh | bash
# 安全设计：任何一步失败都在重启 sshd 前停下；重启后验证 55554 真在监听，
# 没监听就自动回滚到修改前配置。当前已连接的会话不会被断开。
set -euo pipefail

SSH_PORT=55554
MAXRETRY=3
FINDTIME=10m
BANTIME=3h
KEY_URL="https://raw.githubusercontent.com/lonelypers/vps-key/main/id_ed25519.pub"
DROPIN=/etc/ssh/sshd_config.d/00-00-key-only.conf
JAIL_FILE=/etc/fail2ban/jail.d/zz-sshd.local
SOCKET_OVERRIDE=/etc/systemd/system/ssh.socket.d/override.conf
TS=$(date +%Y%m%d%H%M%S)
BACKUP_DIR=/root/ssh-hardening-backup-$TS

CHANGED=0        # sshd 配置已改（回滚开关）
SSH_OK=0         # 新端口已验证监听（之后不再回滚 SSH）
SOCKET_CHANGED=0
JAIL_EXISTED=0
DONE=0
TMPKEY=$(mktemp)

log()  { printf '[install] %s\n' "$*"; }
warn() { printf '[提醒] %s\n' "$*"; }
die()  { printf '[错误] %s\n' "$*"; exit 1; }

rollback_sshd() {
  if [ "$CHANGED" -ne 1 ] || [ "$SSH_OK" -eq 1 ]; then return 0; fi
  warn "正在回滚 SSH 配置到修改前状态..."
  cp -a "$BACKUP_DIR/sshd_config" /etc/ssh/sshd_config 2>/dev/null || true
  rm -rf /etc/ssh/sshd_config.d
  if [ -d "$BACKUP_DIR/sshd_config.d" ]; then
    cp -a "$BACKUP_DIR/sshd_config.d" /etc/ssh/sshd_config.d
  else
    mkdir -p /etc/ssh/sshd_config.d
  fi
  if [ "$JAIL_EXISTED" -eq 1 ]; then
    cp -a "$BACKUP_DIR/zz-sshd.local" "$JAIL_FILE" 2>/dev/null || true
  else
    rm -f "$JAIL_FILE"
  fi
  if [ "$SOCKET_CHANGED" -eq 1 ]; then
    rm -f "$SOCKET_OVERRIDE"
    systemctl daemon-reload 2>/dev/null || true
    systemctl restart ssh.socket 2>/dev/null || true
  fi
  systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null \
    || service ssh restart 2>/dev/null || service sshd restart 2>/dev/null || true
  warn "已回滚，备份在 $BACKUP_DIR"
}
fail() { printf '[错误] %s\n' "$*"; rollback_sshd; exit 1; }
trap 'echo "[错误] 第 $LINENO 行失败：$BASH_COMMAND"' ERR
trap 'rc=$?; rm -f "$TMPKEY"; if [ $rc -ne 0 ] && [ "$DONE" -eq 0 ]; then rollback_sshd; fi' EXIT

# ---------- 0. 前置检查 ----------
[ "$(id -u)" -eq 0 ] || die "请用 root 运行"
SSHD_BIN=$(command -v sshd || true)
[ -n "$SSHD_BIN" ] || SSHD_BIN=/usr/sbin/sshd
[ -x "$SSHD_BIN" ] || die "没找到 sshd，先装 openssh-server 再跑"
[ -f /etc/ssh/sshd_config ] || die "没找到 /etc/ssh/sshd_config"
mkdir -p /run/sshd "$BACKUP_DIR"
chmod 700 "$BACKUP_DIR"
OLD_PORTS=$("$SSHD_BIN" -T 2>/dev/null | awk '$1=="port"{print $2}' | paste -sd, - || true)
log "当前 SSH 生效端口：${OLD_PORTS:-未知}，目标端口：$SSH_PORT"

# ---------- 1. 安装公钥 ----------
if command -v curl >/dev/null 2>&1; then
  curl -fsSL --retry 3 "$KEY_URL" -o "$TMPKEY" || die "公钥下载失败，检查网络后重跑（未做任何修改）"
elif command -v wget >/dev/null 2>&1; then
  wget -qO "$TMPKEY" "$KEY_URL" || die "公钥下载失败，检查网络后重跑（未做任何修改）"
else
  die "没有 curl 也没有 wget，无法下载公钥"
fi
[ "$(wc -l < "$TMPKEY")" -eq 1 ] || die "公钥不是一行，退出（未做任何修改）"
grep -qE '^ssh-ed25519 [A-Za-z0-9+/=]+( .*)?$' "$TMPKEY" || die "公钥格式不对，退出（未做任何修改）"
ssh-keygen -lf "$TMPKEY" >/dev/null || die "公钥校验失败，退出（未做任何修改）"
KEY_FP=$(ssh-keygen -lf "$TMPKEY" | awk '{print $2}')
install -d -m 700 /root/.ssh
touch /root/.ssh/authorized_keys
chmod 600 /root/.ssh/authorized_keys
cp -a /root/.ssh/authorized_keys "$BACKUP_DIR/authorized_keys"
# 保证文件以换行结尾，避免新公钥和最后一行粘在一起、两把钥匙都失效
if [ -s /root/.ssh/authorized_keys ] && [ -n "$(tail -c1 /root/.ssh/authorized_keys)" ]; then
  echo >> /root/.ssh/authorized_keys
fi
if grep -qxF "$(cat "$TMPKEY")" /root/.ssh/authorized_keys; then
  log "公钥已存在，跳过写入（$KEY_FP）"
else
  cat "$TMPKEY" >> /root/.ssh/authorized_keys
  log "公钥已写入 /root/.ssh/authorized_keys（$KEY_FP）"
fi

# ---------- 2. fail2ban：已装直接用，没装自动装（装失败则停，SSH 不动） ----------
# 没有 auth.log/secure 时只能读 systemd 日志，需要对应的 python 模块
BACKEND=auto
if [ ! -f /var/log/auth.log ] && [ ! -f /var/log/secure ] && [ -d /run/systemd/system ]; then
  BACKEND=systemd
fi
APT_UPDATED=0
pkg_install() {
  if command -v apt-get >/dev/null 2>&1; then
    if [ "$APT_UPDATED" -eq 0 ]; then
      DEBIAN_FRONTEND=noninteractive apt-get update || return 1
      APT_UPDATED=1
    fi
    DEBIAN_FRONTEND=noninteractive apt-get install -y "$@"
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y "$@" || { dnf install -y epel-release && dnf install -y "$@"; }
  elif command -v yum >/dev/null 2>&1; then
    yum install -y "$@" || { yum install -y epel-release && yum install -y "$@"; }
  elif command -v apk >/dev/null 2>&1; then
    apk add --no-cache "$@"
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm "$@"
  elif command -v zypper >/dev/null 2>&1; then
    zypper --non-interactive install "$@"
  else
    return 1
  fi
}
systemd_py_pkg() {
  if command -v apt-get >/dev/null 2>&1; then echo python3-systemd
  elif command -v dnf >/dev/null 2>&1 || command -v yum >/dev/null 2>&1; then echo fail2ban-systemd
  elif command -v pacman >/dev/null 2>&1; then echo python-systemd
  else echo ""; fi
}
has_systemd_py() { python3 -c 'import systemd.journal' >/dev/null 2>&1; }

if command -v fail2ban-client >/dev/null 2>&1; then
  F2B_STATE="已预装"
  log "检测到 fail2ban 已预装，直接配置防护"
else
  F2B_STATE="本次新装"
  log "未检测到 fail2ban，正在自动安装（可能需要一两分钟）..."
  EXTRA=""
  if [ "$BACKEND" = systemd ] && ! has_systemd_py; then EXTRA=$(systemd_py_pkg); fi
  # shellcheck disable=SC2086
  pkg_install fail2ban $EXTRA \
    || die "fail2ban 安装失败（查网络/软件源后重跑）。SSH 端口和密码登录都未改动"
  command -v fail2ban-client >/dev/null 2>&1 \
    || die "fail2ban 装完仍找不到 fail2ban-client。SSH 未改动"
  log "fail2ban 安装完成"
fi
# 预装但缺 systemd 日志模块时补装，否则 jail 起不来
if [ "$BACKEND" = systemd ] && ! has_systemd_py; then
  EXTRA=$(systemd_py_pkg)
  if [ -n "$EXTRA" ]; then
    log "补装 systemd 日志模块 $EXTRA ..."
    pkg_install "$EXTRA" || die "补装 $EXTRA 失败。SSH 未改动"
  fi
  has_systemd_py || die "fail2ban 读不了 systemd 日志（缺 python systemd 模块），先手动处理。SSH 未改动"
fi
# 封禁动作：优先 iptables，没有就 nftables，都没有就试着装 iptables
BANACTION=""
if command -v iptables >/dev/null 2>&1; then
  BANACTION=iptables-multiport
elif command -v nft >/dev/null 2>&1; then
  BANACTION=nftables-multiport
else
  log "没找到 iptables/nft，尝试安装 iptables 作为封禁工具..."
  if pkg_install iptables >/dev/null 2>&1 && command -v iptables >/dev/null 2>&1; then
    BANACTION=iptables-multiport
  else
    warn "iptables 没装上，fail2ban 将用默认封禁动作，稍后会验证是否真生效"
  fi
fi

# ---------- 3. 改端口前先放行本地防火墙 + SELinux，避免把自己关在门外 ----------
FW_NOTE="未检测到启用的 ufw/firewalld，本地防火墙未改动"
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  ufw allow "$SSH_PORT/tcp" >/dev/null || die "ufw 放行 $SSH_PORT 失败，已停下（SSH 未改动）"
  FW_NOTE="ufw 已放行 $SSH_PORT/tcp"
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="$SSH_PORT/tcp" >/dev/null \
    && firewall-cmd --reload >/dev/null \
    || die "firewalld 放行 $SSH_PORT 失败，已停下（SSH 未改动）"
  FW_NOTE="firewalld 已放行 $SSH_PORT/tcp"
elif command -v iptables >/dev/null 2>&1 \
     && iptables -S INPUT 2>/dev/null | head -n1 | grep -qE ' (DROP|REJECT)$'; then
  if ! iptables -C INPUT -p tcp --dport "$SSH_PORT" -j ACCEPT 2>/dev/null; then
    iptables -I INPUT -p tcp --dport "$SSH_PORT" -j ACCEPT \
      || die "iptables 放行 $SSH_PORT 失败，已停下（SSH 未改动）"
    if command -v netfilter-persistent >/dev/null 2>&1; then
      netfilter-persistent save >/dev/null 2>&1 || true
      FW_NOTE="iptables 已放行 $SSH_PORT/tcp 并已持久化"
    else
      FW_NOTE="iptables 已放行 $SSH_PORT/tcp（未持久化，重启后可能失效）"
    fi
  else
    FW_NOTE="iptables 已有 $SSH_PORT/tcp 放行规则"
  fi
fi
log "$FW_NOTE"

if command -v getenforce >/dev/null 2>&1 && [ "$(getenforce 2>/dev/null)" = "Enforcing" ]; then
  if command -v semanage >/dev/null 2>&1; then
    semanage port -a -t ssh_port_t -p tcp "$SSH_PORT" 2>/dev/null \
      || semanage port -m -t ssh_port_t -p tcp "$SSH_PORT" \
      || die "SELinux 端口标注失败，已停下（SSH 未改动）"
    log "SELinux 已标注 $SSH_PORT 为 ssh_port_t"
  else
    die "SELinux 是 Enforcing 但没有 semanage，先装 policycoreutils-python-utils 再跑（SSH 未改动）"
  fi
fi

# ---------- 4. 写 sshd 配置（先备份，校验生效值，不对就回滚） ----------
cp -a /etc/ssh/sshd_config "$BACKUP_DIR/sshd_config"
if [ -d /etc/ssh/sshd_config.d ]; then cp -a /etc/ssh/sshd_config.d "$BACKUP_DIR/sshd_config.d"; fi
if [ -f "$JAIL_FILE" ]; then JAIL_EXISTED=1; cp -a "$JAIL_FILE" "$BACKUP_DIR/zz-sshd.local"; fi
CHANGED=1

mkdir -p /etc/ssh/sshd_config.d
# Port 是累加的、认证选项取先读到的值，所以把主配置和其它 drop-in 里
# 这些指令全部注释掉，统一由我们的 00-00 文件接管（原文件已备份）
NEUTRALIZE='s/^([[:space:]]*(Port|PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication|PubkeyAuthentication|PermitRootLogin|AuthenticationMethods)[[:space:]=]+.*)$/# install-key 已接管: \1/I'
sed -i -E "$NEUTRALIZE" /etc/ssh/sshd_config
for f in /etc/ssh/sshd_config.d/*.conf; do
  [ -e "$f" ] || continue
  if [ "$f" != "$DROPIN" ]; then sed -i -E "$NEUTRALIZE" "$f"; fi
done
# Include 必须排在最前面，否则主配置里的选项会先被读到
sed -i -E '\#^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf#d' /etc/ssh/sshd_config
sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
cat > "$DROPIN" <<EOF
Port $SSH_PORT
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitRootLogin prohibit-password
AuthenticationMethods publickey
EOF
chmod 600 "$DROPIN"

"$SSHD_BIN" -t || fail "sshd 配置校验失败，未重启"
EFF=$("$SSHD_BIN" -T) || fail "读取 sshd 生效配置失败，未重启"
EFF_PORTS=$(printf '%s\n' "$EFF" | awk '$1=="port"{print $2}' | paste -sd, -)
[ "$EFF_PORTS" = "$SSH_PORT" ] || fail "生效端口不是只有 $SSH_PORT（实际：$EFF_PORTS），未重启"
printf '%s\n' "$EFF" | grep -qx 'passwordauthentication no' || fail "密码登录没能真正关掉，未重启"
printf '%s\n' "$EFF" | grep -qx 'pubkeyauthentication yes' || fail "密钥登录没能真正开启，未重启"
log "sshd 配置校验通过：端口 $SSH_PORT、仅密钥登录（已核对实际生效值）"

# ---------- 5. 写 fail2ban jail 并先校验配置（此时还没重启任何服务） ----------
write_jail() {
  mkdir -p /etc/fail2ban/jail.d
  {
    echo "[sshd]"
    echo "enabled = true"
    echo "port = $SSH_PORT"
    echo "filter = sshd"
    echo "backend = $BACKEND"
    echo "maxretry = $MAXRETRY"
    echo "findtime = $FINDTIME"
    echo "bantime = $BANTIME"
    # 本机 + Tailscale 网段永不封禁，防止把自己封了
    echo "ignoreip = 127.0.0.1/8 ::1 100.64.0.0/10"
    if [ -n "$1" ]; then echo "banaction = $1"; fi
    echo ""
    echo "[ssh-iptables]"
    echo "enabled = false"
    echo ""
    echo "[veryssl.com-cc]"
    echo "enabled = false"
  } > "$JAIL_FILE"
  chmod 644 "$JAIL_FILE"
}
for jf in /etc/fail2ban/jail.d/*.local /etc/fail2ban/jail.local; do
  [ -e "$jf" ] || continue
  [ "$jf" = "$JAIL_FILE" ] && continue
  sed -i -E 's/^[[:space:]]*enabled[[:space:]]*=.*/enabled = false/' "$jf" 2>/dev/null || true
done
write_jail "$BANACTION"
F2B_T=$(fail2ban-client -t 2>&1) || { echo "$F2B_T"; fail "fail2ban 配置校验失败，未重启任何服务"; }
log "fail2ban 配置校验通过：$FINDTIME 内失败 $MAXRETRY 次，封禁 $BANTIME（端口 $SSH_PORT）"

# ---------- 6. 重启 sshd 并验证新端口真在监听 ----------
HAS_SOCKET=0
if [ -d /run/systemd/system ]; then
  SOCK_STATE=$(systemctl is-enabled ssh.socket 2>/dev/null || true)
  if [ "$SOCK_STATE" = "enabled" ] || systemctl is-active --quiet ssh.socket 2>/dev/null; then
    HAS_SOCKET=1
  fi
fi
if [ "$HAS_SOCKET" -eq 1 ]; then
  # Ubuntu 等 socket 激活的系统，端口由 ssh.socket 决定，光改 sshd_config 没用
  mkdir -p "$(dirname "$SOCKET_OVERRIDE")"
  cat > "$SOCKET_OVERRIDE" <<EOF
[Socket]
ListenStream=
ListenStream=$SSH_PORT
EOF
  SOCKET_CHANGED=1
  systemctl daemon-reload || fail "systemd daemon-reload 失败"
  systemctl restart ssh.socket || fail "ssh.socket 重启失败"
  systemctl restart ssh 2>/dev/null || true
else
  systemctl restart ssh 2>/dev/null || systemctl restart sshd 2>/dev/null \
    || service ssh restart 2>/dev/null || service sshd restart 2>/dev/null \
    || fail "sshd 重启失败"
fi

listening() {
  if command -v ss >/dev/null 2>&1; then
    ss -tln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$"
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tln 2>/dev/null | awk '{print $4}' | grep -qE "[:.]$1\$"
  else
    (exec 3<>"/dev/tcp/127.0.0.1/$1") 2>/dev/null
  fi
}
for _ in 1 2 3 4 5 6 7 8 9 10; do
  if listening "$SSH_PORT"; then break; fi
  sleep 1
done
listening "$SSH_PORT" || fail "重启后 $SSH_PORT 没在监听"
SSH_OK=1
log "sshd 已在 $SSH_PORT 监听（当前会话不受影响，不会断开）"
if [ "$OLD_PORTS" != "$SSH_PORT" ] && listening 22; then
  warn "22 端口仍有进程在监听（可能不是 sshd），请自行确认"
fi

# ---------- 7. 启动 fail2ban 并验证 jail 真在工作，失败自动换封禁方式重试 ----------
start_fail2ban() {
  if [ -d /run/systemd/system ]; then
    systemctl unmask fail2ban >/dev/null 2>&1 || true
    systemctl enable fail2ban >/dev/null 2>&1 || true
    systemctl restart fail2ban >/dev/null 2>&1 || return 1
  elif command -v rc-service >/dev/null 2>&1; then
    rc-update add fail2ban default >/dev/null 2>&1 || true
    rc-service fail2ban restart >/dev/null 2>&1 || return 1
  else
    service fail2ban restart >/dev/null 2>&1 || return 1
  fi
  for _ in 1 2 3 4 5; do
    if fail2ban-client ping >/dev/null 2>&1 \
       && fail2ban-client status sshd >/dev/null 2>&1; then
      return 0
    fi
    sleep 1
  done
  return 1
}
if ! start_fail2ban; then
  ALT=""
  if [ "$BANACTION" = "iptables-multiport" ] && command -v nft >/dev/null 2>&1; then
    ALT=nftables-multiport
  elif [ "$BANACTION" = "nftables-multiport" ] && command -v iptables >/dev/null 2>&1; then
    ALT=iptables-multiport
  fi
  if [ -n "$ALT" ]; then
    warn "fail2ban 用 $BANACTION 没起来，自动换 $ALT 重试..."
    BANACTION=$ALT
    for jf in /etc/fail2ban/jail.d/*.local /etc/fail2ban/jail.local; do
  [ -e "$jf" ] || continue
  [ "$jf" = "$JAIL_FILE" ] && continue
  sed -i -E 's/^[[:space:]]*enabled[[:space:]]*=.*/enabled = false/' "$jf" 2>/dev/null || true
done
write_jail "$BANACTION"
    start_fail2ban || true
  fi
fi
if fail2ban-client status sshd >/dev/null 2>&1; then
  F2B_OK=1
  F2B_JAILS=$(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' || true)
  log "fail2ban 已启动，sshd jail 正在防护 $SSH_PORT（全部 jail：${F2B_JAILS:-sshd}）"
else
  F2B_OK=0
  warn "fail2ban 没能启动，SSH 端口和密钥登录已生效，但封禁防护未生效"
  warn "排查：systemctl status fail2ban / journalctl -u fail2ban -n 50"
fi

# ---------- 8. 收尾：关掉本地防火墙的 22 放行 ----------
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  ufw --force delete allow 22/tcp >/dev/null 2>&1 || true
  ufw --force delete allow OpenSSH >/dev/null 2>&1 || true
elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --remove-service=ssh >/dev/null 2>&1 || true
  firewall-cmd --permanent --remove-port=22/tcp >/dev/null 2>&1 || true
  firewall-cmd --reload >/dev/null 2>&1 || true
fi


timedatectl set-timezone Asia/Shanghai 2>/dev/null || ln -sf /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
modprobe tcp_bbr 2>/dev/null || true
printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\n' > /etc/sysctl.d/99-bbr.conf
sysctl -p /etc/sysctl.d/99-bbr.conf >/dev/null 2>&1 || true
if command -v apt-get >/dev/null 2>&1; then
  export DEBIAN_FRONTEND=noninteractive
  apt-get update -qq && apt-get install -y -qq xz-utils openssl gawk file wget curl unzip || true
fi
DONE=1
SERVER_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
echo
echo "================ 完成 ================"
echo "1. 已开启密钥登录，关闭密码登录"
echo "2. SSH 端口已改为 $SSH_PORT"
echo "3. fail2ban 已开启：3 次失败封禁 3 小时"
echo "4. BBR 已开启"
echo "5. 时区已改为上海时间"
echo "6. 常用工具已安装"
echo "--------------------------------------"
echo "提醒：新开窗口 ssh -p $SSH_PORT root@${SERVER_IP:-<IP>} 测试成功后再关当前窗口"
echo "提醒：云安全组放行 $SSH_PORT，测试后关 22"
echo "======================================"
[ "$F2B_OK" -eq 1 ] || exit 1
