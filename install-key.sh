#!/usr/bin/env bash
# 一键（Debian/Ubuntu，root）：装公钥→虚拟内存+关无用服务(先腾资源)→关密码+SSH改55554+fail2ban(3次封3小时)→上海时区+时间同步+BBR+常用工具→清垃圾
# 用法：curl -fsSL https://raw.githubusercontent.com/lonelypers/vps-key/main/install-key.sh | bash
set -euo pipefail
umask 077
export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=a UCF_FORCE_CONFOLD=1
SSH_PORT=55554
KEY_URL="https://raw.githubusercontent.com/lonelypers/vps-key/main/id_ed25519.pub"
DROPIN=/etc/ssh/sshd_config.d/00-00-key-only.conf
JAIL_FILE=/etc/fail2ban/jail.d/zz-sshd.local
SOCKET_OVERRIDE=/etc/systemd/system/ssh.socket.d/override.conf
BACKUP_DIR=/root/ssh-hardening-backup-$(date +%Y%m%d%H%M%S)
CHANGED=0 SSH_OK=0 SOCKET_CHANGED=0 JAIL_EXISTED=0 DONE=0 SOCKET_EXISTED=0 JAILS_BACKED=0
EXPECTED_FP='SHA256:ecIxlzMUQIPmg0d/Ad/btLrf/u+ADromIJiAomCfwjw'
TMPKEY=$(mktemp)
log()  { printf '[install] %s\n' "$*"; }
warn() { printf '[提醒] %s\n' "$*"; }
die()  { printf '[错误] %s\n' "$*"; exit 1; }
rollback_sshd() {
  [ "$CHANGED" -eq 1 ] && [ "$SSH_OK" -eq 0 ] || return 0
  CHANGED=0
  warn "正在回滚 SSH 配置到修改前状态..."
  cp -a "$BACKUP_DIR/sshd_config" /etc/ssh/sshd_config 2>/dev/null || true
  rm -rf /etc/ssh/sshd_config.d
  if [ -d "$BACKUP_DIR/sshd_config.d" ]; then cp -a "$BACKUP_DIR/sshd_config.d" /etc/ssh/sshd_config.d
  else mkdir -p /etc/ssh/sshd_config.d; fi
  if [ "$JAIL_EXISTED" -eq 1 ]; then cp -a "$BACKUP_DIR/zz-sshd.local" "$JAIL_FILE" 2>/dev/null || true
  else rm -f "$JAIL_FILE"; fi
  if [ -d "$BACKUP_DIR/fail2ban-jails" ]; then
    rm -f /etc/fail2ban/jail.d/*.local /etc/fail2ban/jail.local
    cp -a "$BACKUP_DIR/fail2ban-jails/." /etc/fail2ban/ 2>/dev/null || true
    systemctl restart fail2ban 2>/dev/null || true
  fi
  if [ "$SOCKET_CHANGED" -eq 1 ]; then
    if [ "$SOCKET_EXISTED" -eq 1 ]; then cp -a "$BACKUP_DIR/ssh-socket-override.conf" "$SOCKET_OVERRIDE" 2>/dev/null || true
    else rm -f "$SOCKET_OVERRIDE"; fi
    systemctl daemon-reload 2>/dev/null || true
    systemctl restart ssh.socket 2>/dev/null || true
  fi
  systemctl restart ssh 2>/dev/null || true
  warn "已回滚，备份在 $BACKUP_DIR"
}
fail() { printf '[错误] %s\n' "$*"; rollback_sshd; exit 1; }
trap 'echo "[错误] 第 $LINENO 行失败：$BASH_COMMAND"' ERR
trap 'rc=$?; rm -f "$TMPKEY"; if [ $rc -ne 0 ] && [ "$DONE" -eq 0 ]; then rollback_sshd; fi' EXIT
main() {

[ "$(id -u)" -eq 0 ] || die "请用 root 运行"
if command -v flock >/dev/null && (exec 9>/tmp/install-key.lock) 2>/dev/null; then
  exec 9>/tmp/install-key.lock
  flock -n 9 || die "另一个 install-key 正在运行，等它跑完再试"
fi
command -v apt-get >/dev/null || die "只支持 Debian/Ubuntu"
command -v systemctl >/dev/null || die "没找到 systemctl，只支持 systemd 系统"
APT_UPDATED=0
apt_install() {
  # update 失败不直接判死：个别第三方源坏掉时本地缓存往往还能装，装不上再报错
  if [ "$APT_UPDATED" -eq 0 ]; then apt-get update -qq </dev/null || warn "apt update 有源失败，尝试用本地缓存继续"; APT_UPDATED=1; fi
  apt-get install -y -qq -o DPkg::Lock::Timeout=120 "$@" </dev/null
}
command -v ss >/dev/null || apt_install iproute2 >/dev/null 2>&1 || die "没找到 ss 且 iproute2 装不上，未做任何修改"
PORT_USER=$(ss -tlnpH "sport = :$SSH_PORT" 2>/dev/null | grep -oE '\(\("[^"]+"' | head -1 | cut -d'"' -f3 || true)
[ -z "$PORT_USER" ] || [ "$PORT_USER" = sshd ] || die "$SSH_PORT 已被 $PORT_USER 占用，先处理它再跑（SSH 未改动）"
# dpkg 中断状态会让后面所有 apt 安装失败，先修好（没有中断则跳过）
if [ -n "$(dpkg --audit 2>/dev/null)" ]; then
  warn "dpkg 有中断的安装，正在修复..."
  dpkg --configure -a </dev/null >/dev/null 2>&1 || warn "dpkg 修复没完全成功，后面装包失败先查 dpkg --audit"
fi
# 时间太偏会让 curl/apt 的 https 证书校验失败：先用现成的 NTP 服务校时（装新 NTP 的事放后面）
timedatectl set-timezone Asia/Shanghai 2>/dev/null || ln -sf /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
if systemctl is-active --quiet chrony 2>/dev/null || systemctl is-active --quiet chronyd 2>/dev/null; then
  chronyc makestep >/dev/null 2>&1 || true
elif systemctl is-active --quiet ntp 2>/dev/null || systemctl is-active --quiet openntpd 2>/dev/null; then
  : # 已有其他 NTP 服务在跑，不再启用 timesyncd 防冲突
elif systemctl cat systemd-timesyncd >/dev/null 2>&1; then
  systemctl enable --now systemd-timesyncd >/dev/null 2>&1 || true
  timedatectl set-ntp true >/dev/null 2>&1 || true
fi
SSHD_BIN=/usr/sbin/sshd
[ -x "$SSHD_BIN" ] || die "没找到 sshd，先装 openssh-server 再跑"
[ -f /etc/ssh/sshd_config ] || die "没找到 /etc/ssh/sshd_config"
ls /etc/ssh/ssh_host_*_key >/dev/null 2>&1 || ssh-keygen -A >/dev/null 2>&1 || die "sshd 主机密钥缺失且生成失败"
[ -f /etc/ssh/ssh_host_ed25519_key ] || ssh-keygen -q -t ed25519 -f /etc/ssh/ssh_host_ed25519_key -N '' >/dev/null 2>&1 || true
rm -f /etc/ssh/ssh_host_dsa_key /etc/ssh/ssh_host_dsa_key.pub
mkdir -p /run/sshd "$BACKUP_DIR"; chmod 700 "$BACKUP_DIR"
OLD_PORTS=$("$SSHD_BIN" -T 2>/dev/null | awk '$1=="port"{print $2}' | paste -sd, - || true)
log "当前 SSH 生效端口：${OLD_PORTS:-未知}，目标端口：$SSH_PORT"

# 公钥
if command -v curl >/dev/null; then curl -fsSL --retry 3 --connect-timeout 10 -m 60 "$KEY_URL" -o "$TMPKEY" || die "公钥下载失败，未做任何修改"
elif command -v wget >/dev/null; then wget -q -T 15 -t 3 -O "$TMPKEY" "$KEY_URL" || die "公钥下载失败，未做任何修改"
else apt_install curl && curl -fsSL --retry 3 --connect-timeout 10 -m 60 "$KEY_URL" -o "$TMPKEY" || die "公钥下载失败，未做任何修改"; fi
grep -qE '^ssh-ed25519 [A-Za-z0-9+/=]+( .*)?$' "$TMPKEY" || die "公钥格式不对，退出（未做任何修改）"
ssh-keygen -lf "$TMPKEY" >/dev/null || die "公钥校验失败，退出（未做任何修改）"
KEY_FP=$(ssh-keygen -lf "$TMPKEY" | awk '{print $2}')
[ "$KEY_FP" = "$EXPECTED_FP" ] || die "公钥指纹不符（实际 $KEY_FP），退出（未做任何修改）"
# root 账号本身要能登录：密码过期/账号到期会连密钥一起挡（踩过），壳是 nologin 也登不进去
chage -m 0 -M 99999 -I -1 -E -1 root 2>/dev/null || true
case "$(getent shadow root 2>/dev/null | cut -d: -f2)" in '!'|'!!') usermod -p '*' root 2>/dev/null || true;; esac
command -v faillock >/dev/null 2>&1 && faillock --user root --reset >/dev/null 2>&1 || true
ROOT_SHELL=$(getent passwd root | cut -d: -f7)
case "$ROOT_SHELL" in */nologin|*/false|"") [ -x /bin/bash ] && usermod -s /bin/bash root 2>/dev/null || true;; esac
# root 家目录不一定是 /root：钥匙要装到 passwd 里写的家目录，AuthorizedKeysFile 是相对家目录的
ROOT_HOME=$(getent passwd root | cut -d: -f6); [ -n "$ROOT_HOME" ] || ROOT_HOME=/root
[ -L "$ROOT_HOME/.ssh" ] && warn "$ROOT_HOME/.ssh 是软链接，登录异常先查它指向哪"
[ -L "$ROOT_HOME/.ssh/authorized_keys" ] && warn "authorized_keys 是软链接，登录异常先查它指向哪"
mkdir -p "$ROOT_HOME" 2>/dev/null || true
chown root:root "$ROOT_HOME" 2>/dev/null || true
chmod go-w "$ROOT_HOME" 2>/dev/null || true
install -d -m 700 "$ROOT_HOME/.ssh"; touch "$ROOT_HOME/.ssh/authorized_keys"; chmod 600 "$ROOT_HOME/.ssh/authorized_keys"
chown root:root "$ROOT_HOME/.ssh" "$ROOT_HOME/.ssh/authorized_keys" 2>/dev/null || true
cp -a "$ROOT_HOME/.ssh/authorized_keys" "$BACKUP_DIR/authorized_keys"
if [ -s "$ROOT_HOME/.ssh/authorized_keys" ] && [ -n "$(tail -c1 "$ROOT_HOME/.ssh/authorized_keys")" ]; then echo >> "$ROOT_HOME/.ssh/authorized_keys"; fi
if awk -v k="$(awk '{print $2}' "$TMPKEY")" '$1=="ssh-ed25519" && $2==k{f=1}END{exit !f}' "$ROOT_HOME/.ssh/authorized_keys"; then log "公钥已存在，跳过写入（$KEY_FP）"
else cat "$TMPKEY" >> "$ROOT_HOME/.ssh/authorized_keys"; log "公钥已写入 $ROOT_HOME/.ssh/authorized_keys（$KEY_FP）"; fi
OTHER_KEYS=$(awk -v k="$(awk '{print $2}' "$TMPKEY")" '$1 ~ /^(ssh-|ecdsa-|sk-)/ && $2!=k{c++}END{print c+0}' "$ROOT_HOME/.ssh/authorized_keys")
[ "$OTHER_KEYS" -gt 0 ] && warn "authorized_keys 里还有 $OTHER_KEYS 把其他钥匙也能登录，不认识的请手动删"

# 先腾资源再装东西：清 apt 缓存给 swap 让硬盘空间；小内存机先有 swap 才扛得住后面的 apt 安装；
# 关无用服务释放内存，且 unattended-upgrades 不再抢 apt 锁
apt-get clean >/dev/null 2>&1 || true
# 日志先封顶+瘦身：journal 默认能涨到硬盘 10%，先腾出来再算 swap 空间
install -d /etc/systemd/journald.conf.d 2>/dev/null && printf '[Journal]\nSystemMaxUse=100M\nRuntimeMaxUse=50M\n' > /etc/systemd/journald.conf.d/99-size.conf 2>/dev/null || true
journalctl --vacuum-size=100M >/dev/null 2>&1 || true
systemctl restart systemd-journald >/dev/null 2>&1 || true
# 虚拟内存（swap）：内存≤1G 设 1G、≤2G 设 2G、>2G 不设；已有够用不重复设；
# 硬盘须留出 swap 之外至少 512M 空闲，不够则降一档或跳过；失败不影响已完成的加固
MEM_KB=$(awk '/^MemTotal:/{print $2}' /proc/meminfo)
SWAP_KB=$(awk 'NR>1{s+=$3}END{print s+0}' /proc/swaps 2>/dev/null || echo 0)
TARGET_G=0
if [ "$MEM_KB" -le 1048576 ]; then TARGET_G=1
elif [ "$MEM_KB" -le 2097152 ]; then TARGET_G=2; fi
if [ "$TARGET_G" -eq 0 ]; then
  SWAP_MSG="虚拟内存：内存大于 2G，不设置"
elif [ "$SWAP_KB" -ge $((TARGET_G * 1048576 - 65536)) ]; then
  SWAP_MSG="虚拟内存：已有约 ${TARGET_G}G，够用，不重复设置"
else
  NEED_MB=$(( (TARGET_G * 1048576 - SWAP_KB + 1023) / 1024 ))
  NEED_MB=$(( (NEED_MB + 255) / 256 * 256 ))
  FREE_KB=$(df -Pk / | awk 'NR==2{print $4}')
  FSTYPE=$(df -PT / | awk 'NR==2{print $2}')
  if [ "$FREE_KB" -lt $((NEED_MB * 1024 + 524288)) ] && [ "$NEED_MB" -gt 1024 ] && [ "$FREE_KB" -ge 1572864 ]; then
    NEED_MB=1024
  fi
  SWAP_FILE=""
  for f in /swapfile /swapfile2 /swapfile3; do [ -e "$f" ] || { SWAP_FILE=$f; break; }; done
  if [ "$FREE_KB" -lt $((NEED_MB * 1024 + 524288)) ]; then
    SWAP_MSG="虚拟内存：硬盘空闲不足（需 ${NEED_MB}M + 预留 512M），跳过"
  elif [ "$FSTYPE" = btrfs ] || [ "$FSTYPE" = overlay ]; then
    SWAP_MSG="虚拟内存：根文件系统是 $FSTYPE，不适合 swapfile，跳过"
  elif [ -z "$SWAP_FILE" ]; then
    SWAP_MSG="虚拟内存：/swapfile 等文件已存在但未启用，跳过（手动检查）"
  elif { fallocate -l "${NEED_MB}M" "$SWAP_FILE" 2>/dev/null || dd if=/dev/zero of="$SWAP_FILE" bs=1M count="$NEED_MB" status=none 2>/dev/null; } \
       && chmod 600 "$SWAP_FILE" && mkswap "$SWAP_FILE" >/dev/null 2>&1 && swapon "$SWAP_FILE" 2>/dev/null; then
    grep -qE "^${SWAP_FILE}[[:space:]]" /etc/fstab 2>/dev/null || echo "$SWAP_FILE none swap sw 0 0" >> /etc/fstab
    SWAP_MSG="虚拟内存：已设置 ${NEED_MB}M（$SWAP_FILE，重启自动启用）"
  else
    rm -f "$SWAP_FILE"
    SWAP_MSG="虚拟内存：设置失败，已清理，不影响其他加固"
  fi
fi
# 已有 swap 若没写进 fstab，重启就没了：补上（分区用 UUID，文件用路径）
awk 'NR>1{print $1}' /proc/swaps 2>/dev/null | while read -r sw; do
  case "$sw" in
    /dev/*)
      SW_UUID=$(blkid -s UUID -o value "$sw" 2>/dev/null || true)
      if [ -n "$SW_UUID" ]; then grep -qE "^UUID=${SW_UUID}[[:space:]]" /etc/fstab 2>/dev/null || echo "UUID=$SW_UUID none swap sw 0 0" >> /etc/fstab
      else grep -qE "^${sw}[[:space:]]" /etc/fstab 2>/dev/null || echo "$sw none swap sw 0 0" >> /etc/fstab; fi ;;
    /*) grep -qE "^${sw}[[:space:]]" /etc/fstab 2>/dev/null || echo "$sw none swap sw 0 0" >> /etc/fstab ;;
  esac
done || true
log "$SWAP_MSG"
# 关日常用不到的服务（禁用开机自启+立即停；不存在的跳过；失败不影响已完成的加固）
# 不动：ssh/fail2ban/网络/时间同步/日志/cron 等必需服务；getty/serial-getty 保留（SSH 出事时靠控制台救援，不能关）；
# systemd-resolved 本体保留（DNS 要用），只关它的 LLMNR(5355)+mDNS(5353) 局域网广播，VPS 用不到；
# 邮件(postfix/exim)、cloud-init、rsyslog 不动（可能在用/关了有副作用）
DISABLED_SVC=""
disable_svc() {
  systemctl cat "$1" >/dev/null 2>&1 || return 0
  local was=0
  systemctl is-enabled "$1" >/dev/null 2>&1 && was=1
  systemctl is-active --quiet "$1" 2>/dev/null && was=1
  if systemctl disable --now "$1" >/dev/null 2>&1 && [ "$was" -eq 1 ]; then DISABLED_SVC="$DISABLED_SVC $1"; fi
}
for svc in unattended-upgrades apt-daily.timer apt-daily-upgrade.timer motd-news.timer man-db.timer \
           qemu-guest-agent open-vm-tools spice-vdagentd vboxadd vboxadd-service vboxadd-x11 cups cups-browsed bluetooth ModemManager avahi-daemon \
           rpcbind rpcbind.socket multipathd multipathd.socket iscsid iscsid.socket open-iscsi \
           packagekit fwupd fwupd-refresh.timer apport whoopsie kerneloops sysstat pollinate \
           landscape-client ua-timer.timer esm-cache telnet.socket rlogin.socket rexec.socket rsh.socket tftp.socket xinetd inetd systemd-networkd-wait-online NetworkManager-wait-online \
           accounts-daemon colord geoclue rtkit-daemon switcheroo-control power-profiles-daemon upower bolt pcscd pcscd.socket fprintd brltty espeakup udisks2 saned saned.socket \
           popularity-contest.timer update-notifier-download.timer update-notifier-motd.timer plocate-updatedb.timer mlocate-updatedb.timer updatedb.timer apticron.timer \
           debug-shell nscd unscd acct psacct atop atopacct; do
  disable_svc "$svc"
done
# 无无线网卡才关无线服务（有 WiFi 的机器不动）；wpa_supplicant 也可能管有线 802.1X，无无线时才安全
if ! compgen -G '/sys/class/net/*/wireless' >/dev/null; then
  for svc in wpa_supplicant iwd; do disable_svc "$svc"; done
fi
# 没用 RAID/LVM 才关对应监控（在用的不动，防阵列/卷出问题没人报）
if ! grep -qE '^md[0-9]+ ' /proc/mdstat 2>/dev/null; then
  for svc in mdmonitor mdadm; do disable_svc "$svc"; done
fi
if ! lsblk -no TYPE 2>/dev/null | grep -qx lvm; then
  for svc in lvm2-monitor dm-event lvm2-lvmpolld.socket lvm2-lvmpolld; do disable_svc "$svc"; done
fi
# 虚拟机里关硬件类服务（温度/风扇/硬盘健康等由宿主机管，虚拟机里读不到真硬件）；物理机不动
VIRT=$(systemd-detect-virt 2>/dev/null || true)
if [ -n "$VIRT" ] && [ "$VIRT" != none ]; then
  for svc in thermald tlp smartd smartmontools sensord lm-sensors fancontrol ipmievd mcelog rasdaemon; do disable_svc "$svc"; done
fi
# snapd 吃内存又自动更新：没装任何 snap 应用才关，装了应用的不动
if command -v snap >/dev/null 2>&1; then
  SNAP_APPS=$(timeout 10 snap list 2>/dev/null | awk 'NR>1{print $1}' | grep -vE '^(core|core[0-9]+|bare|snapd|snap-store)$' || true)
  if [ -z "$SNAP_APPS" ]; then
    for svc in snapd.service snapd.socket snapd.seeded.service; do disable_svc "$svc"; done
  fi
fi
if systemctl cat systemd-resolved >/dev/null 2>&1; then
  RESOLVED_CONF=$(printf '[Resolve]\nLLMNR=no\nMulticastDNS=no')
  if [ "$(cat /etc/systemd/resolved.conf.d/no-llmnr.conf 2>/dev/null)" != "$RESOLVED_CONF" ]; then
    if install -d /etc/systemd/resolved.conf.d 2>/dev/null \
       && printf '%s\n' "$RESOLVED_CONF" > /etc/systemd/resolved.conf.d/no-llmnr.conf 2>/dev/null \
       && { ! systemctl is-active --quiet systemd-resolved 2>/dev/null || systemctl restart systemd-resolved >/dev/null 2>&1; }; then
      # 重启后验证 DNS 还能解析，坏了就撤掉配置恢复（别把后面的 apt 下载弄断）
      if systemctl is-active --quiet systemd-resolved 2>/dev/null && ! timeout 5 getent hosts deb.debian.org >/dev/null 2>&1 && ! timeout 5 getent hosts raw.githubusercontent.com >/dev/null 2>&1; then
        rm -f /etc/systemd/resolved.conf.d/no-llmnr.conf
        systemctl restart systemd-resolved >/dev/null 2>&1 || true
        warn "关 LLMNR 后 DNS 解析异常，已撤回该项"
      else
        DISABLED_SVC="$DISABLED_SVC LLMNR(5355)+mDNS(5353)"
      fi
    fi
  fi
fi
if [ -n "$DISABLED_SVC" ]; then SVC_MSG="无用服务已关闭（重启不自启）：$DISABLED_SVC"
else SVC_MSG="无用服务：无可关闭的"; fi
log "$SVC_MSG"

# fail2ban：已装直接用，没装自动装（装失败则停，SSH 不动）
BACKEND=auto
# auth.log 存在但没日志服务在写时改读 systemd 日志，否则 fail2ban 读到的是旧日志、封不了人
if [ ! -f /var/log/auth.log ] || { ! systemctl is-active --quiet rsyslog 2>/dev/null && ! systemctl is-active --quiet syslog-ng 2>/dev/null; }; then BACKEND=systemd; fi
has_systemd_py() { python3 -c 'import systemd.journal' >/dev/null 2>&1; }
if command -v fail2ban-client >/dev/null; then
  log "检测到 fail2ban 已预装，直接配置防护"
else
  log "未检测到 fail2ban，正在自动安装..."
  EXTRA=""; if [ "$BACKEND" = systemd ] && ! has_systemd_py; then EXTRA=python3-systemd; fi
  command -v iptables >/dev/null || command -v nft >/dev/null || EXTRA="$EXTRA iptables"
  apt_install fail2ban $EXTRA || die "fail2ban 安装失败。SSH 未改动"
  log "fail2ban 安装完成"
fi
if [ "$BACKEND" = systemd ] && ! has_systemd_py; then
  apt_install python3-systemd || die "补装 python3-systemd 失败。SSH 未改动"
  has_systemd_py || die "fail2ban 读不了 systemd 日志。SSH 未改动"
fi
BANACTION=""
if command -v iptables >/dev/null; then BANACTION=iptables-multiport
elif command -v nft >/dev/null; then BANACTION=nftables-multiport
else warn "iptables 没装上，fail2ban 将用默认封禁动作"; fi

# ufw 放行新端口
if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -qi '^Status: active'; then
  ufw allow "$SSH_PORT/tcp" >/dev/null || die "ufw 放行 $SSH_PORT 失败（SSH 未改动）"
  log "ufw 已放行 $SSH_PORT/tcp"
else
  log "未检测到启用的 ufw，本地防火墙未改动"
fi

if command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
  firewall-cmd --permanent --add-port="$SSH_PORT/tcp" >/dev/null && firewall-cmd --reload >/dev/null || die "firewalld 放行 $SSH_PORT 失败（SSH 未改动）"
  log "firewalld 已放行 $SSH_PORT/tcp"
fi
if [ "$(getenforce 2>/dev/null || true)" = Enforcing ]; then
  if command -v semanage >/dev/null; then
    semanage port -a -t ssh_port_t -p tcp "$SSH_PORT" 2>/dev/null || semanage port -m -t ssh_port_t -p tcp "$SSH_PORT" 2>/dev/null || die "SELinux 放行 $SSH_PORT 失败（SSH 未改动）"
    log "SELinux 已放行 $SSH_PORT/tcp"
  else die "SELinux enforcing 但没 semanage，改端口会被挡（SSH 未改动）"; fi
fi
# cloud-init 可能在重启时把密码登录写回来，提前关掉
if [ -d /etc/cloud ]; then
  install -d /etc/cloud/cloud.cfg.d 2>/dev/null && printf 'ssh_pwauth: false\n' > /etc/cloud/cloud.cfg.d/99-no-pwauth.cfg 2>/dev/null || true
fi

# 写 sshd 配置（备份，校验生效值，不对就回滚）
cp -a /etc/ssh/sshd_config "$BACKUP_DIR/sshd_config"
[ -d /etc/ssh/sshd_config.d ] && cp -a /etc/ssh/sshd_config.d "$BACKUP_DIR/sshd_config.d"
if [ -f "$JAIL_FILE" ]; then JAIL_EXISTED=1; cp -a "$JAIL_FILE" "$BACKUP_DIR/zz-sshd.local"; fi
CHANGED=1
mkdir -p /etc/ssh/sshd_config.d
NEUTRALIZE='s/^([[:space:]]*(Port|PasswordAuthentication|KbdInteractiveAuthentication|ChallengeResponseAuthentication|PubkeyAuthentication|PermitRootLogin|AuthenticationMethods|MaxAuthTries|LoginGraceTime|PermitEmptyPasswords|X11Forwarding|UseDNS|GSSAPIAuthentication|AuthorizedKeysFile|HostbasedAuthentication|IgnoreRhosts|PermitUserEnvironment|MaxStartups|ClientAliveInterval|ClientAliveCountMax|StrictModes)[[:space:]=]+.*)$/# install-key 已接管: \1/I'
sed -i -E "$NEUTRALIZE" /etc/ssh/sshd_config
for f in /etc/ssh/sshd_config.d/*.conf; do
  [ -e "$f" ] && [ "$f" != "$DROPIN" ] && sed -i -E "$NEUTRALIZE" "$f" || true
done
sed -i -E '\#^[[:space:]]*Include[[:space:]=]+/etc/ssh/sshd_config\.d/\*\.conf#d' /etc/ssh/sshd_config
if [ -s /etc/ssh/sshd_config ]; then sed -i '1i Include /etc/ssh/sshd_config.d/*.conf' /etc/ssh/sshd_config
else echo 'Include /etc/ssh/sshd_config.d/*.conf' > /etc/ssh/sshd_config; fi
cat > "$DROPIN" <<EOF
Port $SSH_PORT
PubkeyAuthentication yes
PasswordAuthentication no
KbdInteractiveAuthentication no
ChallengeResponseAuthentication no
PermitRootLogin prohibit-password
AuthenticationMethods publickey
MaxAuthTries 3
LoginGraceTime 30
PermitEmptyPasswords no
X11Forwarding no
UseDNS no
GSSAPIAuthentication no
AuthorizedKeysFile .ssh/authorized_keys
HostbasedAuthentication no
IgnoreRhosts yes
PermitUserEnvironment no
StrictModes yes
MaxStartups 10:30:60
ClientAliveInterval 300
ClientAliveCountMax 2
EOF
chmod 600 "$DROPIN"
"$SSHD_BIN" -t || fail "sshd 配置校验失败，未重启"
EFF=$("$SSHD_BIN" -T -C user=root,host=localhost,addr=127.0.0.1) || fail "读取 sshd 生效配置失败，未重启"
EFF_PORTS=$(printf '%s\n' "$EFF" | awk '$1=="port"{print $2}' | paste -sd, -)
[ "$EFF_PORTS" = "$SSH_PORT" ] || fail "生效端口不是只有 $SSH_PORT（实际：$EFF_PORTS），未重启"
for kv in 'passwordauthentication no' 'pubkeyauthentication yes' 'kbdinteractiveauthentication no' 'permitrootlogin without-password' 'authenticationmethods publickey' 'maxauthtries 3' 'logingracetime 30' 'permitemptypasswords no' 'x11forwarding no' 'usedns no' 'gssapiauthentication no' 'hostbasedauthentication no' 'ignorerhosts yes' 'permituserenvironment no' 'strictmodes yes' 'maxstartups 10:30:60' 'clientaliveinterval 300' 'clientalivecountmax 2'; do
  printf '%s\n' "$EFF" | grep -qx "$kv" || fail "生效配置不对：$kv，未重启"
done
printf '%s\n' "$EFF" | grep -q '^authorizedkeysfile .ssh/authorized_keys' || fail "AuthorizedKeysFile 不对，未重启"
# AllowUsers/DenyUsers/ForceCommand/Match 可能绕过上面的全局校验，查到就停下让人看，不硬改
if printf '%s\n' "$EFF" | grep -qE '^(allowusers|denyusers|allowgroups|denygroups) '; then
  warn "sshd 有 Allow/Deny 名单限制，确认 root 在允许范围内再登：$(printf '%s\n' "$EFF" | grep -E '^(allowusers|denyusers|allowgroups|denygroups) ' | paste -sd';' -)"
fi
grep -qE '^[[:space:]]*Match[[:space:]]' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/*.conf 2>/dev/null && warn "sshd 有 Match 条件块，可能覆盖全局设置，登录异常先查它" || true
# 钥匙算法被限制到不含 ed25519 时，配置校验能过但钥匙登不进：提前拦下
PKA=$(printf '%s\n' "$EFF" | awk '$1=="pubkeyacceptedalgorithms"{print $2}')
case ",$PKA," in *ssh-ed25519*) : ;; *) fail "PubkeyAcceptedAlgorithms 不含 ssh-ed25519，钥匙登不进，未重启";; esac
printf '%s\n' "$EFF" | grep -qP '^authorizedkeyscommand (?!none)' 2>/dev/null && warn "sshd 配了 AuthorizedKeysCommand（外部取钥匙），确认来源可信" || true
printf '%s\n' "$EFF" | grep -qE '^trustedusercakeys ' && warn "sshd 信任了证书颁发机构（TrustedUserCAKeys），该机构签的证书都能登录" || true
printf '%s\n' "$EFF" | grep -qP '^forcecommand (?!none)' 2>/dev/null && warn "sshd 配了 ForceCommand，登录后会强制执行命令" || true
LA=$(printf '%s\n' "$EFF" | awk '$1=="listenaddress"{print $2}' | paste -sd, -)
case "$LA" in ""|*"0.0.0.0"*|*"::"*) : ;; *) warn "sshd 只监听 $LA，不是所有地址，换 IP 后可能登不进";; esac
# TCP wrappers / PAM access 也能把 root 挡在外面，查到就提醒
grep -qE '^[[:space:]]*(sshd|ALL)[[:space:]]*:' /etc/hosts.deny 2>/dev/null && warn "/etc/hosts.deny 有拦截规则，登录被拒先查它" || true
[ -f /etc/security/access.conf ] && grep -qvE '^[[:space:]]*(#|$)' /etc/security/access.conf 2>/dev/null && warn "/etc/security/access.conf 有登录限制规则，确认 root 不在拒绝名单" || true
# 主机私钥权限收紧；弱 DH moduli（<3072 位）剔除，剔完为空则保留原文件
chmod 600 /etc/ssh/ssh_host_*_key 2>/dev/null || true
chmod 644 /etc/ssh/ssh_host_*_key.pub 2>/dev/null || true
if [ -f /etc/ssh/moduli ] && awk '$5<3071{f=1}END{exit !f}' /etc/ssh/moduli 2>/dev/null; then
  awk '$5>=3071' /etc/ssh/moduli > /etc/ssh/moduli.new 2>/dev/null && [ -s /etc/ssh/moduli.new ] && mv /etc/ssh/moduli.new /etc/ssh/moduli || rm -f /etc/ssh/moduli.new
fi
log "sshd 配置校验通过：端口 $SSH_PORT、仅密钥登录"

# fail2ban jail（禁用旧 jail 防拖累）
write_jail() {
  mkdir -p /etc/fail2ban/jail.d
  # bantime.increment 需 fail2ban>=0.11，老版本写了会配置校验失败
  F2B_VER=$(fail2ban-client --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1)
  {
    echo "[sshd]"; echo "enabled = true"; echo "port = $SSH_PORT"
    echo "filter = sshd[mode=aggressive]"; echo "backend = $BACKEND"
    echo "maxretry = 3"; echo "findtime = 10m"; echo "bantime = 3h"
    case "$F2B_VER" in 0.1[1-9]*|[1-9].*) echo "bantime.increment = true"; echo "bantime.factor = 2"; echo "bantime.maxtime = 1w";; esac
    echo "ignoreip = 127.0.0.1/8 ::1 100.64.0.0/10"
    [ -n "$1" ] && echo "banaction = $1"
    echo ""; echo "[ssh-iptables]"; echo "enabled = false"
    echo ""; echo "[veryssl.com-cc]"; echo "enabled = false"
  } > "$JAIL_FILE"
  chmod 644 "$JAIL_FILE"
}
disable_old_jails() {
  if [ "$JAILS_BACKED" -eq 0 ]; then
    JAILS_BACKED=1; mkdir -p "$BACKUP_DIR/fail2ban-jails/jail.d"
    for jf in /etc/fail2ban/jail.d/*.local; do [ -e "$jf" ] && cp -a "$jf" "$BACKUP_DIR/fail2ban-jails/jail.d/" || true; done
    [ -e /etc/fail2ban/jail.local ] && cp -a /etc/fail2ban/jail.local "$BACKUP_DIR/fail2ban-jails/" || true
  fi
  for jf in /etc/fail2ban/jail.d/*.local /etc/fail2ban/jail.local; do
    [ -e "$jf" ] && [ "$jf" != "$JAIL_FILE" ] && sed -i -E 's/^[[:space:]]*enabled[[:space:]]*=.*/enabled = false/' "$jf" 2>/dev/null || true
  done
}
disable_old_jails; write_jail "$BANACTION"
F2B_T=$(fail2ban-client -t 2>&1) || { echo "$F2B_T"; fail "fail2ban 配置校验失败，未重启任何服务"; }
log "fail2ban 配置校验通过：10m 内失败 3 次，封禁 3h（端口 $SSH_PORT）"

# 重启 sshd 并验证监听（Ubuntu socket 激活单独处理）
if systemctl is-enabled ssh.socket >/dev/null 2>&1 || systemctl is-active --quiet ssh.socket 2>/dev/null; then
  mkdir -p "$(dirname "$SOCKET_OVERRIDE")"
  if [ -f "$SOCKET_OVERRIDE" ]; then SOCKET_EXISTED=1; cp -a "$SOCKET_OVERRIDE" "$BACKUP_DIR/ssh-socket-override.conf"; fi
  printf '[Socket]\nListenStream=\nListenStream=%s\n' "$SSH_PORT" > "$SOCKET_OVERRIDE"
  SOCKET_CHANGED=1
  systemctl daemon-reload || fail "systemd daemon-reload 失败"
  systemctl restart ssh.socket || fail "ssh.socket 重启失败"
  systemctl restart ssh 2>/dev/null || true
else
  systemctl restart ssh || fail "sshd 重启失败"
fi
listening() { ss -tln 2>/dev/null | awk -v p="$1" 'NR>1{a=$4;n=split(a,x,":");h=substr(a,1,length(a)-length(x[n])-1);gsub(/^\[|\]$/,"",h);if(x[n]==p && h!~/^127\./ && h!="::1")f=1}END{exit !f}'; }
for _ in 1 2 3 4 5 6 7 8 9 10; do listening "$SSH_PORT" && break; sleep 1; done
listening "$SSH_PORT" || fail "重启后 $SSH_PORT 没在对外地址监听"
SSH_OK=1
systemctl enable ssh >/dev/null 2>&1 || true
systemctl is-enabled ssh.socket >/dev/null 2>&1 && systemctl enable ssh.socket >/dev/null 2>&1 || true
log "sshd 已在 $SSH_PORT 监听（当前会话不会断开）"

# 启动 fail2ban，失败自动换封禁方式重试
start_fail2ban() {
  systemctl unmask fail2ban >/dev/null 2>&1 || true
  systemctl enable fail2ban >/dev/null 2>&1 || true
  systemctl restart fail2ban >/dev/null 2>&1 || return 1
  for _ in 1 2 3 4 5; do
    fail2ban-client ping >/dev/null 2>&1 && fail2ban-client status sshd >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}
if ! start_fail2ban; then
  ALT=""
  if [ "$BANACTION" = "iptables-multiport" ] && command -v nft >/dev/null; then ALT=nftables-multiport
  elif [ "$BANACTION" = "nftables-multiport" ] && command -v iptables >/dev/null; then ALT=iptables-multiport; fi
  if [ -n "$ALT" ]; then
    warn "fail2ban 用 $BANACTION 没起来，自动换 $ALT 重试..."
    BANACTION=$ALT; disable_old_jails; write_jail "$BANACTION"; start_fail2ban || true
  fi
  if ! fail2ban-client status sshd >/dev/null 2>&1 && [ -n "$BANACTION" ]; then
    warn "fail2ban 还没起来，去掉指定封禁动作、用默认方式再试..."
    BANACTION=""; disable_old_jails; write_jail "$BANACTION"; start_fail2ban || true
  fi
fi
if fail2ban-client status sshd >/dev/null 2>&1; then
  F2B_OK=1; log "fail2ban 已启动，sshd jail 正在防护 $SSH_PORT"
else
  F2B_OK=0; warn "fail2ban 没能启动，SSH 已生效但封禁防护未生效"
  warn "排查：systemctl status fail2ban / journalctl -u fail2ban -n 50"
fi
DONE=1  # 核心加固已生效，后续步骤失败不回滚

# 收尾
# ufw 的 22 先保留：新端口实测登录成功后再手动关，防关门外
timedatectl set-timezone Asia/Shanghai 2>/dev/null || ln -sf /usr/share/zoneinfo/Asia/Shanghai /etc/localtime
# 时间自动同步（NTP）：已有 chrony 用 chrony，否则 systemd-timesyncd，装不上再试 chrony。
# 失败只提醒、不回滚 SSH（时间不准不该把加固成果推翻）。
NTP_OK=0
if systemctl is-active --quiet chrony 2>/dev/null || systemctl is-active --quiet chronyd 2>/dev/null; then
  systemctl enable chrony >/dev/null 2>&1 || systemctl enable chronyd >/dev/null 2>&1 || true
  chronyc makestep >/dev/null 2>&1 || true
  NTP_OK=1
elif timedatectl set-ntp true >/dev/null 2>&1 && systemctl is-active --quiet systemd-timesyncd 2>/dev/null; then
  systemctl enable systemd-timesyncd >/dev/null 2>&1 || true
  NTP_OK=1
elif apt_install systemd-timesyncd >/dev/null 2>&1 && systemctl enable --now systemd-timesyncd >/dev/null 2>&1; then
  timedatectl set-ntp true >/dev/null 2>&1 || true
  NTP_OK=1
elif apt_install chrony >/dev/null 2>&1 && systemctl enable --now chrony >/dev/null 2>&1; then
  chronyc makestep >/dev/null 2>&1 || true
  NTP_OK=1
fi
NTP_SYNC=0
if [ "$NTP_OK" -eq 1 ]; then
  for _ in 1 2 3 4 5; do
    [ "$(timedatectl show -p NTPSynchronized --value 2>/dev/null || true)" = yes ] && { NTP_SYNC=1; break; }
    chronyc tracking 2>/dev/null | grep -q 'Leap status.*Normal' && { NTP_SYNC=1; break; }
    sleep 1
  done
fi
if [ "$NTP_SYNC" -eq 1 ]; then log "时间自动同步已开启且已同步"
elif [ "$NTP_OK" -eq 1 ]; then warn "时间自动同步已开启，但还没同步上（稍等再查 timedatectl status）"
else warn "时间自动同步没开启，系统时间可能慢慢漂移，手动查：timedatectl status"; fi
modprobe tcp_bbr 2>/dev/null || true
install -d /etc/modules-load.d 2>/dev/null && echo tcp_bbr > /etc/modules-load.d/tcp_bbr.conf 2>/dev/null || true
printf 'net.core.default_qdisc=fq\nnet.ipv4.tcp_congestion_control=bbr\nnet.ipv4.tcp_syncookies=1\nnet.ipv4.conf.all.accept_redirects=0\nnet.ipv4.conf.default.accept_redirects=0\nnet.ipv6.conf.all.accept_redirects=0\nnet.ipv4.conf.all.send_redirects=0\nkernel.dmesg_restrict=1\nkernel.kptr_restrict=2\nkernel.yama.ptrace_scope=1\nnet.ipv4.conf.all.accept_source_route=0\nnet.ipv6.conf.all.accept_source_route=0\nnet.ipv4.icmp_echo_ignore_broadcasts=1\nfs.suid_dumpable=0\nvm.swappiness=10\nnet.ipv4.conf.all.secure_redirects=0\nnet.ipv4.conf.default.secure_redirects=0\nnet.ipv4.icmp_ignore_bogus_error_responses=1\nnet.ipv4.tcp_rfc1337=1\nfs.protected_hardlinks=1\nfs.protected_symlinks=1\nfs.protected_fifos=1\nfs.protected_regular=1\nkernel.randomize_va_space=2\nkernel.panic=10\n' > /etc/sysctl.d/99-bbr.conf
sysctl -p /etc/sysctl.d/99-bbr.conf >/dev/null 2>&1 || true
BBR_OK=0
[ "$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || true)" = bbr ] && [ "$(sysctl -n net.core.default_qdisc 2>/dev/null || true)" = fq ] && BBR_OK=1
apt_install xz-utils openssl gawk file wget curl unzip ca-certificates || true
TOOLS_OK=1; for c in xz openssl gawk file wget curl unzip; do command -v "$c" >/dev/null || TOOLS_OK=0; done
# 清垃圾放最后：所有 apt 安装都做完了再清，清完不再产生新缓存
apt-get autoremove -y -qq >/dev/null 2>&1 || true
apt-get clean >/dev/null 2>&1 || true
install -d /etc/systemd/journald.conf.d 2>/dev/null && printf '[Journal]\nSystemMaxUse=100M\nRuntimeMaxUse=50M\n' > /etc/systemd/journald.conf.d/99-size.conf 2>/dev/null || true
journalctl --vacuum-time=7d >/dev/null 2>&1 || true
journalctl --vacuum-size=100M >/dev/null 2>&1 || true
systemctl enable --now fstrim.timer >/dev/null 2>&1 || true
# 普通日志也封顶：全局 size 让日志涨到 50M 就轮转，不等一周（已有 size 设置则不动）
if [ -f /etc/logrotate.conf ] && ! grep -qE '^[[:space:]]*size[[:space:]]' /etc/logrotate.conf; then
  sed -i '1i size 50M' /etc/logrotate.conf 2>/dev/null || true
fi
# 崩溃转储封顶，防一个大进程崩溃吃掉小硬盘
install -d /etc/systemd/coredump.conf.d 2>/dev/null && printf '[Coredump]\nProcessSizeMax=100M\nExternalSizeMax=100M\nJournalSizeMax=50M\n' > /etc/systemd/coredump.conf.d/99-size.conf 2>/dev/null || true
# 主机名不在 /etc/hosts 时 sudo 等命令会卡几秒解析，补上
HN=$(hostname 2>/dev/null || true)
if [ -n "$HN" ] && ! grep -qw "$HN" /etc/hosts 2>/dev/null; then echo "127.0.1.1 $HN" >> /etc/hosts 2>/dev/null || true; fi
# 备份只留最近 3 份，防越积越多（当前这份在内）
ls -dt /root/ssh-hardening-backup-* 2>/dev/null | tail -n +4 | while read -r old; do rm -rf "$old"; done || true
SERVER_IP=""
valid_ip() {
  if [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
    [ "${BASH_REMATCH[1]}" -le 255 ] && [ "${BASH_REMATCH[2]}" -le 255 ] && [ "${BASH_REMATCH[3]}" -le 255 ] && [ "${BASH_REMATCH[4]}" -le 255 ]
  elif [[ "$1" =~ ^[0-9a-fA-F]*:[0-9a-fA-F:]+$ ]]; then return 0
  else return 1; fi
}
for U in https://api.ipify.org https://ifconfig.me/ip https://icanhazip.com; do
  if command -v curl >/dev/null; then SERVER_IP=$(curl -fsS -m 5 "$U" 2>/dev/null | tr -d ' \r\n' || true)
  elif command -v wget >/dev/null; then SERVER_IP=$(wget -qO- -T 5 "$U" 2>/dev/null | tr -d ' \r\n' || true)
  else break; fi
  if valid_ip "$SERVER_IP"; then break; fi
  SERVER_IP=""
done
[ -n "$SERVER_IP" ] || SERVER_IP=$(hostname -I 2>/dev/null | awk '{print $1}' || true)
echo
echo "================ 完成 ================"
echo "1. 已开启密钥登录，关闭密码登录"
echo "2. SSH 端口已改为 $SSH_PORT"
if [ "$F2B_OK" -eq 1 ]; then echo "3. fail2ban 已开启：3 次失败封禁 3 小时"
else echo "3. fail2ban 没能启动，封禁防护未生效"; fi
echo "4. $SWAP_MSG"
echo "5. $SVC_MSG"
if [ "$NTP_SYNC" -eq 1 ]; then echo "6. 时区已改为上海时间，时间自动同步已开启且已同步"
elif [ "$NTP_OK" -eq 1 ]; then echo "6. 时区已改为上海时间，时间自动同步已开启但未同步"
else echo "6. 时区已改为上海时间，时间自动同步没开启（见上方提醒）"; fi
if [ "$BBR_OK" -eq 1 ]; then echo "7. BBR 已开启"; else echo "7. BBR 没开启（内核可能不支持）"; fi
if [ "$TOOLS_OK" -eq 1 ]; then echo "8. 常用工具已安装"; else echo "8. 常用工具没装全"; fi
echo "9. 垃圾文件已清理"
SYS_MSG="系统：$(df -h / | awk 'NR==2{print "硬盘已用 "$3"/"$2"（"$5"）"}')，内存 $(free -m | awk 'NR==2{print "已用 "$3"M/"$2"M"}')"
[ -f /var/run/reboot-required ] && SYS_MSG="$SYS_MSG；有更新等重启生效"
FAILED_UNITS=$(systemctl --failed --no-legend --plain 2>/dev/null | awk '{print $1}' | paste -sd, - || true)
[ -n "$FAILED_UNITS" ] && SYS_MSG="$SYS_MSG；失败服务：$FAILED_UNITS"
UID0=$(awk -F: '$3==0 && $1!="root"{print $1}' /etc/passwd | paste -sd, - || true)
[ -n "$UID0" ] && SYS_MSG="$SYS_MSG；注意：还有 root 权限账号 $UID0"
EMPTY_PW=$(awk -F: '$2==""{print $1}' /etc/shadow 2>/dev/null | paste -sd, - || true)
[ -n "$EMPTY_PW" ] && SYS_MSG="$SYS_MSG；注意：空密码账号 $EMPTY_PW"
DISK_USE=$(df -P / | awk 'NR==2{gsub(/%/,"",$5);print $5}')
[ "${DISK_USE:-0}" -ge 90 ] && SYS_MSG="$SYS_MSG；硬盘已用 ${DISK_USE}%，快满了"
INODE_USE=$(df -Pi / | awk 'NR==2{gsub(/%/,"",$5);print $5}')
[ "${INODE_USE:-0}" -ge 90 ] && SYS_MSG="$SYS_MSG；inode 已用 ${INODE_USE}%，快满了"
OS_ID=$(. /etc/os-release 2>/dev/null; echo "${ID:-} ${VERSION_ID:-}")
case "$OS_ID" in "debian 10"*|"debian 11"*|"ubuntu 18."*|"ubuntu 20."*) SYS_MSG="$SYS_MSG；系统 $OS_ID 已停止维护，建议升级";; esac
echo "   $SYS_MSG"
echo "10. 已开放端口（对外=监听对外地址，仍可能被防火墙/安全组挡住；对内=仅本机/内网）："
for SCOPE in 对外 对内; do
  echo "   【${SCOPE}】"
  printf '   %-8s %-8s %s\n' PROTO PORT SERVICE
  ROWS=$(ss -tulnp 2>/dev/null | awk -v scope="$SCOPE" '
  function is_inner(h,   o) {
    if (h ~ /^127\./ || h == "::1" || h ~ /^10\./ || h ~ /^192\.168\./ || h ~ /^169\.254\./ || h ~ /^198\.1[89]\./) return 1
    if (h ~ /^[fF][eE]80:/ || h ~ /^[fF][cCdD][0-9a-fA-F]*:/) return 1
    if (h ~ /^172\./) { split(h,o,"."); return (o[2] >= 16 && o[2] <= 31) }
    if (h ~ /^100\./) { split(h,o,"."); return (o[2] >= 64 && o[2] <= 127) }
    return 0
  }
  NR>1 {
    addr=$5; n=split(addr,a,":"); port=a[n];
    host=substr(addr,1,length(addr)-length(port)-1); gsub(/^\[|\]$/,"",host);
    inner = is_inner(host) ? "对内" : "对外";
    if (inner != scope) next;
    svc=$7; gsub(/.*\("/,"",svc); gsub(/".*/,"",svc); if (svc == "") svc="-";
    printf "   %-8s %-8s %s\n", $1, port, svc
  }' | sort -u)
  if [ -n "$ROWS" ]; then printf '%s\n' "$ROWS"; else echo "   （无）"; fi
done
echo "--------------------------------------"
case "$SERVER_IP" in *:*) SSH_HOST="[$SERVER_IP]";; *) SSH_HOST="${SERVER_IP:-<IP>}";; esac
echo "提醒：新开窗口 ssh -p $SSH_PORT root@$SSH_HOST 测试成功后再关当前窗口"
echo "提醒：云安全组放行 $SSH_PORT，测试成功后关 22（ufw: ufw delete allow 22/tcp）"
echo "======================================"
[ "$F2B_OK" -eq 1 ] || exit 1
}
main "$@"
