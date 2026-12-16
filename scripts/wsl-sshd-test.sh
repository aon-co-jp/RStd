#!/bin/sh
# Start a throwaway OpenSSH sshd on 127.0.0.1:$PORT inside WSL for rstd-ssh
# interop tests. All keys are generated fresh in a temp dir and discarded.
# Usage (from Windows): wsl -d Ubuntu-24.04 -u root -e sh scripts/wsl-sshd-test.sh <out-dir> [port]
#   <out-dir> receives client key, known_hosts and wrong_known_hosts.
set -eu
OUT="$1"; PORT="${2:-2222}"
D=$(mktemp -d /tmp/rstd-sshd.XXXXXX)
ssh-keygen -q -t ed25519 -N "" -f "$D/host_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$D/client_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$D/other_ed25519"
ssh-keygen -q -t ed25519 -N "" -f "$D/host_ca"
ssh-keygen -q -s "$D/host_ca" -h -I rstd-test-host -n 127.0.0.1 -V -5m:+1d "$D/host_ed25519.pub"
ssh-keygen -q -t rsa -b 3072 -m PEM -N "" -f "$D/client_rsa_pem"
ssh-keygen -q -t rsa -b 2048 -N "" -f "$D/client_rsa_openssh"
USER_NAME=rstdtest
id "$USER_NAME" >/dev/null 2>&1 || useradd -m -s /bin/sh "$USER_NAME"
passwd -d "$USER_NAME" >/dev/null 2>&1 || true
usermod -p '*' "$USER_NAME"
H=$(getent passwd "$USER_NAME" | cut -d: -f6)
mkdir -p "$H/.ssh"; cat "$D/client_ed25519.pub" "$D/client_rsa_pem.pub" "$D/client_rsa_openssh.pub" > "$H/.ssh/authorized_keys"
chown -R "$USER_NAME" "$H/.ssh"; chmod 700 "$H/.ssh"; chmod 600 "$H/.ssh/authorized_keys"
mkdir -p /run/sshd
cat > "$D/sshd_config" <<CFG
ListenAddress 127.0.0.1
Port $PORT
HostKey $D/host_ed25519
HostCertificate $D/host_ed25519-cert.pub
PidFile $D/sshd.pid
AuthorizedKeysFile .ssh/authorized_keys
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
UsePAM no
KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org
HostKeyAlgorithms ssh-ed25519-cert-v01@openssh.com,ssh-ed25519
PubkeyAcceptedAlgorithms ssh-ed25519,rsa-sha2-256
Ciphers chacha20-poly1305@openssh.com,aes256-ctr,aes128-ctr
MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha2-256,hmac-sha2-512
RekeyLimit 1M
Subsystem sftp /usr/lib/openssh/sftp-server
LogLevel VERBOSE
CFG
[ -f /tmp/rstd-sshd.pid ] && kill "$(cat /tmp/rstd-sshd.pid)" 2>/dev/null || true
/usr/sbin/sshd -f "$D/sshd_config" -E "$D/sshd.log"
sleep 1; cp "$D/sshd.pid" /tmp/rstd-sshd.pid
mkdir -p "$OUT"
cp "$D/client_ed25519" "$OUT/id_ed25519"
cp "$D/client_rsa_pem" "$OUT/id_rsa_pem"; cp "$D/client_rsa_openssh" "$OUT/id_rsa"
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 "$D/host_ed25519.pub")" > "$OUT/known_hosts"
echo "[127.0.0.1]:$PORT $(cut -d' ' -f1,2 "$D/other_ed25519.pub")" > "$OUT/wrong_known_hosts"
echo "@cert-authority [127.0.0.1]:$PORT $(cut -d' ' -f1,2 "$D/host_ca.pub")" > "$OUT/ca_known_hosts"
echo "@cert-authority [127.0.0.1]:$PORT $(cut -d' ' -f1,2 "$D/other_ed25519.pub")" > "$OUT/wrong_ca_known_hosts"
echo "$USER_NAME" > "$OUT/user"; echo "$PORT" > "$OUT/port"; echo "$D" > "$OUT/sshd_dir"
echo "sshd up on 127.0.0.1:$PORT ($D)"
