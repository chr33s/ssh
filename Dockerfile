FROM node:24-alpine

RUN apk add --no-cache openssh-server openssh-keygen openssh-sftp-server \
  && adduser -D -s /bin/sh ada \
  && echo "ada:analyzer" | chpasswd \
  && mkdir -p /home/ada/.ssh /keys /var/run/sshd \
  && ssh-keygen -t ed25519 -N "" -f /etc/ssh/ssh_host_ed25519_key \
  && ssh-keygen -t ed25519 -N "" -f /keys/id_ed25519 \
  && ssh-keygen -t ed25519 -o -a 4 -Z aes256-ctr -N "s3cret-pass" -f /keys/id_ed25519_enc \
  && ssh-keygen -t rsa -b 3072 -N "" -f /keys/id_rsa \
  && cat /keys/id_ed25519.pub /keys/id_ed25519_enc.pub /keys/id_rsa.pub > /home/ada/.ssh/authorized_keys \
  && chown -R ada:ada /home/ada/.ssh \
  && chmod 700 /home/ada/.ssh \
  && chmod 600 /home/ada/.ssh/authorized_keys \
  && printf "Welcome to OpenSSH e2e\n" > /etc/ssh/banner \
  && printf '%s\n' \
    'Port 2222' \
    'ListenAddress 127.0.0.1' \
    'HostKey /etc/ssh/ssh_host_ed25519_key' \
    'PasswordAuthentication yes' \
    'PubkeyAuthentication yes' \
    'AllowTcpForwarding yes' \
    'PermitOpen any' \
    'Banner /etc/ssh/banner' \
    'Subsystem sftp /usr/lib/ssh/sftp-server' \
    'LogLevel ERROR' \
    > /etc/ssh/sshd_config

WORKDIR /app
COPY package.json ./
COPY src ./src
COPY test ./test

CMD ["sh", "-c", "/usr/sbin/sshd && SSH_E2E_HOST=127.0.0.1 SSH_E2E_PORT=2222 SSH_E2E_HOST_FP=$(ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub | awk '{print $2}') node --experimental-strip-types --test test/e2e-openssh.test.ts"]
