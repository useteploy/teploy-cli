#!/bin/sh
# Runs inside a disposable network-disabled acceptance container.
set -eu
test -f /.dockerenv
useradd -m -s /bin/bash deploy
printf '%s\n' 'deploy ALL=(ALL) NOPASSWD:ALL' > /etc/sudoers.d/deploy
chmod 440 /etc/sudoers.d/deploy
install -d -m 700 -o deploy -g deploy /home/deploy/.ssh /home/deploy/bin /home/deploy/race
printf 'PATH=/home/deploy/bin:/usr/local/bin:/usr/bin:/bin\n' > /home/deploy/.ssh/environment
chown deploy:deploy /home/deploy/.ssh/environment
ssh-keygen -q -t ed25519 -N '' -f /root/.ssh/id_ed25519
install -m 600 -o deploy -g deploy /root/.ssh/id_ed25519.pub /home/deploy/.ssh/authorized_keys
ssh-keygen -A
mkdir -p /run/sshd
/usr/sbin/sshd -o ListenAddress=127.0.0.1 -o PermitUserEnvironment=PATH
cron

# Stub unrelated Docker/Caddy and AWS dependencies. SSH, sudo, age, cron
# and the Teploy binary are real.
cat > /usr/local/bin/docker <<'STUB'
#!/bin/sh
case "$1" in --version|info|network|ps|run) exit 0;; *) exit 1;; esac
STUB
cat > /usr/local/bin/aws <<'STUB'
#!/bin/sh
[ "$1" = --version ] || exit 1
echo 'aws-cli/2.32.0'
STUB
chmod 755 /usr/local/bin/docker /usr/local/bin/aws
cli() { /fixture/teploy "$@"; }
secret() { cli secret "$@" --app fixture --host prod; }
setup() { cli setup 127.0.0.1 --name prod --user deploy --no-harden --yes; }

mkdir /tmp/fixture-app
cd /tmp/fixture-app
cat > teploy.yml <<'CONFIG'
app: fixture
server: prod
domain: fixture.example
image: nginx:1
CONFIG
record_state() {
  printf '{"schema_version":2}\n' | runuser -u deploy -- tee /deployments/fixture/state.json >/dev/null
}
create_dr() {
  cli dr create --include-secrets --include-age-key --dir /home/deploy/bundles --json
}

echo '=== Public setup and first-use age key as deploy ==='
test ! -e /etc/teploy
setup
test "$(stat -c %a:%U /etc/teploy)" = 700:deploy
test ! -e /etc/teploy/age-key
printf fixture | secret set FIRST --stdin
test "$(stat -c %a:%U /etc/teploy/age-key)" = 600:deploy
test "$(age -d -i /etc/teploy/age-key /deployments/fixture/secrets/FIRST.age)" = fixture

echo '=== Public DR export accepts a classical-only host ==='
record_state
classical=$(age-keygen -y /etc/teploy/age-key)
cli server backup-policy set --host prod --interval none --recipient "$classical"
create_dr | grep -Fq '"age_write_mode":"classical"'

echo '=== Public setup migrates a non-root legacy identity via sudo ==='
# Start the legacy scenario with a native age-generated legacy identity.
rm -rf /etc/teploy /deployments/fixture
runuser -u deploy -- age-keygen -pq=false -o /deployments/.age-key 2>/dev/null
legacy=$(age-keygen -y /deployments/.age-key)
printf legacy-value | secret set RACE --stdin
setup
test "$(stat -c %a:%U /etc/teploy)" = 700:deploy
test "$(age-keygen -y /etc/teploy/age-key)" = "$legacy"
grep -Fq "# public key: $legacy" /deployments/.age-key
if grep -q '^AGE-SECRET-KEY-' /deployments/.age-key; then
  echo "legacy private key remained in /deployments/.age-key after migration" >&2
  exit 1
fi
test "$(age -d -i /etc/teploy/age-key /deployments/fixture/secrets/RACE.age)" = legacy-value

echo '=== Sudo migration refuses to overwrite an existing hidden identity in /etc/teploy ==='
rm -rf /etc/teploy /deployments/fixture /deployments/.age-key
mkdir -p /etc/teploy
chmod 700 /etc/teploy
age-keygen -pq=false -o /etc/teploy/age-key 2>/dev/null
chmod 600 /etc/teploy/age-key
hidden_existing=$(age-keygen -y /etc/teploy/age-key)
runuser -u deploy -- age-keygen -pq=false -o /deployments/.age-key 2>/dev/null
other_legacy=$(age-keygen -y /deployments/.age-key)
setup
test "$(age-keygen -y /etc/teploy/age-key)" = "$hidden_existing"
grep -q '^AGE-SECRET-KEY-' /deployments/.age-key
test "$(age-keygen -y /deployments/.age-key)" = "$other_legacy"
# Restore clean migrated state for the rekey/remove lock test below.
rm -rf /etc/teploy /deployments/.age-key
runuser -u deploy -- age-keygen -pq=false -o /deployments/.age-key 2>/dev/null
legacy=$(age-keygen -y /deployments/.age-key)
printf legacy-value | secret set RACE --stdin
setup
test "$(age-keygen -y /etc/teploy/age-key)" = "$legacy"
grep -Fq "# public key: $legacy" /deployments/.age-key
if grep -q '^AGE-SECRET-KEY-' /deployments/.age-key; then
  echo "legacy private key remained in /deployments/.age-key after restore migration" >&2
  exit 1
fi

echo '=== Public rekey and remove serialize on the same ciphertext ==='
cat > /home/deploy/bin/age <<'STUB'
#!/bin/sh
set -eu
if [ "$1" = -d ]; then
  for last do :; done
  case "$last" in */RACE.age)
    /usr/local/bin/age "$@"
    touch /home/deploy/race/read
    timeout 20 sh -c 'until [ -e /home/deploy/race/resume ]; do sleep .05; done'
    exit
  esac
fi
exec /usr/local/bin/age "$@"
STUB
cat > /home/deploy/bin/flock <<'STUB'
#!/bin/sh
if [ "$*" = '-x 9' ]; then
  if /usr/bin/flock -nx 9; then exit 0; fi
  touch /home/deploy/race/blocked
fi
exec /usr/bin/flock "$@"
STUB
chmod 755 /home/deploy/bin/age /home/deploy/bin/flock
printf survivor | secret set SURVIVOR --stdin
secret rekey-pq &
rekey=$!
timeout 15 sh -c 'until [ -e /home/deploy/race/read ]; do sleep .05; done'
secret rm RACE &
remove=$!
timeout 15 sh -c 'until [ -e /home/deploy/race/blocked ]; do sleep .05; done'
test -e /deployments/fixture/secrets/RACE.age
touch /home/deploy/race/resume
wait "$rekey"
wait "$remove"
test ! -e /deployments/fixture/secrets/RACE.age
test "$(age -d -i /etc/teploy/age-pq-key /deployments/fixture/secrets/SURVIVOR.age)" = survivor
rm /home/deploy/bin/age /home/deploy/bin/flock

echo '=== Public backup policy rejects a cron-only capability failure ==='
install -m 755 /fixture/1.4.0/age /fixture/1.4.0/age-keygen /home/deploy/bin
install -m 755 /fixture/1.2.1/age /fixture/1.2.1/age-keygen /usr/local/bin
test "$(ssh -o BatchMode=yes deploy@127.0.0.1 age --version)" = v1.4.0
test "$(ssh -o BatchMode=yes deploy@127.0.0.1 'PATH=/usr/local/bin:/usr/bin:/bin age --version')" = v1.2.1
pq_recipient=$(/fixture/1.4.0/age-keygen -y /etc/teploy/age-pq-key)
cli server backup-policy set --host prod --interval none --recipient "$legacy"
if cli server backup-policy set --host prod --interval none --recipient "$pq_recipient" >/tmp/cron-policy.log 2>&1; then
  echo 'PQ policy unexpectedly activated' >&2
  exit 1
fi
grep -F 'deployment and cron environments' /tmp/cron-policy.log
cli server backup-policy show --host prod --json | grep -Fq "$legacy"
install -m 755 /fixture/1.4.0/age /fixture/1.4.0/age-keygen /usr/local/bin

echo '=== Public DR export requires hybrid recovery on a hybrid host ==='
record_state
if create_dr >/tmp/dr-export.log 2>&1; then
  echo 'classical recovery unexpectedly accepted a hybrid private key' >&2
  exit 1
fi
grep -F 'refusing to wrap a hybrid age private key under a classical recovery recipient' /tmp/dr-export.log
cli server backup-policy set --host prod --interval none --recipient "$pq_recipient" >/tmp/hybrid-policy.log
create_dr | grep -Fq '"age_write_mode":"hybrid"'

install -m 755 /fixture/teploy /usr/local/bin/teploy
cd /fixture
PATH=/fixture:$PATH ./dash.test -test.v -test.run '^TestBackupPolicySubmissionRealCLI$'
rm -rf /etc/teploy /deployments
runuser -u deploy -- crontab -r
rm /usr/local/bin/docker /usr/local/bin/aws /usr/local/bin/teploy
