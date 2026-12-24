#!/bin/bash
# Reads the same mail twice, once from the test service and once from a real IMAP server (Dovecot), and compares.
# Needs dovecot-imapd. usage: tests/imap/run.sh <mailbox dir> <today> <mailbox names...>
ROOT=$(cd "$(dirname "$0")/../.." && pwd); D=$(cd $1; pwd); T=$2; shift 2; W=/tmp/imaptest; cd $ROOT
[ -f $W/dovecot.pid ] && kill $(cat $W/dovecot.pid) 2>/dev/null; rm -rf $W; mkdir -p $W; id imaptest >/dev/null 2>&1 || useradd -M imaptest
python3 tests/imap/fill.py $D $W "$@"; chown -R imaptest $W/mail
cat > $W/dovecot.conf <<C
base_dir = $W/run
log_path = $W/log
protocols = imap
listen = 127.0.0.1
ssl = no
disable_plaintext_auth = no
mail_location = maildir:$W/mail/%u
first_valid_uid = 1
service imap-login {
  inet_listener imap {
    port = 10143
  }
}
passdb {
  driver = passwd-file
  args = scheme=PLAIN $W/users
}
userdb {
  driver = static
  args = uid=imaptest gid=imaptest home=$W/mail/%u
}
namespace inbox {
  inbox = yes
  mailbox Gesendet {
    special_use = \Sent
  }
}
C
dovecot -c $W/dovecot.conf >/dev/null 2>&1 </dev/null; sleep 1; cp $W/run/master.pid $W/dovecot.pid
export BRIDGE=$W/accounts.json; REMIND= bash run/run_brief.sh $D $W/real.jsonl $T "$@"
unset BRIDGE; REMIND= bash run/run_brief.sh $D $W/mock.jsonl $T "$@"
kill $(cat $W/dovecot.pid)
