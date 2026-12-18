#!/bin/bash
# Lab-only: initializes the datadir with a throwaway root password, then runs mysqld.
set -euo pipefail
DATA=/var/lib/mysql
CNF=/etc/alisql/alisql.cnf
if [ ! -d "$DATA/mysql" ]; then
  mkdir -p "$DATA"; chown mysql:mysql "$DATA"
  mysqld --defaults-file="$CNF" --initialize-insecure --user=mysql
  mysqld --defaults-file="$CNF" --user=mysql --skip-networking --socket=/tmp/init.sock --daemonize
  for i in $(seq 1 60); do mysqladmin --socket=/tmp/init.sock -uroot ping >/dev/null 2>&1 && break; sleep 1; done
  mysql --socket=/tmp/init.sock -uroot <<SQL
SET sql_log_bin=0;
ALTER USER 'root'@'localhost' IDENTIFIED BY '${ALISQL_ROOT_PASSWORD}';
CREATE USER 'root'@'%' IDENTIFIED BY '${ALISQL_ROOT_PASSWORD}';
GRANT ALL ON *.* TO 'root'@'%' WITH GRANT OPTION;
CREATE USER 'repl'@'%' IDENTIFIED BY '${ALISQL_ROOT_PASSWORD}';
GRANT REPLICATION SLAVE, REPLICATION CLIENT ON *.* TO 'repl'@'%';
FLUSH PRIVILEGES;
SQL
  MYSQL_PWD="${ALISQL_ROOT_PASSWORD}" mysqladmin --socket=/tmp/init.sock -uroot shutdown
fi
exec mysqld --defaults-file="$CNF" --user=mysql
