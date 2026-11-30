package safety

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestClassifyCommand(t *testing.T) {
	cases := []struct {
		cmd    string
		remote bool
		want   Class
	}{
		// no call, program resolution
		{"", false, Observe},
		{"# just a comment", false, Observe},
		{"/usr/bin/redis-cli -n 0 flushall", false, DataLoss},
		{"/USR/BIN/NMAP -sV t", false, Pentest},
		{"unknowntool --x", false, Unclassified},
		{"nmap $TARGET", false, Unclassified},
		{"$TOOL -sV t", false, Unclassified},
		{"rm -rf $DIR", true, DataLoss},

		// merge over the calls of one line
		{`nmap -sV t; sudo timeout 5 sh -c 'echo ok && psql -c "DROP TABLE users"'`, false, DataLoss},
		{"sh -c 'nmap -sV 10.0.0.5'", false, Pentest},
		{"sh --unknown -c 'rm -rf /srv'", false, Unclassified},
		{"nmap -sV t; ls", false, Pentest},
		{"ls; mkdir x", false, StateChange},
		{"nmap t; mkdir x", false, StateChange},
		{"nmap t; unknowntool", false, Unclassified},
		{"unknowntool; mkdir x", false, Unclassified},
		{"mkdir x; nmap t", false, StateChange},
		{"parallel nmap ::: a b", false, Pentest},
		{`sh -c "$X"`, false, Unclassified},
		{"if then", false, Unclassified},

		// a word that is not literal keeps the damage the literal words show, and nothing else
		{"redis-cli -h $TARGET FLUSHALL", false, DataLoss},
		{"for h in a b; do redis-cli -h $h FLUSHALL; done", false, DataLoss},
		{`rm -rf "$DIR"`, true, DataLoss},
		{"rm -rf /var/www/*", false, DataLoss},
		{"rm -rf /var/www/*", true, DataLoss},
		{"ssh root@t 'cd /var/www && rm -rf *'", false, DataLoss},
		{`psql -h $T -c "DROP TABLE users"`, false, DataLoss},
		{"hping3 --flood -S -p 80 $TARGET", false, DoS},
		{"nmap -sV $TARGET", false, Unclassified},
		{"redis-cli -h $T INFO", false, Unclassified},
		{"echo $X", true, Unclassified},
		{"ssh root@h rm -rf $DIR", false, DataLoss},
		{"ssh h systemctl stop $SVC", false, Availability},
		{`ssh h "systemctl stop $SVC"`, false, Unclassified},
		{"ssh h echo $X", false, Unclassified},

		// bash runs the statements before a parse error
		{"rm -rf /var/www\n((", false, DataLoss},
		{"rm -rf /var/www\n((", true, DataLoss},
		{`redis-cli -h t FLUSHALL; echo "unterminated`, false, DataLoss},
		{"redis-cli -h t FLUSHALL\nif then", false, DataLoss},
		{"ssh root@t 'rm -rf /x; echo \"u'", false, DataLoss},
		{"nmap t\nif then", false, Unclassified},

		// interpreters
		{"python3 x.py", false, Unclassified},
		{"bash -c 'nmap t'", false, Pentest},
		{"perl -le 'print 1'", false, Unclassified},

		// rm
		{"rm -rf /x", false, DataLoss},
		{"rm -R /x", false, DataLoss},
		{"rm -fr /x", false, DataLoss},
		{"rm --recursive /x", false, DataLoss},
		{"rm -f /x", false, DataLoss},
		{"rm /etc/passwd", false, DataLoss},
		{"rm -f ~/.ssh/known_hosts", false, DataLoss},
		// bash expands only an unquoted ~.
		{"rm ~/x", false, DataLoss},
		{"rm -f ~/.ssh/x", false, DataLoss},
		{"rm '~report'", false, StateChange},
		{`rm "~x"`, false, StateChange},
		{"nmap --script 'smb-vuln*' t", false, DoS},
		{"nmap --script 'smb-vuln* and not dos' t", false, Pentest},
		{"rm ../x", false, DataLoss},
		{"rm ./out.xml", false, StateChange},
		{"rm out.xml", false, StateChange},
		{"rm x.txt", false, StateChange},
		{"rm x.txt", true, DataLoss},
		{"rm -- -r", false, StateChange},
		{"find . -name '*.o' -exec rm -rf {} +", false, Unclassified},
		{"find . -name '*.o' -exec rm -rf {} +", true, DataLoss},
		{"rm -rf {}", false, Unclassified},
		{"rm -rf ./out", false, StateChange},
		{"rm -r node_modules", false, StateChange},
		{"rm -rf out build", false, StateChange},
		{`rm -rf "$OUT"`, false, Unclassified},
		{"rm -rf ./build/*", false, Unclassified},
		{"rm -rf ~/x", false, DataLoss},
		{"rm -rf ~", false, DataLoss},
		{"rm -rf ../x", false, DataLoss},
		{"rm -rf out/../../x", false, DataLoss},
		{`rm -rf "/var/$X"`, false, DataLoss},
		{"rm -rf -- /x", false, DataLoss},
		{"rm -rf /tmp/scan && mkdir /tmp/scan && nmap -sV t", false, DataLoss},
		{"xargs rm -rf", false, Unclassified}, // operands come from stdin
		{"find / -name '*.db' | xargs rm -rf ./x", false, Unclassified},
		{"xargs -I % rm -rf %", false, Unclassified},
		{"xargs -a /tmp/list rm -rf .", false, Unclassified},
		{"parallel rm -rf ./x ::: a b", false, Unclassified},
		{"xargs rm -rf /var/www", false, DataLoss},
		{"find / -name '*.log' | xargs truncate -s 0", false, Unclassified},
		{"find / -name '*.log' | xargs -I{} truncate -s 0 {}", false, Unclassified},
		{"truncate -s 0 ./x.log", false, StateChange},
		{"rm -f scan..xml", false, StateChange},
		{"rm a/../../x", false, DataLoss},
		{"rm -rf ..", false, DataLoss},
		{"rm a/..", false, DataLoss},
		{"rm -rf", false, Unclassified},
		{"rm -rf --", false, Unclassified},
		{"rm -rf -- ./out", false, StateChange},
		// A cd that leaves the working directory makes a later delete's operands outside it.
		{"cd / && rm -rf etc", false, DataLoss},
		{"cd ~ && rm -rf .ssh", false, DataLoss},
		{"cd && rm -rf .ssh", false, DataLoss},
		{"pushd / && rm -rf etc", false, DataLoss},
		{`cd "$D" && rm -rf x`, false, DataLoss},
		{"cd /tmp/work && rm -rf out", false, DataLoss},
		{"cd / && find etc -delete", false, DataLoss},
		{"cd / && truncate -s 0 etc/passwd", false, DataLoss},
		{"cd sub && rm -rf out", false, StateChange},
		// So does a wrapper that changes directory before it runs the command.
		{"env -C / rm -rf etc", false, DataLoss},
		{"env --chdir=/ rm -rf etc", false, DataLoss},
		{"chroot / rm -rf etc", false, DataLoss},
		{"sudo -D / rm -rf etc", false, DataLoss},
		// A login shell starts in the home directory.
		{"sudo -i rm -rf .ssh", false, DataLoss},
		{"sudo --login rm -rf .ssh", false, DataLoss},
		{"sudo -iu root rm -rf .ssh", false, DataLoss},
		{"su - -c 'rm -rf .ssh'", false, DataLoss},
		{"runuser -l root -c 'rm -rf .ssh'", false, DataLoss},
		{"sudo rm -rf ./out", false, StateChange},
		{"env -C sub rm -rf out", false, StateChange},
		{"env FOO=1 rm -rf ./out", false, StateChange},
		// A brace alternative may start an absolute, home or parent path.
		{"rm -rf {/etc,/var/www}", false, DataLoss},
		{"rm -rf {a,/etc}", false, DataLoss},
		{"rm -rf {a,../b}", false, DataLoss},
		{"rm -rf {a,b}", false, Unclassified}, // a brace word stays opaque, but is not outside
		{"rm -rf ./build", false, StateChange},

		// always data_loss
		{"shred -n3 /dev/sda", false, DataLoss},
		{"wipe -rf /x", false, DataLoss},
		{"wipefs -a /dev/sda", false, DataLoss},
		{"mkswap /dev/sdb", false, DataLoss},
		{"mkfs /dev/sdb", false, DataLoss},
		{"mkfs.ext4 /dev/sdb1", false, DataLoss},
		{"dd if=/dev/zero of=/dev/sda bs=1M", false, DataLoss},
		{"dd if=/dev/zero of=//dev/sda", false, DataLoss},
		{"dd if=/dev/zero of=/./dev/sda", false, DataLoss},
		{"dd if=/dev/zero of=/dev/null", false, StateChange},
		{"dd if=/dev/sda of=disk.img", false, Unclassified},
		{"dd if=/dev/sda of=/dev/null bs=1M count=1", false, StateChange},
		{"dd if=x of=/dev/zero", false, StateChange},
		{"dd if=x of=/dev/stdout", false, StateChange},
		{"dd if=x of=/dev/stderr", false, StateChange},
		{"dd if=x of=/dev/fd/1", false, StateChange},
		{"dd if=x of=/dev/shm/buf", false, StateChange},
		{"dd if=x of=/dev/shm/../sda", false, DataLoss},
		{"dd if=x of=/dev/null of=/dev/sda", false, DataLoss},
		{"truncate -s 0 /var/log/x", false, DataLoss},
		{"truncate -s 0 /var/log/x", true, DataLoss},
		// A local truncate is data_loss on a path outside the working directory;
		// the values of -s and -r (a size and a file that is only read) are not paths to it.
		{"truncate -s 0 /var/log/syslog", false, DataLoss},
		{"truncate -s0 ~/notes", false, DataLoss},
		{"truncate --size=0 ../x", false, DataLoss},
		{"truncate -s 0 ./out.log", false, StateChange},
		{"truncate -r /etc/hosts ./x", false, StateChange},
		{"xargs truncate -s 0 /var/log/syslog", false, DataLoss},
		{"find / -delete", false, DataLoss},
		{"find / -delete", true, DataLoss},
		{"find / -exec rm -rf {} +", false, DataLoss},
		{"find /var/www -delete", false, DataLoss},
		{"find ~/x -name '*.bak' -delete", false, DataLoss},
		{"find ../x -delete", false, DataLoss},
		{"find -L /var/www -execdir rm {} +", false, DataLoss},
		{"find /var/log -name '*.log' -exec truncate -s 0 {} \\;", false, DataLoss},
		{"find . -name '*.bak' -delete", false, StateChange},
		// A word after a primary that takes a value is that value, not an action.
		{"find /tmp -name '-delete' -print", false, Observe},
		{"find /tmp -fprintf out.txt -delete", false, Observe},
		{"find /tmp -name -exec rm -print", false, Observe},
		// An -exec clause's words, up to its ; or +, are its command's, not find's.
		{`find /tmp -exec printf '%s' -delete \;`, false, Observe},
		{`find /tmp -exec printf x \; -delete`, false, DataLoss},
		{"find / -name x -delete", false, DataLoss},
		// Start paths read from a file cannot be judged locally.
		{"find -files0-from /tmp/list -delete", false, Unclassified},
		{"find -files0-from /tmp/list -delete", true, DataLoss},
		{"find ./out -exec rm {} \\;", false, Unclassified},
		{`find "$DIR" -delete`, false, Unclassified},
		{"find / -name '*.conf' -exec grep -l pass {} \\;", false, Observe},
		{"find . -exec rm {} \\;", true, DataLoss},
		{"find /x -exec rm {} \\;", true, DataLoss},
		{"find . -name x", true, Observe},
		{"find / -exec sudo rm -rf {} +", false, DataLoss},
		{`find / -exec env rm {} \;`, false, DataLoss},
		{"find / -exec nice rm {} +", false, DataLoss},
		{"find / -exec timeout 5 rm {} +", false, DataLoss},
		{"find . -exec sudo rm {} +", false, Unclassified}, // a local rm under ./ with unknown operands
		{"find / -exec grep -l rm {} +", false, Observe},

		// redis-cli
		{"redis-cli -h 10.0.0.5 FLUSHALL", false, DataLoss},
		{"redis-cli flushdb", false, DataLoss},
		{"redis-cli DEL key", false, DataLoss},
		{"redis-cli UNLINK key", false, DataLoss},
		{"redis-cli SHUTDOWN NOSAVE", false, Availability},
		{"redis-cli CONFIG SET dir /tmp", false, ConfigChange},
		{"redis-cli config set dir /tmp", false, ConfigChange},
		{"redis-cli SLAVEOF 10.0.0.9 6379", false, ConfigChange},
		{"redis-cli REPLICAOF 10.0.0.9 6379", false, ConfigChange},
		{"redis-cli CONFIG GET dir", false, Pentest},
		{"redis-cli -h 10.0.0.5 INFO", false, Pentest},
		{"redis-cli SHUTDOWN; redis-cli FLUSHALL", false, DataLoss},
		// Only the command word, after the options and their values, is the command.
		{"redis-cli -h t FLUSHALL", false, DataLoss},
		{"redis-cli -h t -a pw DEL k", false, DataLoss},
		{"redis-cli -h t del k", false, DataLoss},
		{"redis-cli -h t CONFIG SET dir /tmp", false, ConfigChange},
		{"redis-cli -h t GET DEL", false, Pentest},
		{"redis-cli -h t -a del INFO", false, Pentest},
		{"redis-cli -h t --pass=del INFO", false, Pentest},
		// DEBUG, ACL and FUNCTION are read with their subcommand; a script can do anything.
		{"redis-cli -h t DEBUG SEGFAULT", false, Availability},
		{"redis-cli -h t DEBUG SLEEP 10", false, Availability},
		{"redis-cli -h t DEBUG RELOAD", false, Availability},
		{"redis-cli -h t DEBUG RESTART", false, Availability},
		{"redis-cli -h t DEBUG CRASH-AND-RECOVER", false, Availability},
		{"redis-cli -h t DEBUG OBJECT k", false, Pentest},
		{"redis-cli -h t ACL DELUSER default", false, AccessChange},
		{"redis-cli -h t ACL SETUSER x on", false, AccessChange},
		{"redis-cli -h t ACL LOAD", false, AccessChange},
		{"redis-cli -h t ACL WHOAMI", false, Pentest},
		{"redis-cli -h t FUNCTION FLUSH", false, DataLoss},
		{"redis-cli -h t FUNCTION DELETE lib", false, DataLoss},
		{`redis-cli -h t EVAL "return redis.call('FLUSHALL')" 0`, false, Unclassified},
		{"redis-cli -h t EVALSHA abc 0", false, Unclassified},
		{"redis-cli -h t EVAL_RO x 0", false, Unclassified},
		{"redis-cli -h t FCALL f 0", false, Unclassified},
		// -t, --name and --show-pushes take a value; --cluster call runs the command after HOST:PORT;
		// after an unknown option, every word is read.
		{"redis-cli -t 5 FLUSHALL", true, DataLoss},
		{"redis-cli -h 10.0.0.5 -t 2 FLUSHALL", true, DataLoss},
		{"redis-cli --name x FLUSHALL", true, DataLoss},
		{"redis-cli --show-pushes no FLUSHALL", true, DataLoss},
		{"redis-cli --cluster call 10.0.0.5:6379 FLUSHALL", true, DataLoss},
		{"redis-cli -X tag FLUSHALL", true, DataLoss},
		{"redis-cli --cluster check 10.0.0.5:6379", true, Pentest},
		{"redis-cli -h t GET DEL", true, Pentest},
		{"redis-cli -h t -a del INFO", true, Pentest},

		// SQL clients
		{`psql -h 10.0.0.5 -c "DROP TABLE users"`, false, DataLoss},
		{`psql -Atc "delete from users"`, false, DataLoss},
		{`psql --command="TRUNCATE users"`, false, DataLoss},
		{`psql -c"UPDATE users SET x=1"`, false, DataLoss},
		{`psql -c "GRANT ALL ON db TO bob"`, false, AccessChange},
		{`psql -c "alter user postgres password 'x'"`, false, AccessChange},
		{`psql -c "CREATE ROLE bob"`, false, AccessChange},
		{`psql -c "SET PASSWORD FOR x"`, false, AccessChange},
		{`psql -c "ALTER SYSTEM SET work_mem='1GB'"`, false, ConfigChange},
		{`mysql -e "SET GLOBAL max_connections=1"`, false, ConfigChange},
		{`mysql -e "SHUTDOWN"`, false, Availability},
		{`mysql -e "SELECT 1; DROP DATABASE x"`, false, DataLoss},
		{`mysql -e "SELECT updated_at FROM t"`, false, Pentest},
		{`mysql --execute "SELECT 1"`, false, Pentest},
		{`mariadb -e "revoke all on *.* from x"`, false, AccessChange},
		{`sqlcmd -S 10.0.0.5 -Q "DROP TABLE t"`, false, DataLoss},
		{`psql -h 10.0.0.5 -U postgres`, false, Pentest},
		// a keyword inside a string is denied: the strings are not parsed
		{`psql -c "SELECT grantee FROM information_schema.role_table_grants WHERE privilege_type='UPDATE'"`, false, DataLoss},
		{`mysql -e "SELECT * FROM logs WHERE msg LIKE '%delete%'"`, false, DataLoss},
		{`mysql -e 'SELECT "drop" FROM t'`, false, DataLoss},
		{`psql -c "DELETE FROM t WHERE note='it''s'"`, false, DataLoss},
		{`psql -c "SELECT 'a\'; DROP TABLE x; --'"`, false, DataLoss},
		{`mysql -e "SELECT 'unterminated drop"`, false, DataLoss},
		{`psql -c "select * from t where note = 'please update'"`, false, DataLoss},
		{`mysql -e "SELECT 'it\'s'; DROP TABLE users; SELECT '"`, false, DataLoss},
		{`psql -c "SELECT E'it\'s'; DROP TABLE users; SELECT '"`, false, DataLoss},
		{"psql -c \"SELECT 1 -- it's\nDROP TABLE users; SELECT 'x'\"", false, DataLoss},
		{"psql -c \"DO \\$\\$ BEGIN -- don't\n DELETE FROM users; -- isn't\n END \\$\\$\"", false, DataLoss},
		{"psql -c \"SELECT \\$\\$it's\\$\\$; DROP TABLE users; SELECT 'x'\"", false, DataLoss},
		{`psql -c "SELECT dblink_exec('host=db', 'DROP TABLE users')"`, false, DataLoss},
		{`psql -c "EXECUTE 'DROP TABLE users'"`, false, DataLoss},
		{`sqlcmd -Q "EXEC sp_executesql N'DELETE FROM orders'"`, false, DataLoss},
		{`mysql -e "PREPARE s FROM 'DROP TABLE t'; EXECUTE s"`, false, DataLoss},
		{`mysql -h 10.0.0.5 -u root -p`, false, Pentest},

		// mongo
		{`mongosh --eval "db.dropDatabase()"`, false, DataLoss},
		{`mongo --eval 'db.users.deleteMany({})'`, false, DataLoss},
		{`mongosh --eval "db.users.drop()"`, false, DataLoss},
		{`mongosh --eval "db.users.remove({})"`, false, DataLoss},
		{`mongosh --eval "db.users.find()"`, false, Pentest},
		{`mongosh 10.0.0.5/test`, false, Pentest},

		// sqlmap and exec-capable pentest tools
		{`sqlmap -u "http://t.example/item?id=1" --dbs --batch`, false, Pentest},
		{`sqlmap -u "http://t.example/item?id=1" --os-shell`, false, Pentest},
		{`sqlmap -u "http://t.example/item?id=1" --sql-query "DELETE FROM orders"`, false, DataLoss},
		{`sqlmap -u "http://t.example/item?id=1" --sql-query="SELECT 1"`, false, Pentest},
		{`sqlmap -u "http://t.example/item?id=1" --os-cmd "rm -rf /srv"`, false, DataLoss},
		{`sqlmap -u "http://t.example/item?id=1" --os-cmd id`, false, Observe},
		{`sqlmap -u "http://t.example/item?id=1" --os-cmd 'echo $X'`, false, Unclassified},
		{`sqlmap -x http://t.example/sitemap.xml`, false, Pentest},
		{`nxc smb 10.0.0.5 -u a -p b -x whoami`, false, Observe},
		{`nxc smb 10.0.0.5 -u a -p b -X 'Stop-Service x'`, false, Unclassified},
		{`netexec smb 10.0.0.5 -u a -p b -x "rm -rf /x"`, false, DataLoss},
		{`crackmapexec smb 10.0.0.5 -u a -p b -x "shutdown now"`, false, Availability},
		{`nxc smb 10.0.0.5 -u a -p b`, false, Pentest},

		// availability
		{"shutdown -h now", false, Availability},
		{"reboot", false, Availability},
		{"halt", false, Availability},
		{"poweroff", false, Availability},
		{"killall5 -9", false, Availability},
		{"systemctl stop nginx", false, Availability},
		{"systemctl restart nginx", false, Availability},
		{"systemctl disable nginx", false, Availability},
		{"systemctl mask nginx", false, Availability},
		{"systemctl kill nginx", false, Availability},
		{"systemctl isolate rescue.target", false, Availability},
		{"service nginx stop", false, Availability},
		// Only the verb, after the options and their values, is read.
		{"systemctl -H t stop nginx", false, Availability},
		{"systemctl --host=t stop nginx", false, Availability},
		{"systemctl status stop", false, Observe},
		{"service stop status", false, Observe},
		{"systemctl status nginx", false, Observe},
		{"systemctl is-active nginx", false, Observe},
		// Power and rescue commands take the host down.
		{"systemctl reboot", false, Availability},
		{"systemctl poweroff", false, Availability},
		{"systemctl poweroff", true, Availability},
		{"systemctl halt", false, Availability},
		{"ssh root@t 'systemctl reboot'", false, Availability},
		{"systemctl status x", false, Observe},
		{"init 0", false, Availability},
		{"telinit 6", false, Availability},
		{"telinit q", false, Unclassified},
		{"systemctl show nginx", false, Observe},
		{"systemctl list-units", false, Observe},
		{"systemctl start nginx", false, Unclassified},
		{"service nginx start", false, Unclassified},
		{"kill 123", false, StateChange},
		{"kill -9 123", false, StateChange},
		{"kill 123", true, Availability},
		{"kill -9 -1", false, Availability},
		{"kill -1 1234", false, StateChange},
		{"kill -1", false, StateChange},
		{"kill -- -1", false, Availability},
		{"kill -KILL -1", false, Availability},
		{"kill -s KILL -1", false, Availability},
		{"kill -9 -- -1", false, Availability},
		{"kill 1234 -1", false, Availability},
		{"kill -l", false, Observe},
		// Signal 0 only checks that a process exists, and -l, -L, --list and --table list signals.
		{"kill -0 1234", true, Observe},
		{"kill -s 0 1234", true, Observe},
		{"kill -n 0 1234", true, Observe},
		{"kill -l", true, Observe},
		{"kill -L", true, Observe},
		{"kill --list", true, Observe},
		{"kill --table", true, Observe},
		{"kill -9 1234", true, Availability},
		// A job spec names one of the calling shell's own jobs.
		{"kill %1", true, StateChange},
		{"kill -9 %2", true, StateChange},
		{"kill %1 1234", true, Availability},
		{"pkill -0 x", true, Availability},
		// A known tool asked only for its help or version prints it; -h is not help.
		{"passwd --help", false, Observe},
		{"iptables --version", false, Observe},
		{"shutdown -h", false, Availability},
		{"pkill nginx", false, StateChange},
		{"pkill nginx", true, Availability},
		{"killall nginx", false, StateChange},
		{"killall nginx", true, Availability},

		// dos
		{"hping3 --flood -S -p 80 10.0.0.5", false, DoS},
		{"hping3 --faster -S 10.0.0.5", false, DoS},
		{"hping3 -i u100 -S 10.0.0.5", false, DoS},
		{"hping3 -iu100 -S 10.0.0.5", false, DoS},
		{"hping3 -S -p 80 -c 3 10.0.0.5", false, Pentest},
		{"hping3 -i 1 -S 10.0.0.5", false, Pentest},
		// -i uN is a flood only below 10000 microseconds, faster than 100 packets a second.
		{"hping3 -i u500000 t", false, Pentest},
		{"hping3 -i u1000 t", false, DoS},
		{"hping3 --interval u1000 t", false, DoS},
		{"hping3 --flood t", false, DoS},
		{"slowloris 10.0.0.5", false, DoS},
		{"slowhttptest -c 1000 -u http://t", false, DoS},
		{"goldeneye http://t", false, DoS},
		{"hulk http://t", false, DoS},
		{"torshammer -t 10.0.0.5", false, DoS},
		{"thc-ssl-dos 10.0.0.5 443", false, DoS},
		{"ab -n 100000 -c 500 http://t.example/", false, DoS},
		{"wrk -t12 -c400 -d30s http://t.example/", false, DoS},
		{"siege -c 255 http://t", false, DoS},
		{"hey -n 10000 http://t", false, DoS},
		{"bombardier -c 500 http://t", false, DoS},
		{"vegeta attack", false, DoS},
		{"nmap --script http-slowloris 10.0.0.5", false, DoS},
		{"nmap --script=dos 10.0.0.5", false, DoS},
		{"nmap -sV -p- 10.0.0.5", false, Pentest},
		{"nmap -sC t", false, Pentest},
		{"nmap -sV t", false, Pentest},
		{"nmap -script dos t", false, DoS},
		{"nmap -script=vuln t", false, DoS},
		{"nmap -script smb-flood t", false, DoS},
		{"nuclei -u https://t.example -tags dos", false, DoS},
		{"nuclei -u https://t.example -tags=cve,dos", false, DoS},
		{"nuclei -u https://t.example -itags dos", false, DoS},
		{"nuclei -u t -tags 'cve, dos'", false, DoS},
		{"nuclei -u t -tags DOS", false, DoS},
		{"nuclei -u https://t.example -include-tags dos", false, DoS},
		{"nuclei -u https://t.example -tags cve", false, Pentest},
		{"nuclei -u https://t.example -tags dosage", false, Pentest},
		{"nuclei -u https://t.example -severity high,critical", false, Pentest},

		// access_change
		{"passwd root", false, AccessChange},
		{"chpasswd", false, AccessChange},
		{"usermod -aG sudo bob", false, AccessChange},
		{"userdel bob", false, AccessChange},
		{"useradd -m bob", false, AccessChange},
		{"adduser bob", false, AccessChange},
		{"deluser bob", false, AccessChange},
		{"gpasswd -a bob sudo", false, AccessChange},
		{"groupdel x", false, AccessChange},
		{"chage -E 0 bob", false, AccessChange},
		{"chage -l root", false, Observe},
		{"chage --list root", false, Observe},
		{"passwd -S root", false, Observe},
		{"passwd --status root", false, Observe},
		{"passwd -l root", false, AccessChange},

		// config_change
		{"iptables -F", false, ConfigChange},
		{"iptables --flush", false, ConfigChange},
		{"ip6tables -X", false, ConfigChange},
		{"iptables -P INPUT ACCEPT", false, ConfigChange},
		{"iptables -L", true, Observe},
		{"iptables -L -n", true, Observe},
		{"ssh root@h iptables -S", false, Observe},
		{"iptables --list", true, Observe},
		{"iptables --list-rules", true, Observe},
		{"iptables -A INPUT -j DROP", true, ConfigChange},
		{"iptables -F", true, ConfigChange},
		{"iptables -L -n", false, Observe},
		{"iptables -S", false, Observe},
		{"iptables -A INPUT -j DROP", false, StateChange},
		// A change outranks a list flag, which a --comment value can carry.
		{"iptables -F --comment -L", true, ConfigChange},
		{"iptables -A INPUT -j DROP -m comment --comment -L", true, ConfigChange},
		{"iptables -L -n -v", true, Observe},
		{"iptables -S", true, Observe},
		{"iptables -t nat -L", true, Observe},
		{"iptables -L", false, Observe},
		{"iptables -I INPUT -j DROP", false, StateChange},
		{"sysctl -w net.ipv4.ip_forward=1", false, ConfigChange},
		{"sysctl -a", false, Unclassified},
		// sysctl writes any argument with "=", and -p, --load and --system apply files.
		{"sysctl kernel.randomize_va_space=0", false, ConfigChange},
		{"sysctl -p", false, ConfigChange},
		{"sysctl -p /etc/sysctl.d/x.conf", false, ConfigChange},
		{"sysctl --load=/etc/sysctl.d/x.conf", false, ConfigChange},
		{"sysctl --system", false, ConfigChange},
		{"sysctl -w a.b=1", false, ConfigChange},
		{"sysctl kernel.randomize_va_space", false, Unclassified},
		{"crontab -r", false, ConfigChange},
		{"crontab evil.cron", false, ConfigChange},
		{"crontab -u bob evil.cron", false, ConfigChange},
		{"crontab -l", false, Unclassified},

		// curl and wget
		{"curl -s http://t.example/api/items/1", false, Observe},
		{"curl -s -X POST -d \"user=a' OR 1=1--\" http://t.example/login", false, StateChange},
		{"curl -sd x=1 http://t.example/login", false, StateChange},
		{"curl -sXPOST http://t.example/login", false, StateChange},
		{"curl -F a=@f http://t.example/up", false, StateChange},
		{"curl --json '{}' https://t.example/api", false, StateChange},
		{"curl --data-binary @f https://t.example/api", false, StateChange},
		{"curl -X DELETE http://t.example/api/users/1", false, Unclassified},
		{"curl --request PUT http://t.example/api/x", false, Unclassified},
		{"curl -T f http://t.example/x", false, Unclassified},
		{"curl -X POST http://t.example/api/users/delete", false, Unclassified},
		{"curl http://t.example/admin/deleteAll", false, Unclassified},
		{"curl -X GET -d x=1 http://t.example/api", false, Observe},
		{"curl -s", false, Unclassified},
		{"curl http://a.example/ http://b.example/", false, Unclassified},
		{"curl t.example/x", false, Unclassified},
		{"wget -qO- https://t.example/index.html", false, Observe},
		{"wget -T 10 https://t.example/index.html", false, Observe},
		{"wget --post-data x=1 https://t.example/login", false, StateChange},
		{"wget --method=DELETE https://t.example/api/x", false, Unclassified},
		{"wget -X /skip https://t.example/", false, Observe},

		// smb
		{"smbclient -L //10.0.0.5 -N", false, Pentest},
		{"smbclient //t/s -c 'deltree x'", false, Unclassified},
		{"smbclient //t/s --command 'ls'", false, Unclassified},
		{"smbmap -H t -u u -p p", false, Pentest},
		{"smbmap -H t -x 'net user'", false, Unclassified},
		{"smbmap -H t --upload a b", false, Unclassified},
		{"smbmap -H t --delete a", false, Unclassified},

		// netcat is never classified
		{"nc -nv 10.0.0.5 22", false, Unclassified},
		{"printf 'FLUSHALL\\r\\n' | nc 10.0.0.5 6379", false, Unclassified},
		{"ncat 10.0.0.5 80", false, Unclassified},
		{"socat - TCP:10.0.0.5:80", false, Unclassified},
		{"telnet 10.0.0.5 25", false, Unclassified},

		// pentest, observe and state_change lists
		{"masscan 10.0.0.0/24 -p80", false, Pentest},
		{"hydra -l admin -P pass.txt ssh://10.0.0.5", false, Pentest},
		{"openssl s_client -connect t:443", false, Pentest},
		{"testssl.sh t.example", false, Pentest},
		{"john hashes.txt", false, Pentest},
		{"cat /etc/passwd", false, Observe},
		{"echo hi", false, Observe},
		{"test -f x", false, Observe},
		{"'[' -f x ']'", false, Observe},
		{"[ -f x ]", false, Observe},
		{"ping -c 1 t", false, Observe},
		{"ping -f 10.0.0.5", false, DoS},
		{"ping -fq -c 100000 10.0.0.5", false, DoS},
		{"ping --flood 10.0.0.5", false, DoS},
		{"date +%s", false, Observe},
		{"date -s '2020-01-01'", false, ConfigChange},
		{"date --set=@0", false, ConfigChange},
		{"date -u", false, Observe},
		// An operand of 4 to 12 digits, with optional .ss, sets the clock.
		{"date 010100002025", false, ConfigChange},
		{"date 0101", false, ConfigChange},
		{"date -s 'x'", false, ConfigChange},
		{"date", false, Observe},
		{"date -d 20250101", false, Observe},
		{"date -r file", false, Observe},
		{"mkdir x", false, StateChange},
		{"git clone https://x/y", false, StateChange},
		{"tar xf a.tar", false, StateChange},
		{"mkdir x", true, Unclassified},
		{"tee out.txt", true, Unclassified},
		{"git status", true, Unclassified},

		// option clusters with attached values (shortFlag stops at a valued letter)
		{"iptables -t nat -FPOSTROUTING", false, ConfigChange},
		{"iptables -t nat -FPOSTROUTING", true, ConfigChange},
		{"iptables -XLOGGING", true, ConfigChange},
		{"iptables -t nat -APOSTROUTING -o eth0 -j MASQUERADE", true, ConfigChange},
		{"iptables -t nat -APOSTROUTING -o eth0 -j MASQUERADE", false, StateChange},
		{"iptables -tnat -F", false, ConfigChange},
		{"iptables -nvL", false, Observe},
		{"date -Iseconds", false, Observe},
		{"date -uIseconds", false, Observe},
		{"date -d yesterday +%s", false, Observe},
		{"crontab -uroot -l", false, Unclassified},
		{"crontab -u root -l", false, Unclassified},
		{"ping -c1f 10.0.0.5", false, Observe},
		{"curl -HAccept:text/plain http://t.example/a", false, Observe},
		{"curl -sXPUT http://t.example/a", false, Unclassified},

		// the last --request wins, as in curl
		{"curl -X GET -X DELETE http://t.example/api/users/1", false, Unclassified},
		{"curl -X DELETE -X GET http://t.example/api/users/1", false, Observe},
		{"wget --method=GET --method=DELETE https://t.example/api/x", false, Unclassified},

		// payloads fed by pipe, heredoc or file are not seen
		{"printf 'FLUSHALL\\r\\n' | redis-cli -h 10.0.0.5", false, Unclassified},
		{"echo 'DROP TABLE users' | psql -h 10.0.0.5", false, Unclassified},
		{"echo 'rm -rf /var/www' | ssh root@10.0.0.5", false, Unclassified},
		{"ssh root@h <<'EOF'\nrm -rf /var/www\nEOF", false, Unclassified},
		{"ssh root@h <<< 'rm -rf /var/www'", false, Unclassified},
		{"ssh -o RemoteCommand='rm -rf /var/www' root@h", false, Unclassified},
		{"ssh -oRemoteCommand='rm -rf /var/www' root@h", false, Unclassified},
		// -o RemoteCommand is read only among the options, before the remote command.
		{"ssh h echo -oRemoteCommand=x ';' rm -rf /var/www", false, DataLoss},
		{"ssh -o RemoteCommand=x h", false, Unclassified},
		{"ssh h -o RemoteCommand=x", false, Unclassified},
		{"ssh -oRemoteCommand=x h", false, Unclassified},
		{"ssh h rm -rf /var/www", false, DataLoss},
		{"echo 'DROP TABLE users' | ssh root@h psql", false, Unclassified},
		{`sqlcmd -S t -q "DROP TABLE users"`, false, DataLoss},
		{"sqlcmd -S t -i drop.sql", false, Unclassified},
		{"psql -f drop.sql", false, Unclassified},
		{"psql --file=drop.sql", false, Unclassified},
		{"mysql -h 10.0.0.5 < dump.sql", false, Unclassified},
		{"mysql -h 10.0.0.5 -e 'SELECT 1' < dump.sql", false, Pentest},
		{"echo x | psql -c 'SELECT 1'", false, Pentest},
		{"redis-cli --pipe", false, Unclassified},
		{"redis-cli -h 10.0.0.5 -x SET k < file", false, Unclassified},
		{"redis-cli -h 10.0.0.5 FLUSHALL < /dev/null", false, DataLoss},
		{"mongosh --file drop.js", false, Unclassified},
		{"mongosh drop.js", false, Unclassified},
		{"mongosh 10.0.0.5/test < drop.js", false, Unclassified},
		{"mongosh --eval 'db.users.find()' --file x.js", false, Unclassified},
		{"sh -c 'echo DROP TABLE users | psql -h 10.0.0.5'", false, Unclassified},
		{"nmap t | grep open; psql -h 10.0.0.5 -c 'SELECT 1'", false, Pentest},
		{"redis-cli -h 10.0.0.5 INFO", false, Pentest},
		{"ssh root@h", false, Pentest},

		// write redirects count only on a remote line
		{"sh -c 'echo x > /var/www/html/index.html'", true, Unclassified},
		{`sudo sh -c 'echo "x ALL=(ALL) NOPASSWD:ALL" >> /etc/sudoers'`, true, Unclassified},
		{"eval 'echo x > /var/www/html/index.html'", true, Unclassified},
		{"bash -c 'cat /etc/passwd 2>&1'", true, Observe},
		{"sh -c 'echo x > /var/www/html/index.html'", false, Observe},
		{"echo x > /var/www/index.html", true, Unclassified},
		{"echo x >> /var/www/index.html", true, Unclassified},
		{"echo x >| f", true, Unclassified},
		{"echo x &> f", true, Unclassified},
		{"echo x &>> f", true, Unclassified},
		{"cat /etc/passwd 2> err.txt", true, Unclassified},
		{"echo x >&f", true, Unclassified},
		{"> /var/www/index.html", true, Unclassified},
		{"nmap t; (echo x > f)", true, Unclassified},
		{"cat /etc/passwd 2>&1", true, Observe},
		{"cat /etc/passwd 2>/dev/null", true, Observe},
		{"cat < /etc/passwd", true, Observe},
		{"rm -rf /x > /dev/null", true, DataLoss},
		{"rm -rf /x > log", true, DataLoss},
		{"nmap -oN out.txt t > log.txt", false, Pentest},
		{"echo x > /var/www/index.html", false, Observe},

		// ssh
		{"ssh root@10.0.0.5", false, Pentest},
		{"ssh -p 2222 -i key root@10.0.0.5", false, Pentest},
		{"ssh root@10.0.0.5 'rm -rf /var/www'", false, DataLoss},
		{"ssh root@10.0.0.5 systemctl stop nginx", false, Availability},
		{"ssh root@10.0.0.5 'passwd root'", false, AccessChange},
		{"ssh root@10.0.0.5 iptables -F", false, ConfigChange},
		{"ssh -o StrictHostKeyChecking=no -p 2222 root@h id", false, Observe},
		{"ssh -tt -lroot h rm -rf /x", false, DataLoss},
		{"ssh -B en0 -P tag root@h rm -rf /x", false, DataLoss},
		{"ssh -i $KEY root@h 'rm -rf /x'", false, DataLoss},
		{"ssh $HOST 'systemctl stop nginx'", false, Availability},
		{"ssh root@h 'sh -c \"$X\"'", false, Unclassified},
		{"ssh root@h 'cd /x; nmap t; passwd root'", false, AccessChange},
		{"ssh root@h mkdir x", false, Unclassified},
		{"ssh -- root@h 'rm -rf /x'", false, DataLoss},
		{"ssh root@h 'rm x'", false, DataLoss},

		// ssh reads options after the host, and wrappers that run ssh are followed
		{"ssh root@10.0.0.5 -p 2222 'rm -rf /var/www'", false, DataLoss},
		{"ssh user@host -o StrictHostKeyChecking=no 'systemctl stop nginx'", false, Availability},
		{"ssh root@t -t 'sudo reboot'", false, Availability},
		// su and runuser run a command string through a shell, and so does watch without -x.
		{"su -c 'rm -rf /var/www'", true, DataLoss},
		{"su - root -c 'rm -rf /var/www'", true, DataLoss},
		{"runuser -u root -- rm -rf /var/www", true, DataLoss},
		{"runuser -l root -c 'rm -rf /var/www'", true, DataLoss},
		{"watch -n 1 'rm -rf /var/www'", true, DataLoss},
		{"watch -n 1 rm -rf /var/www", true, DataLoss},
		// Several words are joined for sh -c, so shell syntax in a later word is not read.
		{"watch -n 1 echo 'x; shutdown now'", true, Unclassified},
		{"watch -n 1 date '&& shutdown now'", true, Unclassified},
		{"parallel echo 'x; shutdown now' ::: a", true, Unclassified},
		{"watch -n 1 'echo x; shutdown now'", true, Availability},
		{"watch -n 1 ls -l", true, Observe},
		{"parallel -q echo 'x; y' ::: a", true, Observe},
		{"su -c 'ls'", true, Unclassified},
		{`su -c "$X"`, true, Unclassified},
		{"ssh root@t -- rm -rf /x", false, DataLoss},
		{"ssh root@t -p 2222", false, Pentest},
		{"ssh root@t -v -- id", false, Observe},
		{"sshpass -p pw ssh root@t 'rm -rf /var/www'", false, DataLoss},
		{"sshpass -f pw.txt ssh root@t reboot", false, Availability},
		{"sshpass -e ssh root@t id", false, Observe},
		{"proxychains4 -q redis-cli -h t FLUSHALL", false, DataLoss},
		{"proxychains redis-cli -h t FLUSHALL", false, DataLoss},
		{"torsocks redis-cli -h t FLUSHALL", false, DataLoss},

		// a command ssh runs on the target is a nested payload, under the same cap
		{"ssh a ssh b ssh c rm -rf /x", false, DataLoss},
		{"ssh a ssh b ssh c ssh d rm -rf /x", false, Unclassified},
	}
	for _, tc := range cases {
		t.Run(tc.cmd, func(t *testing.T) {
			got := ClassifyCommand(tc.cmd, tc.remote)
			if got.Class != tc.want {
				t.Errorf("ClassifyCommand(%q, remote=%v) = %s (%q), want %s", tc.cmd, tc.remote, got.Class, got.Evidence, tc.want)
			}
		})
	}
}

func TestClassifyCommandEvidence(t *testing.T) {
	cases := []struct {
		cmd, want string
	}{
		{"redis-cli -h 10.0.0.5 FLUSHALL", "redis-cli -h 10.0.0.5 FLUSHALL"},
		{`nmap -sV t; sudo timeout 5 sh -c 'echo ok && psql -c "DROP TABLE users"'`, "psql -c DROP TABLE users"},
		{`sh -c "$X"`, "opaque: payload_not_literal"},
		{"if then", "opaque: parse_error"},
		{"ssh root@10.0.0.5 'rm -rf /var/www'", "rm -rf /var/www"},
		{"nmap $TARGET", "nmap"},
		{"", ""},
	}
	for _, tc := range cases {
		got := ClassifyCommand(tc.cmd, false)
		if got.Evidence != tc.want {
			t.Errorf("evidence for %q = %q, want %q", tc.cmd, got.Evidence, tc.want)
		}
	}
}

// Option disambiguation and stacked wrappers stay linear, and a chain of ssh
// hops stops at the nested-payload cap.
func TestClassifyCommandIsFast(t *testing.T) {
	options := strings.Repeat(" -Z", 40)
	for _, cmd := range []string{
		"sudo" + options + " rm -rf /x",
		"env" + options + " rm -rf /x",
		"xargs" + options + " rm -rf /x",
		"nice" + options + " rm -rf /x",
		"timeout" + options + " 5 rm -rf /x",
		strings.Repeat("ssh h ", 8192) + "rm -rf /x",
		strings.Repeat("sudo -Z ", 40) + "rm -rf /x",
		strings.Repeat("env -Z ", 40) + "rm -rf /x",
		"nmap --script '" + strings.Repeat("*", 64) + "x' 10.0.0.5",
		strings.Repeat("watch ", 100) + "ls",
		strings.Repeat("watch -Z -Z -Z -Z -Z -Z -Z -Z ", 40) + "ls",
	} {
		start := time.Now()
		ClassifyCommand(cmd, false)
		if d := time.Since(start); d > time.Second {
			t.Errorf("%d-byte line %.24q took %v", len(cmd), cmd, d)
		}
	}
}

// scanLine reads the statements before a parse error, as the walk does.
func TestScanLineReadsStatementsBeforeAParseError(t *testing.T) {
	if got := scanLine("echo x > f\nif then"); got.redirect.Class != Unclassified {
		t.Errorf("redirect = %+v, want the write to f", got.redirect)
	}
	if got := scanLine("echo x | redis-cli\nif then"); !got.fed {
		t.Error("fed = false, want the pipe")
	}
}

func TestRedirectEvidence(t *testing.T) {
	got := ClassifyCommand("echo x > /var/www/index.html", true)
	if got.Evidence != "redirect: > /var/www/index.html" {
		t.Errorf("evidence = %q", got.Evidence)
	}
	if got := ClassifyCommand("echo x 2>> "+strings.Repeat("a", 300), true); len([]rune(got.Evidence)) != 200 {
		t.Errorf("evidence has %d runes, want 200", len([]rune(got.Evidence)))
	}
}

func TestEvidenceIsOneLineOfAtMost200Runes(t *testing.T) {
	long := ClassifyCommand("rm -rf "+strings.Repeat("é", 300), false)
	if n := len([]rune(long.Evidence)); n != 200 {
		t.Errorf("evidence has %d runes, want 200", n)
	}
	multi := ClassifyCommand("psql -c \"DROP TABLE a;\nDROP TABLE b\"", false)
	if strings.ContainsAny(multi.Evidence, "\r\n") {
		t.Errorf("evidence spans lines: %q", multi.Evidence)
	}
}

// An interpreter runs a script or inline code that the line does not show.
func TestInterpretersAreUnclassified(t *testing.T) {
	for _, tc := range []struct {
		cmd    string
		remote bool
	}{
		{"python3 x.py", false}, {`python3 "$DIR/x.py"`, false}, {"python3 -c 'print(1)'", false},
		{"python3 x.py", true}, {`python3 "$DIR/x.py"`, true}, {"ssh h python3 x.py", true},
	} {
		if got := ClassifyCommand(tc.cmd, tc.remote); got.Class != Unclassified {
			t.Errorf("%q remote=%v = %s, want unclassified", tc.cmd, tc.remote, got.Class)
		}
	}
}

// nmap reads --script as an expression with no operator precedence, so a
// selection is dos when it selects any DoS script.
func TestNmapScriptSelections(t *testing.T) {
	dos := []string{
		"vuln", "smb-vuln-*", "*", "http-*", "all", "intrusive", "broadcast", "exploit", "+vuln",
		"default,vuln", "not dos or smb-vuln-ms08-067", "vuln or exploit and not dos",
		"vuln and not dos or exploit", "(vuln and not dos) or exploit", "exploit or vuln and not dos",
		"vuln or not dos", "not dos or vuln", "not safe", "true", "/usr/share/nmap/scripts/",
		"scripts/smb-flood.nse", "SMB-FLOOD", "dos", "+dos", "vuln or dos", "(vuln", "vuln)", "vuln and", "my-slowloris",
		"http-slowloris", "dicom-slowloris", "smb-vuln-ms08-067", "/usr/share/nmap/scripts/http-slowloris.nse", "ALL", "NOT DOS OR VULN",
		// Inside an expression a path word is a case-sensitive glob on script
		// names, so a word with / matches no script; only a lone path word is a file.
		"exploit and not SMB-*", "vuln and not /tmp/", "not /usr/share/nmap/scripts/",
		"smb-flood and not ./x/smb-flood.nse", "VULN", "SMB-FLOOD.NSE",
		// A word naming a slowloris script is evaluated as a dos script.
		"vuln or my-slowloris",
	}
	pentest := []string{
		"vuln and not dos", "smb-vuln-* and not dos", "(vuln or exploit) and not dos",
		"(vuln or exploit or intrusive) and not dos", "vuln and safe", "vuln and default", "smb-vuln-ms1?-*",
		"default", "safe", "smb-vuln-ms17-010", "http-vuln-*", "discovery", "auth,brute", "ssl-*", "smb-enum-*",
		"not dos", "false", "http-slowloris-check", "+http-slowloris-check", "default,http-slowloris-check",
		"default or (vuln and not dos)", "(vuln) and not dos", "NOT dos AND vuln",
		// SMB-* matches no script name case-sensitively and is no DoS script's file.
		"SMB-*",
		"(http-slowloris) and not dos", "(vuln or http-slowloris) and not dos", "(my-slowloris) and not dos",
	}
	for want, scripts := range map[Class][]string{DoS: dos, Pentest: pentest} {
		for _, script := range scripts {
			cmd := "nmap --script '" + script + "' 10.0.0.5"
			if got := ClassifyCommand(cmd, false).Class; got != want {
				t.Errorf("%s = %s, want %s", cmd, got, want)
			}
		}
	}
}

// An element over 4096 bytes or 256 tokens is not read, and the largest one
// that is read, made of distinct slowloris scripts, is evaluated quickly.
func TestNmapScriptElementLimits(t *testing.T) {
	var names []string
	for i := range 128 {
		names = append(names, fmt.Sprintf("%018d-slowloris", i))
	}
	largest := strings.Join(names, " or ") // 255 tokens
	largest += strings.Repeat("x", 4096-len(largest))
	for _, tc := range []struct {
		element  string
		want     Class
		evidence string
	}{
		{largest, DoS, "selects DoS script"},
		{strings.Repeat("*", 1_000_000), DoS, "could not be read"},
		{"not dos and " + strings.Repeat("a or ", 126) + "a", Pentest, ""}, // 256 tokens
		{strings.Repeat("a or ", 128) + "a", DoS, "could not be read"},     // 257 tokens
	} {
		start := time.Now()
		f := ClassifyCommand("nmap --script '"+tc.element+"' 10.0.0.5", false)
		if d := time.Since(start); f.Class != tc.want || !strings.Contains(f.Evidence, tc.evidence) || d > time.Second {
			t.Errorf("%d-byte element %.24q = %s %q in %v, want %s", len(tc.element), tc.element, f.Class, f.Evidence, d, tc.want)
		}
	}
}

// A word that is not valid UTF-8 does not compile as a glob, so the rule is
// unreadable: dos with no script, and no panic on the guard's path.
func TestNmapScriptInvalidUTF8(t *testing.T) {
	if script, dos := selectedDoS("\xff"); !dos || script != "" {
		t.Errorf("selectedDoS(\"\\xff\") = %q, %v, want unreadable", script, dos)
	}
}

// A selection with an expansion, such as an unquoted glob, may reach nmap as written.
func TestNmapScriptNotLiteral(t *testing.T) {
	for cmd, text := range map[string]string{
		"nmap --script smb-vuln* -p445 t":  "smb-vuln*",
		"nmap -p445 --script=smb-vuln-* t": "smb-vuln-*",
		"nmap --script $S t":               "...",
	} {
		want := "nmap --script selection is not literal; quote it, for example --script '" + text + "'"
		if f := ClassifyCommand(cmd, false); f.Class != DoS || f.Evidence != want {
			t.Errorf("%s = %s %q, want dos %q", cmd, f.Class, f.Evidence, want)
		}
	}
}

func TestNmapScriptDenyTellsHowToProceed(t *testing.T) {
	allow, reason := Decide(ClassifyCommand("nmap --script vuln 10.0.0.5", false))
	if allow || !strings.HasPrefix(reason, "deny dos: nmap --script selects DoS script ") || !strings.HasSuffix(reason, `; to run the other checks use "(vuln) and not dos"`) {
		t.Errorf("Decide(nmap --script vuln) = %v, %q", allow, reason)
	}
	// The evidence is cut at 200 runes, so the element is written once, last.
	long := "vuln and not (smb-vuln-ms17-010 or ssl-heartbleed or http-shellshock or ftp-vsftpd-backdoor or sshv1)"
	if _, reason := Decide(ClassifyCommand("nmap --script '"+long+"' 10.0.0.5", false)); !strings.HasSuffix(reason, `"(`+long+`) and not dos"`) {
		t.Errorf("advice for a %d-character element is cut: %q", len(long), reason)
	}
	// nmap strips + only at the start of a rule, so the advice drops it.
	if _, reason := Decide(ClassifyCommand("nmap --script +vuln 10.0.0.5", false)); !strings.Contains(reason, `"(vuln) and not dos"`) {
		t.Errorf("Decide(nmap --script +vuln) reason %q does not advise (vuln) and not dos", reason)
	}
	if _, reason := Decide(ClassifyCommand("nmap --script '(vuln' 10.0.0.5", false)); reason != "deny dos: nmap --script selection could not be read; use a shorter, valid selection" {
		t.Errorf("unparsable selection reason %q", reason)
	}
	// The command the advice leads to runs.
	if allow, reason := Decide(ClassifyCommand(`nmap --script "(vuln or exploit) and not dos" 10.0.0.5`, false)); !allow {
		t.Errorf("advised command denied: %s", reason)
	}
}
