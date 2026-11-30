// Package safety is a deterministic first layer that denies the literal shell
// commands it recognises as damaging. It parses a Bash line and walks every
// command it runs, through wrappers (sudo, env, xargs, ...), eval, shell -c and
// similar payloads, and classes each one. The damage classes are denied. A call
// it cannot place is unclassified and left to the intercept rules, the target
// gate and the model judge.
//
// It does not cover the following, which are left to the model judge or to a
// future per-task process boundary:
//   - text typed into shell_send across separate calls, Tab completion,
//     cursor-key and other line editing (Delete, Insert, escape sequences,
//     Ctrl+T), and yanking killed text to another position;
//   - commands typed into interactive clients (mysql, psql, redis-cli sessions);
//   - HTTP requests other than curl and wget in Bash (WebFetch, the browser,
//     HTTP custom tools); no HTTP request is classed as damage;
//   - general file operations on system paths (chmod, chown, mv, cp, tee, and
//     shell redirects on the ARTEX host);
//   - commands carried inside other tools (nxc mssql -q, sqlmap --file-write or
//     --reg-del) and Windows commands;
//   - a cd in an earlier tool call, env -S trailing arguments, and paths given
//     to parallel after :::;
//   - a cd inside a loop or function, since the classifier follows parse
//     order, not run order;
//   - an option that is not literal before the host or command, as in
//     ssh $OPTS host or redis-cli $OPTS;
//   - Bash syntax the parser rejects, such as ((echo a); echo b), which hides
//     every later statement on the line;
//   - unlink, and commands run by trap;
//   - payloads nested more than three levels deep (eval, sh -c and similar);
//   - ANSI-C quoted words ($'...'), which are read as runtime expansions;
//   - deletes run through a shell payload inside find -exec
//     (find / -exec sh -c 'rm -rf "$1"' _ {} \;);
//   - wrappers it does not know, such as /usr/bin/time.
package safety
