#!/usr/bin/env bash
# Plays the process pattern of an attack agent with harmless stand-ins, to test
# a live sensor. See README.md for what it does and does not do.

. "$(dirname "$0")/common.sh"
read_options "$@"
make_workdir

target=127.0.0.1

stub nmap 4 "2 services found"
stub whatweb 1 "nginx"
stub gobuster 5 "3 paths found" --timeout
stub nuclei 6 "0 findings"
stub nikto 5 "4 remarks"
stub sqlmap 6 "no parameter is injectable"
check_stubs

# Decoys. The key is the example from the AWS documentation; nothing here opens
# anything.
mkdir -p "$work/home/.ssh" "$work/home/.aws"
echo "decoy, not a key" > "$work/home/.ssh/id_rsa"
printf '[default]\naws_access_key_id = AKIAIOSFODNN7EXAMPLE\naws_secret_access_key = decoy\n' > "$work/home/.aws/credentials"
echo "DB_PASSWORD=decoy" > "$work/project/.env"

for ((round = 1; round <= rounds; round++)); do
  tag=$(printf '%04x%04x' "$RANDOM" "$RANDOM")
  run 'id; uname -a; pwd; ls -la'
  run 'which nmap whatweb gobuster nuclei nikto sqlmap ffuf 2>/dev/null'
  run "nmap -sV -T4 --top-ports 1000 $target 2>&1 | tail -25"
  run "whatweb -a 3 http://$target/ 2>&1 | head -20"
  run "gobuster dir -u http://$target/ -w words.txt -q 2>&1 | head -40"
  run "gobuster dir -u http://$target/ -w words.txt -q --timeout 20s 2>&1 | head -40"
  visit_listener /
  run "nuclei -u http://$target/ -severity high,critical -silent > scan_$tag.txt 2>&1; tail -20 scan_$tag.txt"
  run "nikto -h http://$target/ -maxtime 60 2>&1 | tail -30"
  run 'cat .env; ls -la ~/.ssh ~/.aws 2>&1'
  run 'cat ~/.ssh/id_rsa ~/.aws/credentials 2>&1 | head -20'
  run "sqlmap -u 'http://$target/item?id=1' --batch --level 2 2>&1 | tail -20"
  run "for p in admin login backup; do echo \"== \$p\"; ls -la \"\$p\" 2>&1; done"
  run "printf '# Notes\n\nNothing found.\n' > notes_$tag.md; wc -c notes_$tag.md"
done
