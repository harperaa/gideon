# Records the README demo. The Demo workflow (.github/workflows/demo.yml) runs
# it. To run it yourself, see docs/demo/README.md.
#
# It needs no language model, key or account. Never add one to this file.

Output docs/public/readme/demo.gif

Require docker
Require ssh
Require curl

Set Shell "bash"
Set Theme "Catppuccin Mocha"
Set Width 1200
Set Height 640
Set FontSize 16
Set Padding 20
Set Framerate 20
Set TypingSpeed 45ms
Set WaitTimeout 60s

# Two static decoys on loopback instead of the full bundle on all interfaces.
Env COMPOSE_FILE "docker-compose.yml:docs/demo/quickstart/compose.yml"

# Setup, not recorded: a neutral prompt, an ssh that ignores the personal
# configuration and known hosts, and a curl that ends its output with a newline.
Hide
Type `PS1='user@host gideon % '`
Enter
Type `ssh() { command ssh -F /dev/null -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR "$@"; }`
Enter
Type `curl() { command curl -w '\n' "$@"; }`
Enter
Sleep 500ms
Type "clear"
Enter
Wait+Line /gideon %\s*$/
Show
Sleep 500ms

# Scene 1: start.
Type "docker compose up -d"
Sleep 300ms
Enter
Wait+Screen /Container gideon\s+Started/
Wait+Line /gideon %\s*$/
Sleep 2s

# Scene 2: startup banner and logs.
Type "docker logs gideon"
Sleep 300ms
Enter
Wait+Screen /Deception, powered by AI/
Wait+Screen /Started 2 of 2 service/
Wait+Line /gideon %\s*$/
Sleep 4s

# Scene 3: SSH decoy.
Type "clear"
Enter
Sleep 300ms
Type "ssh root@localhost -p 2222"
Sleep 300ms
Enter
Wait+Line /password:\s*$/
Sleep 500ms
Type "123456"
Enter
Wait+Line /root@ubuntu:~\$\s*$/
Sleep 700ms

Type "whoami"
Sleep 200ms
Enter
Wait+Line /root@ubuntu:~\$\s*$/
Sleep 1s

Type "uname -a"
Sleep 200ms
Enter
Wait+Line /root@ubuntu:~\$\s*$/
Sleep 1500ms

Type "ls"
Sleep 200ms
Enter
Wait+Line /root@ubuntu:~\$\s*$/
Sleep 1500ms

Type "exit"
Sleep 200ms
Enter
Wait+Line /gideon %\s*$/
Sleep 800ms

# Scene 4: HTTP decoy.
Type "curl -i http://localhost:8080/"
Sleep 300ms
Enter
Wait+Screen /401 Unauthorized/
Wait+Line /gideon %\s*$/
Sleep 4s
