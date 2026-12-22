// Starter rules built into the analyzer. They look for generic indicators and
// say what a file resembles, not which family it belongs to. Add your own with
// `gideon analyze --rules <directory>`.

rule generic_coin_miner {
    meta:
        description = "Mining pool protocol or common miner options"
        severity = "high"
    strings:
        $pool_tcp = "stratum+tcp://" nocase
        $pool_ssl = "stratum+ssl://" nocase
        $option_donate = "--donate-level" nocase
        $option_algo = "--algo=" nocase
        $option_coin = "--coin=" nocase
        $rpc = "mining.subscribe"
        $algo = "randomx" nocase fullword
        $wallet = "\"wallet\"" nocase
    condition:
        any of ($pool_*) or $rpc or $option_donate or
        ($algo and ($wallet or $option_algo or $option_coin))
}

rule generic_flood_bot {
    meta:
        description = "Flood command names and embedded device scanning strings found in botnet clients"
        severity = "high"
    strings:
        $flood_udp = "udpflood" nocase
        $flood_syn = "synflood" nocase
        $flood_ack = "ackflood" nocase
        $flood_http = "httpflood" nocase
        $device_busybox = "/bin/busybox"
        $device_watchdog = "/dev/watchdog"
        $device_tcp = "/proc/net/tcp"
        $default_login = "xc3511"
    condition:
        any of ($flood_*) or
        ($device_busybox and ($device_watchdog or $default_login)) or
        ($device_watchdog and $device_tcp)
}

rule php_webshell_eval {
    meta:
        description = "PHP that executes request parameters or decoded content"
        severity = "high"
    strings:
        $php = "<?php" nocase
        $php_short = "<?="
        $run_request = /(eval|assert|system|exec|shell_exec|passthru|popen)\s{0,8}\(\s{0,8}@?\$_(GET|POST|REQUEST|COOKIE|SERVER)/
        $run_base64 = /(eval|assert)\s{0,8}\(\s{0,8}(base64_decode|gzinflate|gzuncompress|str_rot13)/
    condition:
        ($php or $php_short) and ($run_request or $run_base64)
}

rule jsp_webshell {
    meta:
        description = "JSP that runs commands from a request parameter"
        severity = "high"
    strings:
        $runtime = "Runtime.getRuntime().exec"
        $builder = "ProcessBuilder"
        $parameter = "request.getParameter"
    condition:
        $parameter and ($runtime or $builder)
}

rule shell_download_and_execute {
    meta:
        description = "Shell commands that download a file and run it"
        severity = "medium"
    strings:
        $get_wget = "wget" fullword
        $get_curl = "curl" fullword
        $get_tftp = "tftp" fullword
        $chmod_x = "chmod +x"
        $chmod_777 = "chmod 777"
        $pipe = /(wget|curl) [^\n|]{1,300}\|\s{0,4}(ba)?sh/
    condition:
        $pipe or (any of ($get_*) and any of ($chmod_*))
}

rule shell_persistence {
    meta:
        description = "Changes to cron, SSH keys or start-up files"
        severity = "medium"
    strings:
        $shebang = "#!/"
        $echo = "echo "
        $target_cron = "crontab -"
        $target_cron_dir = "/etc/cron."
        $target_keys = ".ssh/authorized_keys"
        $target_rc = "/etc/rc.local"
        $preload = "/etc/ld.so.preload"
    condition:
        $preload or (($shebang or $echo) and any of ($target_*))
}

rule reverse_shell {
    meta:
        description = "Common reverse shell one-liners"
        severity = "high"
    strings:
        $dev_tcp = "/dev/tcp/"
        $bash_i = "bash -i"
        $nc_e = /nc(at)? [^\n]{0,100}-e {0,4}\/bin\/(ba)?sh/
        $python_dup = "os.dup2("
        $python_socket = "socket.socket("
        $fifo = "mkfifo "
        $netcat = "nc "
    condition:
        ($dev_tcp and $bash_i) or $nc_e or ($python_dup and $python_socket) or ($fifo and $netcat)
}

rule upx_packed {
    meta:
        description = "Executable packed with UPX"
        severity = "low"
    strings:
        $magic = { 55 50 58 21 }
    condition:
        $magic and (uint32be(0) == 0x7F454C46 or uint16be(0) == 0x4D5A)
}
