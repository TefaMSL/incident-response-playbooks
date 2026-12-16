rule Suspicious_Linux_Reverse_Shell_Script
{
    meta:
        description = "Detects common Linux reverse-shell script indicators for Blue-Team DFIR"
        author = "TefaMSL"
        date = "2026-12-16"
        mitre_attack = "T1059.004"
        severity = "high"

    strings:
        $dev_tcp = "/dev/tcp/" nocase
        $bash_i  = "bash -i" nocase
        $nc_e    = /\bnc(at)?\s+.*-e\s+\/bin\/(ba)?sh/ nocase
        $mkfifo  = /mkfifo\s+\/tmp\/\S+/ nocase
        $py_sock = "import socket,subprocess,os" nocase

    condition:
        ($dev_tcp and $bash_i) or any of ($nc_e, $mkfifo, $py_sock)
}
