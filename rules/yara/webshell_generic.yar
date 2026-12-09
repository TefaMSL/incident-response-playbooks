rule Generic_PHP_Webshell_Indicators
{
    meta:
        description = "Detects common PHP webshell execution primitives for Blue-Team DFIR triage"
        author = "TefaMSL"
        date = "2026-12-09"
        severity = "high"

    strings:
        $php = "<?php" nocase
        $eval_post = /eval\s*\(\s*\$_(POST|GET|REQUEST)/ nocase
        $b64_eval = /eval\s*\(\s*base64_decode\s*\(/ nocase
        $sys_req = /(system|shell_exec|passthru)\s*\(\s*\$_(POST|GET|REQUEST)/ nocase

    condition:
        $php and any of ($eval_post, $b64_eval, $sys_req)
}
