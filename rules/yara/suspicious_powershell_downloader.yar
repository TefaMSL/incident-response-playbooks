rule Suspicious_PowerShell_Download_Cradle
{
    meta:
        description = "Detects obfuscated PowerShell in-memory download cradles for Blue-Team DFIR"
        author = "TefaMSL"
        date = "2026-12-13"
        mitre_attack = "T1059.001"
        severity = "high"

    strings:
        $iex1 = "Invoke-Expression" nocase
        $iex2 = /\biex\s*\(/ nocase
        $wc   = "Net.WebClient" nocase
        $dl1  = "DownloadString" nocase
        $dl2  = "DownloadFile" nocase
        $enc  = "-EncodedCommand" nocase

    condition:
        (any of ($iex1, $iex2) and $wc and any of ($dl1, $dl2)) or ($enc and $wc)
}
