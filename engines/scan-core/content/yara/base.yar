// CYBERFORT base ruleset. Shipped only inside a signed `yara` package.

rule EICAR_Test_File
{
    meta:
        threat_name = "EICAR-Test-File"
        family = "EICAR"
        severity = "low"
        description = "Industry-standard anti-malware test string (harmless)"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar at 0 and filesize < 129
}

rule Ransom_Note_Generic
{
    meta:
        threat_name = "Ransom.Note.Generic"
        severity = "high"
        description = "Text combining file-encryption claims with payment instructions"
    strings:
        $a1 = "your files have been encrypted" nocase
        $a2 = "all your files are encrypted" nocase
        $b1 = "bitcoin" nocase
        $b2 = "monero" nocase
        $b3 = ".onion" nocase
        $c1 = "decrypt" nocase
    condition:
        filesize < 64KB and any of ($a*) and any of ($b*) and $c1
}
