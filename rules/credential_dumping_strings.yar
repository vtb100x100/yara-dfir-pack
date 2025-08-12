rule CredentialDumping_Strings
{
    meta:
        author = "DFIR Team"
        description = "Detects common credential dumping strings (e.g., Mimikatz TTPs)"
        date = "2025-08-11"
    strings:
        $a1 = "sekurlsa::logonpasswords" ascii
        $a2 = "kerberos" ascii
        $a3 = "tscredentials" ascii
        $a4 = "dpapi" ascii
    condition:
        2 of ($a*)
}