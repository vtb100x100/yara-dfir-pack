rule CobaltStrike_InMemory
{
    meta:
        author = "DFIR Team"
        description = "Detects in-memory Cobalt Strike-like artifacts"
        date = "2025-08-11"
    strings:
        $s1 = "ReflectiveLoader" wide ascii
        $s2 = "Artifact Kit" ascii
        $s3 = { 48 8D 0D ?? ?? ?? ?? E8 ?? ?? ?? ?? 48 8B D8 }
    condition:
        (uint16(0) == 0x5A4D and filesize < 2097152) and 2 of ($s*)
}