/*
 * Clader Sandbox Default YARA-X Ruleset
 * Curated detection signatures for RATs, InfoStealers, Loaders, Packers,
 * Rootkits/BYOVD, Obfuscated Scripts, Shellcode, and Ransomware indicators.
 */

rule Clader_Stealer_Browser_Credentials {
    meta:
        description = "Targets Chromium/Firefox credential stores and DPAPI decryption"
        category = "infostealer"
        severity = "critical"
        mitre = "T1555.003"
    strings:
        $s1 = "Login Data" ascii wide nocase
        $s2 = "Local State" ascii wide nocase
        $s3 = "CryptUnprotectData" ascii wide
        $s4 = "os_crypt" ascii wide
        $s5 = "encrypted_key" ascii wide
        $s6 = "logins.json" ascii wide nocase
        $s7 = "Web Data" ascii wide nocase
    condition:
        ($s3 and any of ($s1, $s2, $s6, $s7)) or ($s4 and $s5 and any of ($s1, $s2))
}

rule Clader_Stealer_Discord_And_Crypto_Wallets {
    meta:
        description = "Targets Discord tokens or cryptocurrency wallet vaults"
        category = "infostealer"
        severity = "critical"
        mitre = "T1528"
    strings:
        $d1 = "dQw4w9WgXcQ:" ascii wide
        $d2 = "discord\\Local Storage\\leveldb" ascii wide nocase
        $d3 = "discord.com/api/webhooks/" ascii wide nocase
        $w1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $w2 = "Exodus\\exodus.wallet" ascii wide nocase
        $w3 = "Electrum\\wallets" ascii wide nocase
        $w4 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide
        $t1 = "api.telegram.org/bot" ascii wide nocase
    condition:
        2 of them
}

rule Clader_RAT_Family_Indicators {
    meta:
        description = "Common AsyncRAT / DcRAT / Quasar / NjRAT / Sliver / CobaltStrike markers"
        category = "rat"
        severity = "critical"
        mitre = "T1219"
    strings:
        $r1 = "AsyncClient" ascii wide
        $r2 = "Quasar.Client" ascii wide
        $r3 = "DcRat" ascii wide nocase
        $r4 = "Pastebin" ascii wide nocase
        $r5 = "Stub.exe" ascii wide
        $r6 = "ReflectiveLoader" ascii
        $r7 = "beacon.dll" ascii wide nocase
        $r8 = "beacon.x64.dll" ascii wide nocase
        $r9 = "SetWindowsHookEx" ascii wide
        $r10 = "WH_KEYBOARD_LL" ascii wide
    condition:
        any of ($r1, $r2, $r3, $r6, $r7, $r8) or ($r9 and $r10 and any of ($r4, $r5))
}

rule Clader_Process_Injection_Primitives {
    meta:
        description = "API cluster associated with process hollowing or remote thread injection"
        category = "injection"
        severity = "high"
        mitre = "T1055"
    strings:
        $a1 = "NtUnmapViewOfSection" ascii wide
        $a2 = "VirtualAllocEx" ascii wide
        $a3 = "WriteProcessMemory" ascii wide
        $a4 = "NtWriteVirtualMemory" ascii wide
        $a5 = "CreateRemoteThread" ascii wide
        $a6 = "NtCreateThreadEx" ascii wide
        $a7 = "QueueUserAPC" ascii wide
        $a8 = "SetThreadContext" ascii wide
        $a9 = "ResumeThread" ascii wide
    condition:
        ($a1 and any of ($a3, $a4) and $a8 and $a9) or
        ($a2 and any of ($a3, $a4) and any of ($a5, $a6, $a7))
}

rule Clader_Rootkit_BYOVD_Attempt {
    meta:
        description = "Kernel driver loading, raw physical memory, or BYOVD escalation primitives"
        category = "rootkit"
        severity = "critical"
        mitre = "T1014"
    strings:
        $k1 = "NtLoadDriver" ascii wide
        $k2 = "SeLoadDriverPrivilege" ascii wide
        $k3 = "\\Device\\PhysicalMemory" ascii wide
        $k4 = "\\\\.\\RTCore64" ascii wide nocase
        $k5 = "\\\\.\\DBUtil_2_3" ascii wide nocase
        $k6 = "\\\\.\\ProcExp152" ascii wide nocase
        $k7 = "\\\\.\\GDRV" ascii wide nocase
        $k8 = "\\\\.\\PhysicalDrive0" ascii wide nocase
        $k9 = "ZwLoadDriver" ascii wide
    condition:
        any of ($k3, $k4, $k5, $k6, $k7) or ($k1 and $k2) or ($k8 and any of ($k1, $k9))
}

rule Clader_PowerShell_Obfuscation_And_AMSI_Bypass {
    meta:
        description = "Obfuscated PowerShell execution, AMSI patching, or Defender tampering"
        category = "powershell"
        severity = "high"
        mitre = "T1059.001"
    strings:
        $p1 = "-EncodedCommand" ascii wide nocase
        $p2 = "FromBase64String" ascii wide nocase
        $p3 = "Invoke-Expression" ascii wide nocase
        $p4 = "AmsiScanBuffer" ascii wide
        $p5 = "amsiInitFailed" ascii wide nocase
        $p6 = "Add-MpPreference" ascii wide nocase
        $p7 = "-ExclusionPath" ascii wide nocase
        $p8 = "DownloadString(" ascii wide nocase
        $p9 = "Net.WebClient" ascii wide nocase
        $p10 = "-WindowStyle Hidden" ascii wide nocase
    condition:
        ($p4 and $p5) or ($p6 and $p7) or ($p1 and any of ($p2, $p3, $p10)) or ($p2 and $p3 and any of ($p8, $p9))
}

rule Clader_Ransomware_ShadowCopy_Tampering {
    meta:
        description = "Volume shadow copy deletion or recovery disablement"
        category = "ransomware"
        severity = "critical"
        mitre = "T1490"
    strings:
        $v1 = "vssadmin" ascii wide nocase
        $v2 = "delete shadows" ascii wide nocase
        $v3 = "shadowcopy delete" ascii wide nocase
        $v4 = "bcdedit" ascii wide nocase
        $v5 = "recoveryenabled no" ascii wide nocase
        $v6 = "wbadmin delete catalog" ascii wide nocase
    condition:
        ($v1 and $v2) or $v3 or ($v4 and $v5) or $v6
}

rule Clader_Shellcode_Preamble_Patterns {
    meta:
        description = "Common x86/x64 position-independent shellcode PEB walking or egg hunters"
        category = "shellcode"
        severity = "high"
        mitre = "T1055.012"
    strings:
        // gs:[0x60] PEB walk (x64)
        $x64_peb1 = { 65 48 8B 04 25 60 00 00 00 }
        $x64_peb2 = { 65 48 8B 40 60 }
        // fs:[0x30] PEB walk (x86)
        $x86_peb1 = { 64 A1 30 00 00 00 }
        $x86_peb2 = { 64 8B 40 30 }
        // API hash ROR13 loop
        $ror13 = { C1 CF 0D 01 C7 }
        // Synthetic test marker for safe shellcode buffer verification
        $syn_sc = { FC 48 83 E4 F0 E8 C0 00 00 00 41 51 41 50 52 51 }
    condition:
        $syn_sc or ($ror13 and any of ($x64_peb1, $x64_peb2, $x86_peb1, $x86_peb2))
}

rule Clader_Packer_Indicators {
    meta:
        description = "Known executable packers and crypters"
        category = "packer"
        severity = "medium"
        mitre = "T1027.002"
    strings:
        $upx = "UPX!" ascii
        $vmp0 = ".vmp0" ascii
        $vmp1 = ".vmp1" ascii
        $themida = ".themida" ascii
        $aspack = ".aspack" ascii
        $confuser = "ConfuserEx" ascii wide
        $pyinst = "MEI\x0c\x0b\x0a\x0b\x0e" ascii
        $reactor = ".NET Reactor" ascii wide
    condition:
        any of them
}

rule Clader_Crypto_Clipper_Behavior {
    meta:
        description = "Clipboard polling combined with cryptocurrency wallet regex/replacement"
        category = "clipper"
        severity = "high"
        mitre = "T1115"
    strings:
        $c1 = "GetClipboardData" ascii wide
        $c2 = "SetClipboardData" ascii wide
        $c3 = "OpenClipboard" ascii wide
        $w1 = "bc1q" ascii wide
        $w2 = "^(bc1|[13])[a-zA-HJ-NP-Z0-9]" ascii wide
        $w3 = "^0x[a-fA-F0-9]{40}" ascii wide
    condition:
        ($c1 and $c2 and $c3) and any of ($w1, $w2, $w3)
}

rule Clader_Webshell_And_Dropper_Script {
    meta:
        description = "Suspicious script dropper patterns (certutil, mshta, bitsadmin, ActiveX)"
        category = "dropper"
        severity = "high"
        mitre = "T1105"
    strings:
        $s1 = "WScript.Shell" ascii wide nocase
        $s2 = "Scripting.FileSystemObject" ascii wide nocase
        $s3 = "ADODB.Stream" ascii wide nocase
        $s4 = "MSXML2.XMLHTTP" ascii wide nocase
        $s5 = "certutil -urlcache" ascii wide nocase
        $s6 = "bitsadmin /transfer" ascii wide nocase
        $s7 = "mshta http" ascii wide nocase
    condition:
        any of ($s5, $s6, $s7) or ($s1 and any of ($s3, $s4)) or ($s2 and $s3 and $s4)
}
