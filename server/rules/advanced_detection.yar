rule OfficeVBAMacro {
    meta:
        description = "Detects VBA macros in Office documents"
        family = "Macro.VBA"
        severity = "medium"
        
    strings:
        $vba1 = "Sub " nocase
        $vba2 = "Function " nocase
        $vba3 = "Dim " nocase
        $vba4 = "Shell(" nocase
        $vba5 = "CreateObject(" nocase
        $vba6 = "WScript.Shell" nocase
        $vba7 = "Application.Run" nocase
        
    condition:
        3 of them
}

rule SuspiciousURLPatterns {
    meta:
        description = "Detects suspicious URL patterns often used by malware"
        family = "Trojan.Downloader"
        severity = "medium"
        
    strings:
        $url1 = /https?:\/\/[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}/ nocase
        $url2 = /https?:\/\/[a-z0-9]+\.tk\// nocase
        $url3 = /https?:\/\/[a-z0-9]+\.ml\// nocase
        $url4 = /https?:\/\/bit\.ly\// nocase
        $url5 = /https?:\/\/tinyurl\.com\// nocase
        
    condition:
        any of them
}

rule RansomwareKeywords {
    meta:
        description = "Detects common ransomware keywords"
        family = "Ransomware.Generic"
        severity = "high"
        
    strings:
        $ransom1 = "ransom" nocase
        $ransom2 = "decrypt" nocase
        $ransom3 = "bitcoin" nocase
        $ransom4 = "payment" nocase
        $ransom5 = "encrypted" nocase
        $ransom6 = "unlock" nocase
        $file_ext1 = ".encrypted"
        $file_ext2 = ".locked"
        
    condition:
        3 of ($ransom*) or any of ($file_ext*)
}