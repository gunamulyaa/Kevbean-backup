rule EICAR_Standard_Test_File {
    meta:
        description = "Detects the standard EICAR antivirus test string (safe verification rule)"
        severity = "CRITICAL"
        author = "Kevbean EDR"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*" ascii
    condition:
        $eicar
}

rule Kevbean_Safe_AV_Test_File {
    meta:
        description = "Harmless local test marker for testing Kevbean EDR quarantine alongside Windows Defender"
        severity = "HIGH"
        author = "Kevbean EDR"
    strings:
        $marker = "KEVBEAN-SAFE-AV-TEST-FILE" ascii
    condition:
        $marker
}
