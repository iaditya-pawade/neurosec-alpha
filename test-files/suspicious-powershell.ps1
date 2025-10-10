# Suspicious PowerShell Script - TEST FILE ONLY
# This file contains patterns that may trigger malware detection systems
# FOR TESTING PURPOSES ONLY - NOT ACTUAL MALWARE

# Suspicious pattern 1: Base64 encoding (commonly used in malware obfuscation)
$encoded = "VGhpcyBpcyBqdXN0IGEgdGVzdCBzdHJpbmcgZm9yIGRlbW9uc3RyYXRpb24="

# Suspicious pattern 2: Download function (often used to download malicious payloads)
function Download-Content {
    param($url, $path)
    # Simulated download - NOT FUNCTIONAL
    Write-Host "Simulating download from $url to $path"
}

# Suspicious pattern 3: Registry modification attempt
$regPath = "HKCU:\Software\TestApp"
# Note: This is just a simulation, not actual registry modification

# Suspicious pattern 4: Process injection-like pattern
$processName = "notepad"
# Simulated process interaction

# Suspicious pattern 5: Network connection attempt
$remoteHost = "http://example.com/file.exe"

# Suspicious pattern 6: File system manipulation
$hiddenFile = "$env:TEMP\hidden_file.txt"

# Suspicious pattern 7: PowerShell execution policy bypass attempt
# Set-ExecutionPolicy Bypass -Scope Process -Force  # Commented out

# Detection triggers:
Write-Host "Testing suspicious PowerShell patterns..."
Write-Host "Base64String: $encoded"
Write-Host "Remote URL: $remoteHost"
Write-Host "Hidden path: $hiddenFile"

# This script is designed to trigger static analysis detection
# while being completely harmless for testing purposes