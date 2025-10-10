# High-Risk Ransomware Simulation - TEST FILE ONLY
# This file contains patterns that trigger ransomware detection
# FOR TESTING PURPOSES ONLY - NOT ACTUAL MALWARE

# Ransomware keywords simulation
Write-Host "Your files have been encrypted!"
Write-Host "To decrypt your files, you must pay the ransom"
Write-Host "Send 0.5 Bitcoin to: 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa"
Write-Host "Visit our .onion site for payment instructions"

# File encryption simulation patterns
$encryptedFiles = @("*.doc", "*.pdf", "*.jpg", "*.txt")
$ransomNote = "README_DECRYPT.txt"

# Crypto-related patterns
function Encrypt-Files {
    # CryptAcquireContext simulation
    # CryptGenKey simulation  
    # CryptEncrypt simulation
    Write-Host "Simulating file encryption process..."
}

# Network communication patterns
$torSite = "http://darkweb123.onion/payment"
$bitcoinAddress = "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"

# Registry modification for persistence
$regKey = "HKCU:\Software\Microsoft\Windows\CurrentVersion\Run"
# Set-ItemProperty simulation

# File system manipulation
$hiddenFolder = "$env:APPDATA\CryptoLocker"
# mkdir simulation

# Base64 encoded payload simulation
$payload = "VGhpcyBpcyBhIHNpbXVsYXRlZCByYW5zb213YXJlIHBheWxvYWQgZm9yIHRlc3RpbmcgcHVycG9zZXMgb25seQ=="

Write-Host "Ransomware simulation patterns loaded for testing"
Write-Host "Payment required: $bitcoinAddress"
Write-Host "Deadline: 72 hours or files will be permanently lost"