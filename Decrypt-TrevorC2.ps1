<#
.SYNOPSIS
    A script to decrypt Base64-encoded strings from the TrevorC2 client.
    This is intended for educational and security analysis lab environments.

.PARAMETER EncryptedString
    The Base64-encoded payload (command) captured from the C2 traffic.

.EXAMPLE
    .\Decrypt-TrevorC2.ps1 -EncryptedString "BASE64_STRING_HERE"
#>
param (
    [Parameter(Mandatory=$true, HelpMessage="The Base64-encoded string to decrypt.")]
    [string]$EncryptedString
)

# --- Start of functions from TrevorC2 script ---

# THIS IS OUR ENCRYPTION KEY - THIS NEEDS TO BE THE SAME ON BOTH SERVER AND CLIENT
$CIPHER = "Tr3v0rC2R0x@nd1s@w350m3#TrevorForget"

function Create-AesManagedObject($key, $IV) {
    $aesManaged = New-Object "System.Security.Cryptography.AesManaged"
    $aesManaged.Mode = [System.Security.Cryptography.CipherMode]::CBC
    $aesManaged.Padding = [System.Security.Cryptography.PaddingMode]::PKCS7
    $aesManaged.BlockSize = 128
    $aesManaged.KeySize = 256
    if ($IV) {
        if ($IV.getType().Name -eq "String") {
            $aesManaged.IV = [System.Convert]::FromBase64String($IV)
        }
        else {
            $aesManaged.IV = $IV
        }
    }
    if ($key) {
        if ($key.getType().Name -eq "String") {
            $aesManaged.Key = [System.Convert]::FromBase64String($key)
        }
        else {
            $aesManaged.Key = $key
        }
    }
    return $aesManaged
}

function Create-AesKey() {
    # This function derives the 256-bit AES key by SHA256-hashing the $CIPHER string.
    $aesManaged = Create-AesManagedObject
    $hasher = New-Object System.Security.Cryptography.SHA256Managed
    $toHash = [System.Text.Encoding]::UTF8.GetBytes($CIPHER)
    $hashBytes = $hasher.ComputeHash($toHash)
    # The final key is the Base64 representation of the 32-byte hash
    $final = [System.Convert]::ToBase64String($hashBytes)
    return $final
}

function Decrypt-String($key, $encryptedStringWithIV) {
    try {
        # 1. Decode the entire Base64 payload
        $bytes = [System.Convert]::FromBase64String($encryptedStringWithIV)
        
        # 2. The first 16 bytes are the IV (Initialization Vector)
        $IV = $bytes[0..15]
        
        # 3. Create the AES object with the derived key and extracted IV
        $aesManaged = Create-AesManagedObject $key $IV
        $decryptor = $aesManaged.CreateDecryptor();
        
        # 4. Decrypt the remainder of the byte array (starting from byte 16)
        $unencryptedData = $decryptor.TransformFinalBlock($bytes, 16, $bytes.Length - 16);
        
        # 5. Convert the decrypted bytes back to a readable UTF-8 string
        return [System.Text.Encoding]::UTF8.GetString($unencryptedData).Trim([char]0)
    }
    catch {
        Write-Error "Decryption failed. Ensure the encrypted string is correct and was encrypted with the same CIPHER."
        Write-Error $_
        return $null
    }
}

# --- End of functions from TrevorC2 script ---

### SCRIPT BODY ###

Write-Host "Attempting to decrypt string..." -ForegroundColor Yellow

# 1. Derive the AES key from the hardcoded $CIPHER
$derivedKey = Create-AesKey

# 2. Decrypt the user-provided string
$decryptedCommand = Decrypt-String -key $derivedKey -encryptedStringWithIV $EncryptedString

# 3. Output the result
if ($decryptedCommand) {
    Write-Host "[+] Decryption Successful:" -ForegroundColor Green
    Write-Host "--------------------------------"
    Write-Host $decryptedCommand
    Write-Host "--------------------------------"
} else {
    Write-Host "[-] Decryption Failed." -ForegroundColor Red
}
