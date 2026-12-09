# Create a SELF-SIGNED code-signing certificate for LOCAL TESTING only.
# Real distribution needs an Authenticode cert from a trusted CA.
param(
  [string]$Subject  = "CN=pentoolkit Dev",
  [string]$OutPfx   = "$PSScriptRoot\dev-codesign.pfx",
  [string]$Password = "pentoolkit"
)
$ErrorActionPreference = "Stop"
$cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject $Subject `
  -CertStoreLocation Cert:\CurrentUser\My -KeyUsage DigitalSignature `
  -KeyExportPolicy Exportable -NotAfter (Get-Date).AddYears(3)
$sec = ConvertTo-SecureString -String $Password -Force -AsPlainText
Export-PfxCertificate -Cert $cert -FilePath $OutPfx -Password $sec | Out-Null
Write-Host "Created dev cert. Thumbprint: $($cert.Thumbprint)"
Write-Host "PFX: $OutPfx  (password: $Password)"
Write-Host "WARNING: self-signed - for testing the signing pipeline only."
