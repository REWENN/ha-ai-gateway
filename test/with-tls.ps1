param([switch]$WithSsh)
# PowerShell 7. Disposable, self-signed fixtures, never added to a trust store.
$ErrorActionPreference = 'Stop'
$dir = Join-Path ([System.IO.Path]::GetTempPath()) ('gateway-test-' + [guid]::NewGuid().ToString('N'))
[void][System.IO.Directory]::CreateDirectory($dir)
$oldTestSsh = $env:HAIG_TEST_SSH
$oldPath = $env:PATH
try {
  if ($WithSsh -and $IsWindows) {
    if (!$env:HAIG_TEST_SSH) {
      $env:HAIG_TEST_SSH = Join-Path (Split-Path (Split-Path (Get-Command git).Path)) 'usr/bin/ssh.exe'
    }
    $env:PATH = $oldPath + ';' + (Split-Path $env:HAIG_TEST_SSH)
  }
  foreach ($name in 'server','client','stranger') {
    $rsa = [System.Security.Cryptography.RSA]::Create(2048)
    $req = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
      "CN=$name", $rsa, [System.Security.Cryptography.HashAlgorithmName]::SHA256,
      [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
    if ($name -eq 'server') {
      $san = [System.Security.Cryptography.X509Certificates.SubjectAlternativeNameBuilder]::new()
      $san.AddIpAddress([System.Net.IPAddress]::Loopback)
      $req.CertificateExtensions.Add($san.Build())
    }
    $now = [DateTimeOffset]::UtcNow
    $crt = $req.CreateSelfSigned($now.AddMinutes(-2), $now.AddMinutes(10))
    [System.IO.File]::WriteAllText("$dir/$name.crt",$crt.ExportCertificatePem())
    [System.IO.File]::WriteAllText("$dir/$name-ca.crt",$crt.ExportCertificatePem())
    [System.IO.File]::WriteAllText("$dir/$name.key",$rsa.ExportPkcs8PrivateKeyPem())
    $crt.Dispose()
    $rsa.Dispose()
  }
  Copy-Item "$dir/stranger.crt" "$dir/mcp-client.crt"
  $env:HA_GATEWAY_TEST_DIR=$dir
  $suites = @("$PSScriptRoot/gateway.test.mjs", "$PSScriptRoot/ssh.test.mjs", "$PSScriptRoot/changes.test.mjs")
  $suites += "$PSScriptRoot/devices.test.mjs"
  if ($WithSsh) { $suites += "$PSScriptRoot/ssh.integration.mjs" }
  node --test @suites
  if ($LASTEXITCODE -ne 0) { throw 'Tests failed' }
} finally {
  $env:PATH = $oldPath
  $env:HAIG_TEST_SSH = $oldTestSsh
  Remove-Item Env:HA_GATEWAY_TEST_DIR -ErrorAction SilentlyContinue
  foreach ($name in 'server','client','stranger') {
    foreach ($suffix in '.crt','-ca.crt','.key') {
      $p = Join-Path $dir ($name + $suffix)
      if (Test-Path -LiteralPath $p) { Remove-Item -LiteralPath $p }
    }
  }
  if (Test-Path "$dir/mcp-client.crt") { Remove-Item -LiteralPath "$dir/mcp-client.crt" }
  [System.IO.Directory]::Delete($dir)
}
