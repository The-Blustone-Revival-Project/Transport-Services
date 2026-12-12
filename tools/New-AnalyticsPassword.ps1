# SPDX-License-Identifier: GPL-3.0-only

param([string]$Path = (Join-Path $PSScriptRoot '../.secrets/grafana-admin-password'))
$ErrorActionPreference = 'Stop'
$fullPath = [System.IO.Path]::GetFullPath($Path)
[System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($fullPath)) | Out-Null
$random = New-Object byte[] 32
$rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
try { $rng.GetBytes($random) } finally { $rng.Dispose() }
$bytes = [System.Text.Encoding]::UTF8.GetBytes([Convert]::ToBase64String($random))
# CreateNew deliberately refuses replacement of an existing admin credential.
$stream = [System.IO.File]::Open($fullPath, [System.IO.FileMode]::CreateNew)
try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
Write-Output "Created analytics password file: $fullPath"
