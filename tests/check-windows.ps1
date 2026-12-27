$ErrorActionPreference = 'Stop'

# Exercise only the preview, even if a future edit removes its exit.
function Get-CimInstance {
    param($ClassName)
    if ($ClassName -eq 'Win32_Service') { [pscustomobject]@{ StartName = '.\service_test' } }
}
function Get-LocalUser {
    'alice','bob','service_test','login_test','unlisted_test' | ForEach-Object { [pscustomobject]@{ Name = $_ } }
}
function Get-ItemProperty {
    if ($args[0] -like '*\Winlogon') { [pscustomobject]@{ AutoAdminLogon = 1; DefaultUserName = 'login_test' } }
}
function Get-SmbShare {}
function Get-Service {}
function Get-LocalGroupMember {}
function Get-WindowsFeature {}
function Start-Process { throw 'Unexpected relaunch' }
function Read-Host { throw 'Unexpected prompt' }
function New-Item { throw 'Unexpected file creation' }
function Set-Content { throw 'Unexpected write' }
function Add-Content { throw 'Unexpected append' }
function Out-File { throw 'Unexpected log write' }

function Test-PolicyHelpers($Ast) {
    $names = 'Format-CpxValue','ConvertTo-CpxDword','Test-CpxValueEqual','Get-CpxRegValue','Set-CpxReg','Set-CpxRegMin','Set-CpxEventLog','Set-CpxSmbPolicy'
    foreach ($definition in $Ast.EndBlock.Statements) {
        if ($definition -is [Management.Automation.Language.FunctionDefinitionAst] -and $definition.Name -in $names) {
            . ([scriptblock]::Create($definition.Extent.Text))
        }
    }
    function Warn { throw $args[0] }
    function Add-CpxChange {}
    function Add-CpxTodo { $script:review = $args[0] }
    function Open-CpxRegKey { $mockKey }
    $script:CpxExpect = [System.Collections.Generic.List[object]]::new()
    $mockKey = [pscustomobject]@{ Data = '1'; Kind = 'String'; Writes = 0 }
    $mockKey | Add-Member ScriptMethod GetValueNames { 'Setting','RestrictSendingNTLMTraffic' }
    $mockKey | Add-Member ScriptMethod GetValue { $this.Data }
    $mockKey | Add-Member ScriptMethod GetValueKind { $this.Kind }
    $mockKey | Add-Member ScriptMethod SetValue { $this.Data = $args[1]; $this.Kind = $args[2].ToString(); $this.Writes++ }
    $mockKey | Add-Member ScriptMethod Close {}
    Set-CpxReg mock Setting 1
    Set-CpxReg mock Setting 1
    if ($mockKey.Kind -ne 'DWord' -or $mockKey.Writes -ne 1) { throw 'Registry type repair failed' }
    $mockKey.Data = '128'
    $mockKey.Kind = 'String'
    Set-CpxRegMin mock Setting 64
    if ($mockKey.Kind -ne 'DWord' -or $mockKey.Data -ne 128) { throw 'Larger minimum was lost' }
    $kind = 'DWord'
    $null = Get-CpxRegValue mock Missing ([ref]$kind)
    if ($null -ne $kind) { throw 'Missing registry value retained previous type' }

    $ntlm = $Ast.Find({
        param($node)
        $node -is [Management.Automation.Language.IfStatementAst] -and
            $node.Extent.Text.StartsWith('if ($EnableNTLMRestriction)') -and $node.Extent.Text.Contains('Set-CpxReg')
    }, $true)
    if (-not $ntlm) { throw 'Missing NTLM policy' }
    $applyNtlm = [scriptblock]::Create($ntlm.Extent.Text)
    $lsaKey = 'mock'
    $mockKey.Data = 2
    $EnableNTLMRestriction = $false
    & $applyNtlm
    if ($mockKey.Data -ne 2) { throw 'Existing NTLM restriction was lowered' }
    $EnableNTLMRestriction = $true
    $mockKey.Data = 1
    $script:CpxExpect.Clear()
    & $applyNtlm
    if (@($script:CpxExpect.Value -eq 2).Count -ne 2) { throw 'Strict NTLM policy not retained' }

    function Get-SmbClientConfiguration { $client.PSObject.Copy() }
    function Get-SmbServerConfiguration { $server.PSObject.Copy() }
    function Set-SmbClientConfiguration {
        [CmdletBinding(SupportsShouldProcess)]
        param([bool]$EnableInsecureGuestLogons, [switch]$Force)
        $client.EnableInsecureGuestLogons = $EnableInsecureGuestLogons
    }
    function Set-SmbServerConfiguration {
        [CmdletBinding(SupportsShouldProcess)]
        param([bool]$AuditSmb1Access, [bool]$AuditClientDoesNotSupportSigning, [switch]$Force)
        # Simulate an ignored write on a supported setting.
        if ($AuditSmb1Access) { $server.AuditSmb1Access = $true }
    }
    $server = [pscustomobject]@{ AuditSmb1Access = $false; AuditClientDoesNotSupportSigning = $false }
    $client = [pscustomobject]@{ EnableInsecureGuestLogons = $true; EnableMailslots = $true }
    $script:review = $null
    Set-CpxSmbPolicy Server
    Set-CpxSmbPolicy Client
    if (-not $server.AuditSmb1Access -or $client.EnableInsecureGuestLogons -or -not $client.EnableMailslots) { throw 'SMB capability filter failed' }
    if ($script:review -notlike '*AuditClientDoesNotSupportSigning*Verification failed*') { throw 'Failed SMB change went unnoticed' }

    function Get-WinEvent { $mockLog }
    function Get-ItemPropertyValue { 262144 }
    function Set-RegProperty { $script:policySize = $args[2] }
    $script:review = $null
    $mockLog = [pscustomobject]@{ IsEnabled = $false; MaximumSizeInBytes = 128MB; Saves = 0 }
    $mockLog | Add-Member ScriptMethod SaveChanges { $this.Saves++ }
    $mockLog | Add-Member ScriptMethod Dispose {}
    Set-CpxEventLog mock
    Set-CpxEventLog mock
    if (-not $mockLog.IsEnabled -or $mockLog.MaximumSizeInBytes -ne 128MB -or $mockLog.Saves -ne 1) { throw 'Large event log changed incorrectly' }
    $mockLog.MaximumSizeInBytes = 1MB
    Set-CpxEventLog mock
    if ($mockLog.MaximumSizeInBytes -ne 64MB -or $script:review) { throw 'Small event log not raised' }
    Set-CpxEventLog Security 192MB -Classic
    if ($mockLog.MaximumSizeInBytes -ne 256MB -or $script:policySize -ne 262144) { throw 'Classic log policy was lowered' }
    $mockLog | Add-Member ScriptMethod SaveChanges { $this.IsEnabled = $false } -Force
    $mockLog.IsEnabled = $false
    Set-CpxEventLog mock
    if ($script:review -notlike '*Verification failed*') { throw 'Failed event log change went unnoticed' }
}

foreach ($file in Get-ChildItem "$PSScriptRoot\..\scripts\*.ps1") {
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
    if ($errors) { throw ($errors -join ' ') }
    Test-PolicyHelpers $ast
    $gate = $ast.EndBlock.Statements | Where-Object { $_.Extent.Text -like 'if ($SelfTest) {*' } | Select-Object -First 1
    if (-not $gate -or $gate.Extent.Text -notmatch 'exit 0') { throw "Missing self-test exit in $file" }
    $body = $ast.Extent.Text.Substring(0, $gate.Extent.StartOffset) + $gate.Extent.Text.Replace('exit 0', 'return')
    $preview = [scriptblock]::Create($body + [Environment]::NewLine + "throw 'Self-test fell through'")
    $result = (& $preview -SelfTest -Force -Users alice -Admins bob -Keep SSH 6>&1 | Out-String)
    if ($result -notmatch 'Self-test complete') { throw "Incomplete preview for $file" }
    $removal = ($result -split '\r?\n' | Where-Object { $_ -match 'unlisted_test' }) -join ' '
    if (-not $removal -or $removal -match 'service_test|login_test') { throw "Incorrect removal list for $file -> $removal" }
    foreach ($badName in 'alice bob','a*') {
        try {
            & $preview -SelfTest -Users $badName 6>$null
            throw "Accepted ambiguous input $badName"
        } catch {
            if ($_.Exception.Message -notmatch 'Invalid account name|contains spaces') { throw }
        }
    }
    if ($ast.ParamBlock.Parameters.Name.VariablePath.UserPath -contains 'KeepPasswords') {
        try {
            & $preview -SelfTest -KeepPasswords -ResetPasswordUsers alice 6>$null
            throw 'Accepted conflicting password options'
        } catch {
            if ($_.Exception.Message -notmatch 'KeepPasswords conflicts') { throw }
        }
    }
    Write-Host "PASS $($file.Name)"
}
