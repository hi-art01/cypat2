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

function Test-MainCleanup($Ast) {
    $names = 'Test-CpxServiceProtected','Disable-ServiceSafe','Test-CpxCanStopProcess','Stop-CpxCheckedProcess',
             'Test-CpxPlainPath','Test-Cpx8DirOk','Test-CpxInFolder','Remove-Cpx8Folder',
             'Repair-CpxBrowserExceptions','Repair-CpxFolderAccess','Test-CpxKeepSoftware'
    foreach ($definition in $Ast.EndBlock.Statements) {
        if ($definition -is [Management.Automation.Language.FunctionDefinitionAst] -and $definition.Name -in $names) {
            . ([scriptblock]::Create($definition.Extent.Text))
        }
    }
    $savedAgg = $script:CpxAggressive
    $savedKeep = $script:CpxKeepSw
    $script:CpxAggressive = $true
    $script:CpxKeepSw = @('RequiredApp')
    $KeepServices = @('RequiredSite')
    $KeepSoftware = @()
    $IsDomainController = $true
    $todo = [Collections.Generic.List[string]]::new()
    $actions = [Collections.Generic.List[string]]::new()
    function Add-CpxTodo($text) { $todo.Add($text) }
    function Add-CpxChange { $actions.Add('change') }
    function Info {}
    function Warn {}
    function Get-Item($LiteralPath, [switch]$Force) {
        [pscustomobject]@{FullName=$LiteralPath; Attributes=if ($LiteralPath -like '*\Redirect') { 1024 } else { 16 }}
    }
    function Test-Path { return $true }
    function Get-Service { $testSvc }
    function Set-Service { $actions.Add('set service') }
    function Stop-Service { $actions.Add('stop service') }
    function Stop-Process { $actions.Add('stop process') }
    function Disable-CpxService { $actions.Add('disable') }
    function Move-CpxQuarantine { $actions.Add('move'); return $true }
    function Get-CimInstance($ClassName) {
        if ($ClassName -eq 'Win32_Service') { $services }
        if ($ClassName -eq 'Win32_SystemDriver') { $drivers }
    }
    function Get-Process { $apps }
    try {
        $base = "$env:SystemDrive\Users\Alice"
        $dir = "$base\AppData\Local\Tool"
        foreach ($path in @("$env:SystemDrive\Users",$base,"$base\AppData\Local","$base\Documents","$dir\..\Other",
                "$dir\Redirect\Other","$dir\RequiredApp","$dir\*","$dir\..\..\..","$env:SystemRoot\System32")) {
            if (Test-Cpx8DirOk $path) { throw "Shared or redirected folder accepted $path" }
        }
        if (-not (Test-Cpx8DirOk $dir)) { throw 'Ordinary app directory rejected' }
        if (Test-CpxInFolder "$dir-extra\bin.exe" $dir) { throw 'Confused adjacent folders' }
        if (-not (Test-CpxInFolder "\??\$dir\driver.sys" $dir)) { throw 'Missed driver path prefix' }
        if (Test-CpxCanStopProcess ([pscustomobject]@{ Id=$PID; Path="$dir\tool.exe" })) { throw 'Would stop this PowerShell' }
        $required = [pscustomobject]@{Name='RequiredSite'}
        $child = [pscustomobject]@{Name='Child'; DependentServices=@($required)}
        $testSvc = [pscustomobject]@{Name='Tool'; DependentServices=@($child); Status='Running'; StartType='Automatic'}
        Disable-ServiceSafe 'Tool' 'fixture'
        if (-not (Test-CpxServiceProtected $testSvc) -or $actions.Count) { throw 'Indirect dependency was not protected' }
        foreach ($item in @(@{Name='DNS'},@{Name='VBoxService'},@{Name='Storage';StartType='Boot'},@{Name='Device';ServiceType='KernelDriver'})) {
            if (-not (Test-CpxServiceProtected ([pscustomobject]$item))) { throw 'Driver or role service unprotected' }
        }
        $services = @([pscustomobject]@{ Name='Tool'; PathName='"' + $dir + '\tool.exe" -s'; ProcessId=687 })
        $drivers = @()
        $apps = @([pscustomobject]@{ Id=687; Path="$dir\tool.exe"; Name='Tool' })
        function Test-CpxCanStopProcess { return $true }
        if ((Remove-Cpx8Folder $dir 'test') -or $actions.Count -or $todo[-1] -notmatch 'protected service') { throw "Preflight failed for service $todo" }
        $drivers = @([pscustomobject]@{ Name='Driver'; PathName="\??\$dir\driver.sys" })
        if ((Remove-Cpx8Folder $dir 'test') -or $actions.Count -or $todo[-1] -notmatch 'driver') { throw 'Preflight failed for driver' }
        $drivers = $apps = @()
        $child.DependentServices = @($testSvc)
        if (Test-CpxServiceProtected $testSvc) { throw 'Cycle did not terminate correctly' }
        if ((Remove-Cpx8Folder $dir 'test') -or ($actions -join ',') -ne 'disable') { throw 'Moved folder despite failed service disable' }
        $services = @()
        if (-not (Remove-Cpx8Folder $dir 'test') -or $actions[-1] -ne 'move') { throw 'Failed to move safe simulated folder' }

        $values = @{'1'='*';'2'='https://portal.example/*';'3'='https://*/*';'other'='*'}
        function Get-Cpx7ValueNames($path) { if ($path -like '*\NotificationsAllowedForUrls') { @($values.Keys) } }
        function Get-CpxRegValue($path,$name) { $values[$name] }
        function Remove-CpxRegValue($path,$name) { $values.Remove($name) }
        Repair-CpxBrowserExceptions 'HKU:\test'
        if ($values.Count -ne 2 -or -not $values['2'] -or -not $values['other']) { throw 'Browser exceptions did not preserve named sites' }
        $values['1'] = '*'
        $script:CpxAggressive = $false
        Repair-CpxBrowserExceptions 'HKU:\test'
        if ($values.Count -ne 3 -or $todo[-1] -notmatch 'universal') { throw 'Report-only browser check failed' }

        $prefs = [pscustomobject]@{ControlledFolderAccessAllowedApplications=@('*','C:\Users\*\*.exe','C:\RequiredApp\*','C:\Apps\One.exe')}
        function Get-MpPreference { $prefs }
        function Remove-MpPreference {
            [CmdletBinding()]param([string[]]$ControlledFolderAccessAllowedApplications)
            $prefs.ControlledFolderAccessAllowedApplications = @($prefs.ControlledFolderAccessAllowedApplications | Where-Object { $_ -notin $ControlledFolderAccessAllowedApplications })
        }
        Repair-CpxFolderAccess $prefs
        if ($prefs.ControlledFolderAccessAllowedApplications.Count -ne 4) { throw 'Unexpected Defender change in report-only mode' }
        $script:CpxAggressive = $true
        Repair-CpxFolderAccess $prefs
        if (($prefs.ControlledFolderAccessAllowedApplications -join ',') -ne 'C:\RequiredApp\*,C:\Apps\One.exe' -or $actions[-1] -ne 'change') {
            throw 'Controlled folder access cleanup missed a wide grant or removed a kept app'
        }
    } finally {
        $script:CpxAggressive = $savedAgg
        $script:CpxKeepSw = $savedKeep
    }
}

function Test-PolicyHelpers($Ast) {
    $names = 'Format-CpxValue','ConvertTo-CpxDword','Test-CpxValueEqual','Get-CpxRegValue','Set-CpxReg','Set-CpxRegMin','Set-CpxEventLog','Set-CpxSmbPolicy'
    $names += 'Test-AllowedPortRule','Test-AllowedPortFilter','Get-CpxFirewallChanges','Invoke-CpxFirewallCheck'
    $names += 'Get-CpxCheckRows','Get-CpxDomainPolicyChanges','Test-CpxAdminPolicies','Set-CpxFirewallLogMinimum'
    $names += 'Test-CpxDataShare','Invoke-CpxShareCheck','Invoke-CpxDefenderCheck'
    $names += 'Remove-Cpx9WideAces','Get-Cpx9PathExt'
    foreach ($definition in $Ast.EndBlock.Statements) {
        if ($definition -is [Management.Automation.Language.FunctionDefinitionAst] -and $definition.Name -in $names) {
            . ([scriptblock]::Create($definition.Extent.Text))
        }
    }
    $previous = @("FAIL`tSAME`tOld","FAIL`tFIRST`tFixed","PASS`tFIRST`tBroke")
    $actual = @(Get-CpxCheckRows ([ordered]@{ Fixed = 'PASS'; Broke = 'FAIL'; New = 'PASS' }) $previous)
    if (($actual -join '|') -ne "Status`tChange`tCheck|FAIL`tREGRESSED`tBroke|PASS`tFIXED`tFixed|PASS`tFIRST`tNew") {
        throw 'Check comparison must ignore skipped checks and list failures first'
    }
    if ((Remove-Cpx9WideAces 'O:SYD:(A;;GA;;;WD)(D;;GA;;;WD)(A;;GA;;;IU)(A;;GA;;;BA)') -ne 'O:SYD:(D;;GA;;;WD)(A;;GA;;;IU)(A;;GA;;;BA)') { throw 'Wide permissions kept, or others removed' }
    if ((Remove-Cpx9WideAces 'O:BAD:(A;;0x7;;;SY)(A;;0x7;;;AU)(A;;0x1;;;WD)(A;;0x4;;;IU)' 4) -ne 'O:BAD:(A;;0x7;;;SY)(A;;0x1;;;WD)') { throw 'Event log permissions repaired incorrectly' }
    if ((Get-Cpx9PathExt '.COM;.EXE;.TXT;;.BAT;.html') -ne '.COM;.EXE;.BAT') { throw 'PATHEXT repaired incorrectly' }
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

    function Check-Health($label,$ok) { if (-not $ok) { $script:failedChecks += $label } }
    $script:failedChecks = @()
    $script:review = $null
    function Get-NetFirewallRule($PolicyStore,$DisplayName) {
        if ($PolicyStore -ne 'ActiveStore') { throw 'Read the wrong firewall store' }
        [pscustomobject]@{ Direction = 'Inbound'; Enabled = $true; Action = 'Allow' }
    }
    function Get-NetFirewallPortFilter { $portFilter }
    $portFilter = [pscustomobject]@{ LocalPort = '8000'; Protocol = 6 }
    if (Test-AllowedPortRule '8000-8010/tcp') { throw 'Partial range accepted' }
    $portFilter.LocalPort = '8000-8010'
    if (-not (Test-AllowedPortRule '8000-8010')) { throw 'Complete TCP range rejected' }
    if (Test-AllowedPortRule '8000-8010/udp') { throw 'Wrong transport accepted' }

    $effective = [pscustomobject]@{
        Enabled = $true; DefaultInboundAction = 'Allow'; DefaultOutboundAction = 'Allow'
        LogMaxSizeKilobytes = 65536; LogAllowed = $true; LogBlocked = $false
        AllowUnicastResponseToMulticast = $false; LogFileName = 'existing.log'
        DisabledInterfaceAliases = @('Ethernet')
    }
    function Get-NetFirewallProfile($Name,$PolicyStore) {
        if ($PolicyStore -ne 'ActiveStore') { throw 'Read local profile only' }
        $effective
    }
    function Set-NetFirewallProfile($Profile,$DefaultInboundAction,$LogBlocked,$DisabledInterfaceAliases) {
        if ($DisabledInterfaceAliases) { $effective.DisabledInterfaceAliases = $DisabledInterfaceAliases }
        if ($PSBoundParameters.ContainsKey('LogBlocked')) { $effective.LogBlocked = $LogBlocked }
        # Simulate a domain policy overriding only the inbound setting.
        if ($Profile -ne 'Domain' -and $PSBoundParameters.ContainsKey('DefaultInboundAction')) {
            $effective.DefaultInboundAction = $DefaultInboundAction
        }
    }
    $effective | Add-Member NoteProperty Name Domain
    Set-CpxFirewallLogMinimum
    if ($script:CpxFirewallSizes.DomainProfile -ne 65536) { throw 'Large firewall log was lowered' }
    $fix = Get-CpxFirewallChanges $effective
    if ($fix.Count -ne 2 -or $fix.LogMaxSizeKilobytes) { throw 'Incorrect firewall repairs' }
    Invoke-CpxFirewallCheck
    if ($script:failedChecks.Count -ne 1 -or $script:review -notlike '*DefaultInboundAction*') {
        throw "Unexpected firewall results. Failed checks $script:failedChecks. Review $script:review"
    }
    if ((Get-CpxFirewallChanges $effective).Count) { throw 'Repeated firewall repair' }
    if ($effective.DisabledInterfaceAliases -ne 'NotConfigured') { throw 'Adapter still excluded from the firewall' }

    $mockShare = [pscustomobject]@{
        Name = 'Team'; Path = 'D:\Data'; ShareType = 'FileSystemDirectory'; ScopeName = '*'
        Special = $false; FolderEnumerationMode = 'Unrestricted'; EncryptData = $false
    }
    foreach ($name in 'SYSVOL','NETLOGON','ADMIN$','PRINT$') {
        $mockShare.Name = $name
        if (Test-CpxDataShare $mockShare) { throw "Unexpected repair of $name" }
    }
    $mockShare.Name = 'Team'
    function Get-SmbShare { $mockShare.PSObject.Copy() }
    function Set-SmbShare {
        [CmdletBinding(SupportsShouldProcess)]
        param($InputObject, $FolderEnumerationMode, $EncryptData, [switch]$Force)
        $mockShare.FolderEnumerationMode = $FolderEnumerationMode
        $mockShare.EncryptData = $EncryptData
    }
    $script:CpxAggressive = $false
    Invoke-CpxShareCheck
    if ($mockShare.EncryptData) { throw 'Conservative mode changed a share' }
    $script:CpxAggressive = $true
    $script:failedChecks = @()
    Invoke-CpxShareCheck
    if ($script:failedChecks.Count -or -not $mockShare.EncryptData -or $mockShare.FolderEnumerationMode -ne 'AccessBased') { throw 'Share protection incomplete' }

    function Get-MpComputerStatus { [pscustomobject]@{ BehaviorMonitorEnabled = $false; IoavProtectionEnabled = $true } }
    function Get-MpPreference { [pscustomobject]@{ ExclusionPath = @('private-path','another-path') } }
    Invoke-CpxDefenderCheck
    if ($script:failedChecks.Count -ne 1 -or $script:review -notlike '*2 remaining ExclusionPath*' -or $script:review -like '*private-path*') {
        throw 'Defender checks missed an inactive engine or printed an exclusion path'
    }

    function Get-CpxInt($key, $default) { return $default }
    function Get-CpxVar($key, $default) { if ($key -eq 'AuthorizedAdmins') { return @('alice','bob') }; return $default }
    $weak = [pscustomobject]@{
        Name = 'Staff'; MinPasswordLength = 6; PasswordHistoryCount = 0
        ComplexityEnabled = $false; ReversibleEncryptionEnabled = $true
        MinPasswordAge = [timespan]::Zero; MaxPasswordAge = [timespan]::Zero
        LockoutThreshold = 0; LockoutDuration = [timespan]::FromMinutes(10)
        LockoutObservationWindow = [timespan]::FromMinutes(45)
    }
    $patch = Get-CpxDomainPolicyChanges $weak
    if ($patch.MinPasswordLength -ne 14 -or $patch.MaxPasswordAge.TotalDays -ne 60 -or
        $patch.MinPasswordAge.TotalDays -ne 1 -or $patch.LockoutDuration.TotalMinutes -ne 45 -or
        $patch.ContainsKey('LockoutObservationWindow')) { throw 'Invalid fine-grained policy repair' }
    $strong = $weak.PSObject.Copy()
    foreach ($key in $patch.Keys) { $strong.$key = $patch[$key] }
    $strong.LockoutDuration = [timespan]::Zero
    $strong.MinPasswordLength = 18
    if ((Get-CpxDomainPolicyChanges $strong).Count) { throw 'Strong policy weakened' }
    function Get-ADUserResultantPasswordPolicy($Identity) { if ($Identity -eq 'alice') { $weak } }
    function Get-ADDefaultDomainPasswordPolicy { $strong }
    $script:CpxIsDC = $true
    $script:failedChecks = @()
    Test-CpxAdminPolicies
    if ($script:failedChecks.Count -ne 1 -or $script:failedChecks[0] -notlike '*alice*') {
        throw 'Effective administrator policy checks missed an exception'
    }

    function Get-WinEvent { $mockLog }
    function Get-ItemProperty { [pscustomobject]@{ MaxSize = 262144 } }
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

function Test-GroupOrder($Ast) {
    foreach ($n in 'Normalize-Sam', 'Get-CpGroupOrder') { . ([scriptblock]::Create($Ast.Find({ param($a) $a -is [Management.Automation.Language.FunctionDefinitionAst] -and $a.Name -eq $n }, $true).Extent.Text)) }
    foreach ($c in @(@('Remote Desktop Users:bob', 'bob:Remote Desktop Users'), @('alice:Accounting', 'alice:Accounting'), @('eve:Accounting', 'eve:Accounting'))) { if ((Get-CpGroupOrder $c[0] @('alice', 'bob')) -cne $c[1]) { throw "Group answer '$($c[0])' was read wrongly" } }
}

function Test-ForensicsAndCatalog($Ast) {
    # The decoder runs in a background job, so its functions sit inside a script block
    $fx = $Ast.EndBlock.Statements | Where-Object { $_.Extent.Text -like '$FxCode = {*' } | Select-Object -First 1
    $names = 'Test-FxReadable','Get-FxScore','ConvertFrom-FxShift','ConvertFrom-FxAtbash','ConvertFrom-FxBase32','ConvertFrom-FxText'
    foreach ($d in $fx.FindAll({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -in $names }, $true)) { . ([scriptblock]::Create($d.Extent.Text)) }
    foreach ($s in $fx.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left)" -in '$script:FxWords','$script:FxMorse' }, $true)) { . ([scriptblock]::Create($s.Extent.Text)) }
    $cases = @{ 'dGhlIHBhc3N3b3JkIGlzIHN3b3JkZmlzaA==' = 'base64: the password is swordfish'; 'Gur cnffjbeq vf ubccre' = '*The password is hopper'; '- .... . / ..-. .-.. .- --.' = 'morse: THE FLAG'; '746865206b6579206973206869646465' = 'hex: the key is hidde' }
    foreach ($k in $cases.Keys) { if (@(ConvertFrom-FxText $k | Where-Object { $_ -like $cases[$k] }).Count -ne 1) { throw "Forensics decoder missed '$k'" } }
    if (@(ConvertFrom-FxText 'This is an ordinary sentence about the office picnic.').Count) { throw 'Forensics decoder changed plain text' }

    foreach ($s in $Ast.EndBlock.Statements) {
        if (($s -is [Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -like '*-CpxCatalog*') -or $s.Extent.Text -like '$script:CpxCatalog*') { . ([scriptblock]::Create($s.Extent.Text)) }
    }
    $all = @(Get-CpxCatalogNames); $kept = @(Get-CpxCatalogNames @('Wireshark', 'Chrome'))
    if ($all -notcontains 'Wireshark' -or $kept -contains 'Wireshark' -or $kept -notcontains 'ChromePass') { throw 'README software must leave the banned list, and only that software' }

    foreach ($s in $Ast.EndBlock.Statements) {
        if (($s -is [Management.Automation.Language.FunctionDefinitionAst] -and $s.Name -in 'Test-Cpx12BadLine','Set-Cpx12EditorText') -or $s.Extent.Text -match '^\$script:Cpx12(BadLines|Editor)\b') { . ([scriptblock]::Create($s.Extent.Text)) }
    }
    foreach ($l in @(@('C:\Users\a\.gitconfig', 'sslVerify = false'), @('C:\Users\a\.npmrc', 'strict-ssl=false'), @('C:\Users\a\.ssh\config', '  StrictHostKeyChecking no'), @('C:\x\pip\pip.ini', 'index-url = http://x/simple'))) { if (-not (Test-Cpx12BadLine $l[0] $l[1])) { throw "Unsafe setting missed: $($l[1])" } }
    foreach ($l in @(@('C:\Users\a\.gitconfig', "editor = 'C:\Program Files\Notepad++\notepad++.exe' -multiInst"), @('C:\Users\a\.npmrc', 'registry=https://registry.npmjs.org/'), @('C:\Users\a\notes.txt', 'sslVerify = false'))) { if (Test-Cpx12BadLine $l[0] $l[1]) { throw "Safe setting changed: $($l[1])" } }
    if ((Set-Cpx12EditorText '{ "update.mode": "none", "editor.fontSize": 14 }') -cne '{ "update.mode": "default", "editor.fontSize": 14 }') { throw 'Editor settings were changed wrongly' }
}

function Test-Updates($Ast) {
    # The two update jobs are texts inside the script: they must be valid by themselves, and no wrongly signed installer may start
    $jobs = @{}
    foreach ($a in $Ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left)" -in '$wuBody','$body' }, $true)) {
        $t = $a.Right.Expression.Value
        if ($t -match 'CP_WINDOWS_UPDATES_DONE') { $jobs.Windows = $t } elseif ($t -match 'CP_ALL_APPS_DONE') { $jobs.Programs = $t }
    }
    foreach ($k in 'Windows', 'Programs') {
        $e = $null; $jobAst = [Management.Automation.Language.Parser]::ParseInput("$($jobs[$k])", [ref]$null, [ref]$e)
        if (-not $jobs[$k] -or $e) { throw "The update job for $k is missing or broken: $e" }
    }
    if ($jobs.Windows -notmatch '/SC ONSTART .*/RU SYSTEM' -or $jobs.Windows -notmatch '/Delete /TN CP-WindowsUpdate') { throw 'Updates do not go on after a restart, or never stop doing so' }
    . ([scriptblock]::Create($jobAst.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Test-Maker' }, $true).Extent.Text))
    function Get-AuthenticodeSignature { $s = [pscustomobject]@{ Subject = $signer }; [pscustomobject]@{ Status = $status; SignerCertificate = $s } }
    foreach ($r in @(@('Valid', 'CN=Mozilla Corporation, O=Mozilla Corporation, C=US', $true), @('Valid', 'CN=Not Mozilla Corporation, C=US', $false), @('HashMismatch', 'CN=Mozilla Corporation', $false))) {
        $status = $r[0]; $signer = $r[1]
        if ((Test-Maker 'x.exe' 'Mozilla Corporation') -ne $r[2]) { throw "Installer check is wrong for: $($r[0]) $($r[1])" }
    }
    $all = $Ast.Extent.Text
    if ($all.LastIndexOf('{ Start-CpWindowsUpdate }') -lt $all.LastIndexOf('{ Invoke-CpxSafetyCheck }')) { throw 'Windows Update must start after the safety check' }

    . ([scriptblock]::Create($Ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-Cpx13VpnList' }, $true).Extent.Text))
    $v = @(Get-Cpx13VpnList "[Work]`r`nVpnStrategy=1`r`nPhoneNumber=vpn.example`r`n`r`n[Home]`r`nVpnStrategy=5`r`n")
    if (($v -join '|') -ne 'Work -> vpn.example (PPTP: its encryption is broken)|Home') { throw "VPN list was read wrongly: $($v -join '|')" }
}
function Test-IisSites($Ast) {
    # One site of each kind: settings of a single site are found, and a site that is already right is left alone
    . ([scriptblock]::Create($Ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq 'Get-Cpx13SiteFixes' }, $true).Extent.Text))
    $ftp = '<site name="{0}"><bindings><binding protocol="ftp" /></bindings><ftpServer><security><ssl {1} /><authentication><anonymousAuthentication enabled="{2}" /></authentication></security></ftpServer></site>'
    $xml = '<configuration><system.applicationHost><sites><site name="Web"><bindings><binding protocol="http" /></bindings></site>' +
        ($ftp -f 'Open', '', 'true') + ($ftp -f 'Cert', 'serverCertHash="AA" controlChannelPolicy="SslAllow"', 'false') +
        ($ftp -f 'Good', 'serverCertHash="AA" controlChannelPolicy="SslRequire" dataChannelPolicy="SslRequire"', 'false') +
        '</sites></system.applicationHost><location path="Web/a"><system.webServer><directoryBrowse enabled="true" /></system.webServer></location></configuration>'
    $got = @(Get-Cpx13SiteFixes $xml | ForEach-Object { $_.Cmd -join ' ' }) -join '|'
    $want = @('set site Open /ftpServer.security.authentication.anonymousAuthentication.enabled:false',
        'set site Open /ftpServer.security.ssl.serverCertHash:{new} /ftpServer.security.ssl.controlChannelPolicy:SslRequire /ftpServer.security.ssl.dataChannelPolicy:SslRequire',
        'set site Cert /ftpServer.security.ssl.controlChannelPolicy:SslRequire /ftpServer.security.ssl.dataChannelPolicy:SslRequire',
        'set config Web/a /section:system.webServer/directoryBrowse /enabled:false /commit:apphost') -join '|'
    if ($got -ne $want) { throw "IIS sites were read wrongly: $got" }
}

function Test-PolicyFiles($Ast) {
    # What a domain policy hands out: attacks are found, normal things are left alone. SSH: only lines below 'Match' change
    foreach ($a in $Ast.FindAll({ param($n) $n -is [Management.Automation.Language.AssignmentStatementAst] -and "$($n.Left)" -eq '$script:Cpx13GppRx' }, $true)) { . ([scriptblock]::Create($a.Extent.Text)) }
    foreach ($f in 'Get-Cpx13GppBad', 'Set-Cpx13SshMatch') { . ([scriptblock]::Create($Ast.Find({ param($n) $n -is [Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $f }, $true).Extent.Text)) }
    $xml = '<All><TaskV2 name="Bad"><Properties action="C"><Task><Actions><Exec><Command>net.exe</Command><Arguments>user hacker x /add</Arguments></Exec></Actions></Task></Properties></TaskV2>' +
        '<TaskV2 name="Backup"><Properties action="C"><Task><Actions><Exec><Command>wbadmin.exe</Command><Arguments>start backup</Arguments></Exec></Actions></Task></Properties></TaskV2>' +
        '<NTService name="Off"><Properties startupType="DISABLED" serviceName="WinDefend" serviceAction="STOP" /></NTService><NTService name="Fine"><Properties startupType="AUTOMATIC" serviceName="WinDefend" serviceAction="START" /></NTService>' +
        '<Registry name="Uac"><Properties action="U" key="x" name="EnableLUA" type="REG_DWORD" value="00000000" /></Registry><Registry name="UacOn"><Properties action="U" key="x" name="EnableLUA" type="REG_DWORD" value="00000001" /></Registry>' +
        '<Group name="Admins"><Properties action="U" groupSid="S-1-5-32-544" groupName="Administrators (built-in)"><Members><Member name="CORP\alice" action="ADD" /><Member name="CORP\eve" action="ADD" /></Members></Properties></Group></All>'
    $got = @(Get-Cpx13GppBad $xml @('alice') | ForEach-Object { $_.What }) -join '|'
    if ($got -ne "TaskV2 'Bad'|NTService 'Off'|Registry 'Uac'|administrator rights for CORP\eve") { throw "Policy files were read wrongly: $got" }
    $ssh = Set-Cpx13SshMatch "X11Forwarding yes`r`nMatch Group staff`r`n  PermitEmptyPasswords yes`r`n  AuthorizedKeysFile x`r`n"
    if ($ssh -ne "X11Forwarding yes`r`nMatch Group staff`r`n#  PermitEmptyPasswords yes`r`n  AuthorizedKeysFile x`r`n") { throw "SSH exceptions were changed wrongly: $ssh" }
}

foreach ($file in Get-ChildItem "$PSScriptRoot\..\scripts\*.ps1") {
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$null, [ref]$errors)
    if ($errors) { throw ($errors -join ' ') }
    Test-PolicyHelpers $ast
    if ($file.Name -in 'WindowsDesktopMegaScript.ps1','WindowsServerMegaScript-Combined.ps1') {
        Test-MainCleanup $ast
    }
    Test-ForensicsAndCatalog $ast
    Test-GroupOrder $ast
    Test-Updates $ast
    Test-IisSites $ast
    Test-PolicyFiles $ast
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
