function Invoke-BackupLoop {
    param($Bus,$Stop,[string]$Root,[switch]$LibraryOnly)
    $ErrorActionPreference='Stop'
    $profileFile=Join-Path $Root 'backup.dpapi'
    function New-Plan {
        return @{Enabled=$false;Daily=$true;At='03:00';Login=$true;Resume=$true;Mask=3
            Roaming='';Local='';Folder='';Hours=0;OnExit=$false;Online=$false;Keep=0;Cap=0;VaultKey=''}
    }
    function New-History {
        return @{Versions=@();Retire=@();Released=0;Fingerprint='';Manifest='';Known='';Pending='';PendingMask=0;Mixed=$false;Groups=0;Torrents=0;Resume=0;Verified=0L;Checked=0L;Count=0;Bytes=0L;Changed=0
            Day='';Code='New';RecoveryId='';Icon=$false;Reason=''}
    }
    function Find-DriveFolder([string]$provider) {
        $homeDir=[Environment]::GetFolderPath('UserProfile')
        try {
            if ($provider -eq 'Proton') { return [PortSyncBackup.CopyJob]::DetectDrive($homeDir) }
            if ($provider -eq 'OneDrive') {
                $candidate=if ($env:OneDriveConsumer) { $env:OneDriveConsumer } elseif (!$env:OneDriveCommercial) { $env:OneDrive }
                if (!$candidate) { $candidate=Join-Path $homeDir 'OneDrive' }
            } elseif ($provider -eq 'Dropbox') { $candidate=Join-Path $homeDir 'Dropbox' }
            else { return '' }
            return [PortSyncBackup.CopyJob]::PickerStart($candidate,$true)
        } catch { return '' }
    }
    function Get-Defaults {
        $p=New-Plan
        $p.Roaming=Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'qBittorrent'
        $p.Local=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'qBittorrent'
        try {
            $p.Folder=[PortSyncBackup.CopyJob]::DetectDrive([Environment]::GetFolderPath('UserProfile'))
        } catch { $p.Folder='' }
        return $p
    }
    function Check-Plan($p) {
        if ($p.At -cnotmatch '\A(?:[01][0-9]|2[0-3]):[0-5][0-9]\z') { throw 'Time' }
        if ($p.Mask -lt 1 -or $p.Mask -gt 31) { throw 'Selection' }
        foreach ($key in @('Enabled','Daily','Login','Resume')) {
            if ($p[$key] -isnot [bool]) { throw 'Profile' }
        }
        if ($p.Hours -lt 0 -or $p.Hours -gt 720 -or $p.Keep -lt 0 -or $p.Keep -gt 30 -or $p.Cap -lt 0 -or $p.Cap -gt 999999 -or $p.OnExit -isnot [bool] -or $p.Online -isnot [bool]) { throw 'Selection' }
        if ($p.Keep -and $p.VaultKey -cnotmatch '\A[A-Za-z0-9+/]{64,2048}={0,2}\z') { throw 'Password' }
        if ($p.Enabled) {
            $paths=[PortSyncBackup.CopyJob]::Validate($p.Roaming,$p.Local,$p.Folder,$Root)
            $p.Roaming,$p.Local,$p.Folder=$paths
        }
    }
    function Protect-Plan([byte[]]$bytes) {
        return ,([Security.Cryptography.ProtectedData]::Protect($bytes,$null,'CurrentUser'))
    }
    function Unprotect-Plan([byte[]]$bytes) {
        return ,([Security.Cryptography.ProtectedData]::Unprotect($bytes,$null,'CurrentUser'))
    }
    function Protect-VaultKey([byte[]]$bytes) {
        try { return [Convert]::ToBase64String((Protect-Plan $bytes)) }
        finally { [Array]::Clear($bytes,0,$bytes.Length) }
    }
    function Open-VaultKey($p) {
        return ,(Unprotect-Plan ([Convert]::FromBase64String($p.VaultKey)))
    }
    function Get-Retirements($history) {
        $retained=[string[]]@(foreach ($entry in $history.Versions) { $entry.Id })
        $queue=[PortSyncBackup.RetirementQueue]::new($retained)
        foreach ($entry in $history.Retire) {
            $deferred=$entry.PSObject.Properties['Deferred'] -and $entry.Deferred -eq $true
            $queue.Add($entry.Id,$entry.Hash,$deferred)
        }
        return $queue
    }
    function Keep-DeferredArchives($plan,$history) {
        $kept=$history.Clone()
        $kept.Retire=@(foreach ($entry in $history.Retire) { if (!$entry.Deferred) { $entry } })
        # This action only relinquishes cleanup. It never opens the destination.
        Save-Plan $plan $kept
        return $kept
    }
    function Save-Plan($p,$h) {
        [PortSyncBackup.CopyJob]::CheckPrivateFile($profileFile)
        # Older builds must refuse a sealed plan instead of writing a plain mirror.
        $format=if ($p.Keep) { 3 } else { 1 }
        $bytes=[Text.Encoding]::UTF8.GetBytes((ConvertTo-Json @{Version=$format;Plan=$p;History=$h} -Compress -Depth 6))
        try { $blob=Protect-Plan $bytes }
        finally { [Array]::Clear($bytes,0,$bytes.Length) }
        if ($blob.Length -gt 32MB) { throw 'Limit' }
        [PortSyncBackup.CopyJob]::WritePrivateAtomic($profileFile,$blob)
    }
    function Read-Plan {
        $p=New-Plan
        $h=New-History
        [PortSyncBackup.CopyJob]::CheckPrivateFile($profileFile)
        if ([IO.File]::Exists($profileFile)) {
            if ([IO.FileInfo]::new($profileFile).Length -gt 32MB) { throw 'Profile' }
            $bytes=Unprotect-Plan ([PortSyncBackup.CopyJob]::ReadPrivate($profileFile,32MB))
            try { $doc=ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($bytes)) }
            finally { [Array]::Clear($bytes,0,$bytes.Length) }
            if ($doc.Version -notin 1,2,3) { throw 'Profile' }
            foreach ($key in @($p.Keys)) {
                if ($doc.Plan.PSObject.Properties[$key]) { $p[$key]=$doc.Plan.$key }
                elseif ($key -notin 'Hours','OnExit','Online','Keep','Cap','VaultKey') { throw 'Profile' }
            }
            foreach ($key in @($h.Keys)) {
                if ($doc.History.PSObject.Properties[$key]) { $h[$key]=$doc.History.$key }
                elseif ($key -notin @('RecoveryId','Known','Pending','PendingMask','Mixed','Groups','Versions','Retire','Released','Fingerprint')) { throw 'Profile' }
            }
            if ($h.RecoveryId -and $h.RecoveryId -cnotmatch '\A[0-9]{8}-[0-9]{6}-[a-f0-9]{8}\z') { throw 'Profile' }
            if (($doc.Version -ge 2) -ne [bool]$p.Keep -or @($h.Versions).Count -gt 30) { throw 'Profile' }
            if ($h.Released -lt 0 -or $h.Released -gt [int]::MaxValue) { throw 'Profile' }
            $queue=Get-Retirements $h
            $h.Retire=$queue.Entries
            $h.Released+=$queue.Released
            if ($doc.Version -eq 2) {
                # One-time migration. Never return the old key string to the worker.
                $p.VaultKey=Protect-VaultKey ([PortSyncBackup.CopyJob]::UpgradeKey($p.VaultKey))
                $doc.Plan.VaultKey=$null
            }
            # Validate syntax without requiring the drive to have mounted yet.
            $copy=$p.Clone()
            if ($copy.Enabled -isnot [bool]) { throw 'Profile' }
            $copy.Enabled=$false
            Check-Plan $copy
            if ($doc.Version -eq 2) { Save-Plan $p $h }
        }
        return @{Plan=$p; History=$h}
    }
    function Get-Failure($failure) {
        [PortSyncLocal.Diagnostics]::Record('Backup',$failure.Exception)
        $ex=$failure.Exception.GetBaseException()
        if ($ex -is [PortSyncBackup.Problem]) { return $ex.Code }
        if ($ex -is [UnauthorizedAccessException]) { return 'Access' }
        if ($ex -is [IO.PathTooLongException]) { return 'LongPath' }
        if ($ex -is [IO.IOException]) {
            switch ($ex.HResult -band 65535) {
                32 { return 'Locked' }
                33 { return 'Locked' }
                39 { return 'Full' }
                112 { return 'Full' }
                362 { return 'Offline' }
                2 { return 'Missing' }
                3 { return 'Paths' }
            }
        }
        if ($ex.Message -cin @('Time','Selection','Limit','Profile','NoRecord','Review','Password','Budget','Unlock')) { return $ex.Message }
        return 'Unavailable'
    }
    function Show-BackupState($p,$h,[string]$code,[string]$reason='') {
        $summary=$h.Clone()
        $summary.Deferred=@(foreach ($entry in $h.Retire) { if ($entry.Deferred) { $entry.Id } }).Count
        foreach ($key in 'Manifest','Known','Pending','PendingMask','Retire','Fingerprint') { $summary.Remove($key) }
        if (!$reason) { $reason=$h.Reason }
        if (!$p.Enabled -and $code -notin @('Profile','Saving','Running','Partial','Interrupted','Restored','Reverted','Paused')) { $code='Off' }
        $publicPlan=$p.Clone()
        $publicPlan.Remove('VaultKey')
        $summary.Versions=@(foreach ($point in $h.Versions) {
            @{Id=$point.Id;Mask=$point.Mask;At=$point.At;Size=$point.Size;Count=$point.Count}
        })
        $changes=if ($code -in @('Conflict','Drop')) { $Bus['Differences'] }
        $Bus.Snapshot=@{Plan=$publicPlan;Summary=$summary;Code=$code;Reason=$reason;Differences=$changes}
    }
    function Get-DailyKey($p,[datetime]$now) {
        if (!$p.Enabled -or !$p.Daily) { return '' }
        return [PortSyncLocal.BackupSchedule]::Slot([datetimeoffset]$now,[TimeZoneInfo]::Local,$p.At,$p.Hours)
    }
    function Get-Schedule($p,$h,$clock,[datetime]$now,[long]$asleep) {
        if (!$p.Enabled) { return '' }
        if ($p.OnExit -or $clock['WaitDatabase']) {
            $clients=[Diagnostics.Process]::GetProcessesByName('qbittorrent')
            foreach ($client in $clients) { $client.Dispose() }
            if (!$clients.Length -and ($clock['Active'] -or ($clock['WaitDatabase'] -and $now -ge $clock.After))) {
                $clock.Trigger='Client exit'
                $clock.After=$now.AddSeconds(5)
                $clock.WaitDatabase=$false
            }
            $clock.Active=[bool]$clients.Length
        }
        if ($p.Resume -and $asleep -gt $clock.Sleep+1000) {
            $clock.Trigger='Wake'
            $clock.After=$now.AddSeconds(45)
        }
        $clock.Sleep=$asleep
        if ($now -lt $clock.After -or $clock['WaitDatabase']) { return '' }
        if ($clock.Trigger) { return $clock.Trigger }
        $day=Get-DailyKey $p $now
        if ($day -and $day -gt $h.Day -and $day -ne $clock['Suppressed']) { return 'Daily' }
        return ''
    }
    function Invoke-ScheduledCopy($plan,$history,$clock,$day,$repair,$approval) {
        # A partial, cancelled or failed run must remain due after a restart.
        $completed=Invoke-CopyPlan $plan $history $repair $approval
        if ($day) { $completed.Day=$day }
        $clock.Suppressed=''
        return $completed
    }
    function Resolve-Checkpoint($p,$h) {
        if (!$h.Pending) { return }
        if ($h.PendingMask -lt 1 -or $h.PendingMask -gt 31) { throw 'Profile' }
        $check=[PortSyncBackup.CopyJob]::new($Stop,$Bus)
        $check.Reconcile($p.Folder,$h.PendingMask,$h.Manifest,$h.Known,$h.Pending)
        $h.Manifest=$check.Manifest
        $h.Known=$check.Known
        $h.Pending=''
        $h.PendingMask=0
        $h.Mixed=$true
        Save-Plan $p $h
    }
    function Invoke-VersionPlan($p,$h,$repair,$approval,$job) {
        $Bus.Differences=$null
        $list=@($h.Versions)
        if ($list.Count) {
            $latest=$list[0]
            $job.VerifyVersion($p.Folder,$latest.Id,$latest.Hash,$false)
        }
        try {
            $job.PlanVersion($p.Roaming,$p.Local,$p.Folder,$Root,$p.Mask,$h.Manifest,$h.Torrents,$h.Resume,$repair,[string]$approval)
        } catch {
            if ($job.ReviewId) { $Bus.Differences=@{Id=$job.ReviewId;Files=$job.Differences.ToArray()} }
            throw
        }
        $next=$h.Clone()
        if (!$list.Count -or $job.Fingerprint -cne $h.Fingerprint) {
            $key=Open-VaultKey $p
            try { $id=$job.SaveVersion($p.Folder,$key,([long]$p.Cap*1MB)) }
            finally { [Array]::Clear($key,0,$key.Length) }
            $list=@([pscustomobject]@{Id=$id;Hash=$job.ArchiveHash;Size=$job.ArchiveBytes;At=[datetime]::UtcNow.Ticks;Mask=$job.Groups;Count=$job.Count})+$list
        }
        $sizes=[long[]]@(foreach ($entry in $list) { $entry.Size })
        $keep=[PortSyncBackup.RetirementQueue]::Keep($sizes,$p.Keep,([long]$p.Cap*1MB))
        $next.Versions=@($list[0..($keep-1)])
        if (!$job.Changed -and $h.Fingerprint -and $h.Fingerprint -cne $job.Fingerprint) { $job.Changed=1 }
        $next.Fingerprint=$job.Fingerprint
        foreach ($k in 'Manifest','Groups','Count','Changed','Bytes','Torrents','Resume') { $next[$k]=$job.$k }
        $next.Verified=[datetime]::UtcNow.Ticks
        $next.Code='Healthy'
        # Record retirement intent before deleting anything. Replaying a
        # completed deletion is safe, including after a crash between saves.
        $retired=Get-Retirements $next
        for ($i=$keep;$i -lt $list.Count;$i++) {
            $retired.Add($list[$i].Id,$list[$i].Hash,$false)
        }
        $next.Released+=$retired.Released
        $next.Retire=$retired.Entries
        Save-Plan $p $next
        try {
            $pending=$job.RetryCleanup($p.Folder,$retired)
            $next.Retire=$pending.Entries
            if ($pending.Failures) { $next.Code='Prune' }
        } catch {
            # The new archive is already committed. Keep the complete retry
            # ledger on an unexpected cleanup error, never roll it back.
            [PortSyncLocal.Diagnostics]::Record('Cleanup',$_.Exception)
            $next.Code='Prune'
        }
        if ($LibraryOnly) { Save-Plan $p $next }
        return $next
    }
    function Invoke-CopyPlan($p,$h,[bool]$repair,$approval=$null) {
        $job=[PortSyncBackup.CopyJob]::new($Stop,$Bus)
        try {
            if ($p.Online -and ($p.Mask -band [int][PortSyncBackup.FileGroup]::Progress)) {
                Check-Plan $p
                $null=$job.BeginOnline($p.Local,$Root)
            }
            if ($p.Keep) { return Invoke-VersionPlan $p $h $repair $approval $job }
            return Invoke-Mirror $p $h $repair $approval $job
        } finally { $job.EndOnline() }
    }
    function Invoke-Mirror($p,$h,$repair,$approval,$job) {
        Resolve-Checkpoint $p $h
        $Bus.Differences=$null
        try {
            $job.PlanCopy($p.Roaming,$p.Local,$p.Folder,$Root,$p.Mask,$h.Manifest,$h.Known,$h.Torrents,$h.Resume,$repair,[string]$approval)
        } catch {
            if ($job.ReviewId) { $Bus.Differences=@{Id=$job.ReviewId;Files=$job.Differences.ToArray()} }
            throw
        }
        if ($job.Pending) {
            # Two durable writes per batch, independent of file count. A power
            # loss at any publication point leaves both trusted hashes available.
            $checkpoint=$h.Clone()
            $checkpoint.Pending=$job.Pending
            $checkpoint.PendingMask=$p.Mask
            $checkpoint.Code='Incomplete'
            $checkpoint.Mixed=$true
            Save-Plan $p $checkpoint
            $h.Pending=$job.Pending
            $h.PendingMask=$p.Mask
            $h.Mixed=$true
        }
        $job.CommitCopy()
        $new=$h.Clone()
        $new.Pending=''
        $new.PendingMask=0
        $new.Mixed=$false
        $new.Groups=$job.Groups
        $new.Known=$job.Known
        $new.Manifest=$job.Manifest
        if ($p.Mask -band [int][PortSyncBackup.FileGroup]::Progress) { $new.Torrents=$job.Torrents; $new.Resume=$job.Resume }
        $new.Verified=[datetime]::UtcNow.Ticks
        $new.Count=$job.Count
        $new.Changed=$job.Changed
        $new.Bytes=$job.Bytes
        $new.Icon=$job.Icon
        $new.Code='Healthy'
        # The service saves this together with the schedule and timing fields.
        if ($LibraryOnly) { Save-Plan $p $new }
        return $new
    }
    function Set-BackupPlan($p,$h,$next) {
        if (!$next.Enabled) {
            $next=$p.Clone()
            $next.Enabled=$false
        } else {
            if ($next['Secret']) {
                try { $next.VaultKey=Protect-VaultKey ([PortSyncBackup.CopyJob]::CreateKey($next.Secret,$next.Confirm)) }
                finally { $next.Secret.Dispose(); $next.Confirm.Dispose(); $next.Remove('Secret'); $next.Remove('Confirm') }
            } elseif ($next.Keep) { $next.VaultKey=$p.VaultKey }
            else { $next.VaultKey='' }
            Check-Plan $next
        }
        $n=$h.Clone()
        if ($next.VaultKey -cne $p.VaultKey -or $next.Folder -ne $p.Folder -or $next.Local -ne $p.Local -or $next.Roaming -ne $p.Roaming) {
            $n=New-History
        } elseif ($next.Mask -ne $p.Mask) {
            if ($next.Keep) { $n.Manifest=''; $n.Fingerprint=''; $n.Torrents=$n.Resume=0 }
            $n.Code='New'
            $n.Verified=0L
            $n.Count=$n.Changed=$n.Bytes=0
        }
        if ($next.Hours -ne $p.Hours -or $next.At -ne $p.At) { $n.Day="" }
        Save-Plan $next $n
        return @{Plan=$next; History=$n}
    }
    function New-RecoveryReview($p,$h,[int]$mask) {
        if ($p.Keep) { return New-VersionReview $p $h @{Mask=$mask;Index=0} }
        if (!$h.Verified -or !$h.Manifest) { throw 'NoRecord' }
        Resolve-Checkpoint $p $h
        $job=[PortSyncBackup.CopyJob]::new($Stop,$Bus)
        $job.Preview($p.Roaming,$p.Local,$p.Folder,$Root,$p.Mask,$mask,$h.Manifest)
        $preview=@{Mask=$mask;Count=$job.Count;Bytes=$job.Bytes;Replace=$job.ReplaceCount;Create=$job.CreateCount
            Until=[datetimeoffset]::UtcNow.AddMinutes(5)}
        return @{Job=$job; Preview=$preview; Clock=[Diagnostics.Stopwatch]::StartNew()}
    }
    function New-VersionReview($p,$h,$choice) {
        $mask=$choice.Mask
        $job=[PortSyncBackup.CopyJob]::new($Stop,$Bus)
        $dest=$p
        if (!$p.Roaming -or !$p.Local) {
            $dest=@{Roaming=(Join-Path ([Environment]::GetFolderPath('ApplicationData')) 'qBittorrent')
                Local=(Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'qBittorrent')}
        }
        $key=$null
        $path=$choice['File']
        if (!$path) {
            if ($choice.Index -lt 0 -or $choice.Index -ge @($h.Versions).Count) { throw 'NoRecord' }
            $entry=$h.Versions[$choice.Index]
            if ($choice['Id'] -and $choice.Id -cne $entry.Id) { throw 'Review' }
            $path=[PortSyncBackup.CopyJob]::VersionPath($p.Folder,$entry.Id)
            $job.VerifyVersion($p.Folder,$entry.Id,$entry.Hash,$false)
            $key=Open-VaultKey $p
        }
        $Bus.Progress='Authenticating encrypted snapshot'
        try { $job.PreviewVersion($path,$key,$choice['Secret'],$dest.Roaming,$dest.Local,$Root,$mask) }
        finally {
            if ($key) { [Array]::Clear($key,0,$key.Length) }
            if ($choice['Secret']) { $choice.Secret.Dispose() }
        }
        $preview=@{Mask=$mask;Count=$job.Count;Bytes=$job.Bytes;Replace=$job.ReplaceCount;Create=$job.CreateCount
            Until=[datetimeoffset]::UtcNow.AddMinutes(5)}
        return @{Job=$job;Preview=$preview;Clock=[Diagnostics.Stopwatch]::StartNew()}
    }
    function Test-RecoveryReview($review,$approval) {
        return ($review -and [object]::ReferenceEquals($review.Preview,$approval) -and
            $review.Clock.Elapsed.TotalMinutes -lt 5 -and [datetimeoffset]::UtcNow -lt $review.Preview.Until)
    }
    function Invoke-Recovery($p,$h,$review,$approval) {
        if (!(Test-RecoveryReview $review $approval)) { throw 'Review' }
        # Commit the pause before touching the first profile file. A killed
        # process or a power loss must never start a reverse sync at sign-in.
        $saved=$p.Clone()
        $saved.Enabled=$false
        $record=$h.Clone()
        $record.Code='Interrupted'
        $record.RecoveryId=$review.Job.RecoveryId
        Save-Plan $saved $record
        $p.Enabled=$false
        $h.RecoveryId=$record.RecoveryId
        $h.Code='Interrupted'
        try {
            $review.Job.Restore()
            $h.Code='Restored'
        } catch {
            $failure=Get-Failure $_
            $h.Code=if ($failure -in @('Partial','Reverted')) { $failure } else { 'Paused' }
            throw
        } finally {
            try { Save-Plan $p $h } catch { $h.Code='Interrupted'; throw 'Profile' }
        }
    }
    function Invoke-RecoveryRequest($p,$h,$req,$state) {
        $Bus.Progress='Checking recovery requirements'
        Show-BackupState $p $h 'Running' 'Recovery'
        $result=@{Code='Unavailable'}
        try {
            $review=$state.Review
            $state.Review=$null
            if ($req.Action -eq 'Preview') {
                if ($review) { $review.Job.ClearStage() }
                $state.Review=if ($req.Plan -is [hashtable]) { New-VersionReview $p $h $req.Plan }
                    else { New-RecoveryReview $p $h $req.Plan }
                $result=@{Code='Preview';Info=$state.Review.Preview;Files=$state.Review.Job.Differences.ToArray()}
            } else {
                try { Invoke-Recovery $p $h $review $req.Plan } finally { if ($review) { $review.Job.ClearStage() } }
                $result=@{Code='Restored';Count=$review.Job.Changed;Replace=$review.Job.ReplaceCount}
            }
        } catch { $result=@{Code=(Get-Failure $_)} }
        finally {
            $Bus.Cancel=$false
            Show-BackupState $p $h $h.Code
            $result.Recovery=$true
            $Bus.Recovery=$result
            if ($LibraryOnly) { $Bus.Reply=$result }
            else { $Bus.Responses.Enqueue($result) }
        }
    }
    if ($PSVersionTable.PSEdition -eq 'Desktop') { Add-Type -AssemblyName System.Security }
    if ($LibraryOnly) { return }
    $recoveryState=@{Review=$null}
    try {
        $record=Read-Plan
        $plan=$record.Plan
        $hist=$record.History
        $clock=@{After=[datetime]::Now.AddSeconds(60);Sleep=[PortSyncBackup.CopyJob]::SleepMillis();Trigger=''}
        if ($plan.Login) { $clock.Trigger='Sign-in' }
        Show-BackupState $plan $hist $hist.Code
        while (!$Stop.WaitOne(0)) {
            $Bus.Cancel=$false
            $request=$null
            $null=$Bus.Commands.TryDequeue([ref]$request)
            if (!$Bus.Commands.IsEmpty) { $null=$Bus.Wake.Set() }
            if ($request -and $request.Action -eq 'Discard') {
                if ($recoveryState.Review) { $recoveryState.Review.Job.ClearStage(); $recoveryState.Review=$null }
                $Bus.Recovery=$null
                continue
            }
            $reason=''
            $repair=$false
            $approval=$null
            if ($request) {
                if ($request.Action -in @('Preview','Restore')) {
                    Invoke-RecoveryRequest $plan $hist $request $recoveryState
                    continue
                }
                if ($recoveryState.Review) { $recoveryState.Review.Job.ClearStage() }
                $recoveryState.Review=$null
                try {
                    switch ($request.Action) {
                        'Locate' {
                            $Bus.Responses.Enqueue(@{Code='Located';Folder=(Find-DriveFolder $request.Plan)})
                        }
                        'Detect' {
                            $Bus.Responses.Enqueue(@{Code='Found';Plan=(Get-Defaults)})
                        }
                        'Save' {
                            $first=!$plan.Enabled -or $request.Plan.Mask -ne $plan.Mask -or
                                $request.Plan['Secret'] -or $request.Plan.Keep -ne $plan.Keep -or $request.Plan.Online -ne $plan.Online -or $request.Plan.Cap -ne $plan.Cap -or $request.Plan.Folder -ne $plan.Folder -or $request.Plan.Roaming -ne $plan.Roaming -or
                                $request.Plan.Local -ne $plan.Local
                            $Bus.Recovery=$null
                            $record=Set-BackupPlan $plan $hist $request.Plan
                            $plan=$record.Plan
                            $hist=$record.History
                            $clock.Trigger=''
                            $clock.Suppressed=''
                            $clock.WaitDatabase=$clock.Active=$false
                            $clock.After=[datetime]::Now
                            $clock.Sleep=[PortSyncBackup.CopyJob]::SleepMillis()
                            if ($first -and $plan.Enabled) { $reason='Setup' }
                            Show-BackupState $plan $hist $hist.Code
                            $Bus.Responses.Enqueue(@{Code='Saved'})
                        }
                        'KeepOffline' {
                            if (![object]::ReferenceEquals($request.Plan,$Bus.Snapshot)) { throw 'Review' }
                            $hist=Keep-DeferredArchives $plan $hist
                            Show-BackupState $plan $hist $hist.Code
                            $Bus.Responses.Enqueue(@{Code='Kept'})
                        }
                        'Run' {
                            if ($plan.Enabled) { $reason='Manual' }
                            else { $Bus.Responses.Enqueue(@{Code='Off'}) }
                        }
                        'Repair' {
                            # A scheduled check can replace the reported conflict while
                            # the confirmation is still open or a request is queued.
                            if (!$plan.Enabled) { $Bus.Responses.Enqueue(@{Code='Off'}) }
                            elseif ($Bus.Differences -and $hist.Code -in @('Conflict','Drop') -and
                                [object]::ReferenceEquals($request.Plan,$Bus.Snapshot)) {
                                $reason='Manual'
                                $approval=$Bus.Differences.Id
                                $repair=$true
                            } else { $Bus.Responses.Enqueue(@{Code='Review'}) }
                        }
                    }
                } catch { $Bus.Responses.Enqueue(@{Code=(Get-Failure $_)}) }
            }
            if ($recoveryState.Review) {
                if (Test-RecoveryReview $recoveryState.Review $recoveryState.Review.Preview) {
                    if ([Threading.WaitHandle]::WaitAny(@($Stop,$Bus.Wake),15000) -eq 0) { break }
                    continue
                }
                if ($recoveryState.Review) { $recoveryState.Review.Job.ClearStage() }
                $recoveryState.Review=$null
                $Bus.Recovery=@{Code='Review';Recovery=$true}
            }
            if (!$reason) { $reason=Get-Schedule $plan $hist $clock ([datetime]::Now) ([PortSyncBackup.CopyJob]::SleepMillis()) }
            if ($reason -and $plan.Enabled) {
                $Bus.Recovery=$null
                $Bus.Progress='Checking folders'
                Show-BackupState $plan $hist 'Running' $reason
                if ($reason -eq 'Manual') { $Bus.Responses.Enqueue(@{Code='Started'}) }
                $clock.Trigger=''
                $clock.WaitDatabase=$false
                $clock.After=[datetime]::Now
                $day=Get-DailyKey $plan ([datetime]::Now)
                try {
                    $hist=Invoke-ScheduledCopy $plan $hist $clock $day $repair $approval
                }
                catch {
                    $hist.Code=Get-Failure $_
                    if ($hist.Code -eq 'Database') {
                        $clock.WaitDatabase=$true
                        $clients=[Diagnostics.Process]::GetProcessesByName('qbittorrent')
                        $clock.Active=[bool]$clients.Length
                        foreach ($client in $clients) { $client.Dispose() }
                        $clock.After=[datetime]::Now.AddMinutes(15)
                    }
                    elseif ($hist.Code -in @('Cancelled','Conflict','Drop','Review','Damaged','Profile','Unsafe')) {
                        # Avoid looping after cancellation or while awaiting a decision.
                        # This suppression is in memory only, never a completed slot.
                        $clock.Suppressed=$day
                    }
                    elseif ($hist.Code -in @('Unavailable','Paths','Changing','Drive','Local','Roaming','Locked','Offline','Full','Budget') -and
                        ($plan.Login -or $plan.Resume -or $plan.Daily)) {
                        $clock.Trigger='Retry'
                        $clock.After=[datetime]::Now.AddMinutes(15)
                    }
                }
                if ($hist.Code -notin @('Healthy','Prune') -and $clock.After -le [datetime]::Now) {
                    $clock.After=[datetime]::Now.AddMinutes(15)
                }
                $hist.Reason=$reason
                $hist.Checked=[datetime]::UtcNow.Ticks
                try { Save-Plan $plan $hist }
                catch { $hist.Code='Profile' }
                Show-BackupState $plan $hist $hist.Code
                $Bus.Cancel=$false
            }
            # Off and manual-only configurations wake only on a request or exit.
            $waitMs=if ($plan.Enabled -and ($plan.Daily -or $plan.Resume -or $plan.OnExit -or $clock.Trigger -or $clock.WaitDatabase)) { 15000 } else { -1 }
            if ([Threading.WaitHandle]::WaitAny(@($Stop,$Bus.Wake),$waitMs) -eq 0) { break }
        }
      } catch {
        [PortSyncLocal.Diagnostics]::Record('Backup',$_.Exception)
        $Bus.Failed=$true
    }
    finally { if ($recoveryState.Review) { $recoveryState.Review.Job.ClearStage() } }
}

