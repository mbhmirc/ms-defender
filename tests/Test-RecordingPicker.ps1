#Requires -Version 5.1
# Synthetic recording names only. Do not display a form or run an ETW session.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
Import-Module (Join-Path $PSScriptRoot '../MSDefender/MSDefender.psd1') -Force
$module=Get-Module MSDefender
$dir=[IO.Directory]::CreateDirectory((Join-Path ([IO.Path]::GetTempPath()) ('pick-'+[guid]::NewGuid().ToString('N')))).FullName
$files=@(foreach($name in 'alpha.etl','beta.ETL','third.etl','other.txt'){
    $local=Join-Path $dir $name
    [IO.File]::WriteAllText($local,'Only for testing recording selection.')
    $local
})
$checks=0
function Confirm-Picker([bool]$Pass,[string]$Case) {
    if (-not $Pass) {throw "Recording picker failed for $Case"}
    $script:checks++
}
$command=Get-Command Export-MsDefenderScanBatch
$set=$command.ParameterSets | Where-Object Name -eq 'Picker'
Confirm-Picker ($null -ne $set -and $set.Parameters.Name -contains 'Pick' -and $set.Parameters.Name -notcontains 'Path') 'separate parameter set'
$dest=Join-Path $dir 'private'
$empty=& $module {
    param($Folder)
    function Test-ScanBatchPlatform { $true }
    function Select-ScanBatchFiles { return }
    function Initialize-DefenderJsonReader {throw 'Cancelled selection should not start a reader.'}
    Export-MsDefenderScanBatch -Pick -OutputPath $Folder
} $dest
Confirm-Picker ($null -eq $empty -and -not [IO.Directory]::Exists($dest)) 'cancel creates nothing'
$failed=$false
try {
    & $module {
        param($Paths,$Folder)
        function Test-ScanBatchPlatform { $true }
        function Select-ScanBatchFiles { $Paths }
        Export-MsDefenderScanBatch -Pick -OutputPath $Folder
    } $files $dest | Out-Null
} catch {$failed=$_.Exception.Message -like '*ETL file*'}
Confirm-Picker ($failed -and -not [IO.Directory]::Exists($dest)) 'recheck chosen paths on submission'
$selection=& $module {
    param($Paths,$Folder)
    function Test-ScanBatchPlatform { $true }
    function Select-ScanBatchFiles { param([bool]$CsvOnly) if(-not $CsvOnly){throw 'Expected CSV'}; $Paths[2],$Paths[0],$Paths[2] }
    function Invoke-ScanBatchReplays($Items) { }
    function Read-ScanBatchSource($Work,$Top) {
        $Work.Collector.Complete($Work.Record,$Top)
    }
    Export-MsDefenderScanBatch -Pick -CsvOnly -OutputPath $Folder
} $files $dest
$rows=@(Import-Csv -LiteralPath $selection.SummaryCsv -Delimiter ';')
Confirm-Picker (($rows.FileName -join ',') -ceq 'third.etl,alpha.etl,third.etl') 'selection retains order, repetitions and CSV mode'
if ($env:OS -eq 'Windows_NT' -and [Threading.Thread]::CurrentThread.GetApartmentState() -eq 'STA') {
    $form=& $module { New-ScanBatchPicker $false }
    try {
        $view=$form.Tag
        $list=$view.List
        $null=$list.Handle
        Confirm-Picker (-not $form.Visible -and $list.Items.Count -eq 0 -and -not $view.Accept.Enabled) 'empty and hidden by default'
        Confirm-Picker ($form.AllowDrop -and $form.AcceptButton -eq $view.Accept -and $form.CancelButton.DialogResult -eq 'Cancel') 'file drop and dialog keys'
        Confirm-Picker ($list.AccessibleName -and $view.Accept.Text -eq 'Create report') 'accessible HTML mode'
        $dropped=[Windows.Forms.DataObject]::new()
        $dropped.SetData([Windows.Forms.DataFormats]::FileDrop,$false,[string[]]@($files[1],$files[0],$files[1]))
        & $module {param($Window,$Data) Add-ScanBatchDrop $Window $Data} $form $dropped
        Confirm-Picker ($list.Items.Count -eq 3 -and $list.Items[0].Tag.Path -ceq $files[1] -and $view.Accept.Enabled) 'three dropped local files'
        Confirm-Picker ($view.Status.Text -like '*repeat*' -and $list.Items[2].SubItems[0].Text -ceq '3') 'duplicate reminder and row order'
        $invalid=[Windows.Forms.DataObject]::new()
        $invalid.SetData([Windows.Forms.DataFormats]::FileDrop,$false,[string[]]@($files[1],$files[3]))
        & $module {param($Window,$Data) Add-ScanBatchDrop $Window $Data} $form $invalid
        Confirm-Picker ($list.Items.Count -eq 3 -and $view.Status.Text -like '*No files added*') 'failed drop is atomic'
        $plain=[Windows.Forms.DataObject]::new()
        $plain.SetText('https://example.invalid/a.etl')
        & $module {param($Window,$Data) Add-ScanBatchDrop $Window $Data} $form $plain
        Confirm-Picker ($list.Items.Count -eq 3 -and $view.Status.Text -like '*local*') 'text is never a file drop'
        foreach($bad in '\\example.invalid\evidence\remote.etl','https://example.invalid/a.etl',$dir,(Join-Path $dir 'missing.etl')) {
            & $module {param($Window,$File) Add-ScanBatchFiles $Window @($File)} $form $bad
            Confirm-Picker ($list.Items.Count -eq 3 -and $view.Status.Text -like '*No files added*') 'reject non-local, missing or folder'
        }
        & $module {param($Window,$File) Add-ScanBatchFiles $Window (@($File)*126)} $form $files[0]
        Confirm-Picker ($list.Items.Count -eq 3 -and $view.Status.Text -like '*128*') 'whole-selection limit'
        & $module {param($Window) Edit-ScanBatchList $Window Up 1} $form
        Confirm-Picker ($list.Items[0].Tag.Path -ceq $files[0] -and $list.Items[0].Text -eq '1') 'move up'
        & $module {param($Window) Edit-ScanBatchList $Window Down 0} $form
        Confirm-Picker ($list.Items[1].Tag.Path -ceq $files[0] -and $list.Items[1].Text -eq '2') 'move down'
        & $module {param($Window) Edit-ScanBatchList $Window Remove 2} $form
        Confirm-Picker ($list.Items.Count -eq 2 -and $view.Status.Text -notlike '*repeat*') 'remove duplicate'
        & $module {param($Window) Edit-ScanBatchList $Window Clear -1} $form
        Confirm-Picker (-not $view.Accept.Enabled -and $list.Items.Count -eq 0) 'clear selection'
        $binding=[Reflection.BindingFlags]'NonPublic,Instance'
        $raised=[Windows.Forms.Control].GetMethod('OnDragEnter',$binding)
        $drop=[Windows.Forms.Control].GetMethod('OnDragDrop',$binding)
        $drag=[Windows.Forms.DragEventArgs]::new($dropped,0,5,5,[Windows.Forms.DragDropEffects]::Copy,[Windows.Forms.DragDropEffects]::None)
        $null=$raised.Invoke($form,@($drag))
        Confirm-Picker ($drag.Effect -eq 'Copy') 'drag offers copy only'
        $badDrag=[Windows.Forms.DragEventArgs]::new($dropped,0,5,5,[Windows.Forms.DragDropEffects]::Move,[Windows.Forms.DragDropEffects]::None)
        $null=$raised.Invoke($list,@($badDrag))
        Confirm-Picker ($badDrag.Effect -eq 'None') 'move is never offered'
        $null=$drop.Invoke($view.Empty,@($drag))
        Confirm-Picker ($list.Items.Count -eq 3) 'drop target event'
        $null=$drop.Invoke($list,@($drag))
        Confirm-Picker ($list.Items.Count -eq 6) 'recording list drop event'
        $list.Items[0].Selected=$true
        $press=[Windows.Forms.KeyEventArgs]::new([Windows.Forms.Keys]::Delete)
        $null=[Windows.Forms.Control].GetMethod('OnKeyDown',$binding).Invoke($list,@($press))
        Confirm-Picker ($press.SuppressKeyPress -and $list.Items.Count -eq 5) 'delete key changes selection only'
        $null=[Windows.Forms.Button].GetMethod('OnClick',$binding).Invoke($view.Clear,@([EventArgs]::Empty))
        Confirm-Picker ($list.Items.Count -eq 0 -and -not $view.Accept.Enabled) 'clear through click handler'
        Confirm-Picker ([IO.File]::Exists($files[1])) 'keyboard and buttons preserve files'
        & $module {param($Window,$File) Add-ScanBatchFiles $Window (@($File)*128)} $form $files[2]
        Confirm-Picker ($list.Items.Count -eq 128 -and $view.Accept.Enabled) '128 selections allowed'
        $form.Size=$form.MinimumSize
        $form.PerformLayout()
        Confirm-Picker ($list.Width -gt 350 -and $list.Height -gt 94 -and $view.Accept.Bottom -le $form.ClientSize.Height) 'controls fit minimum size'
    } finally { $form.Dispose() }
    $form=& $module {New-ScanBatchPicker $true}
    try {Confirm-Picker ($form.Tag.Accept.Text -eq 'Export CSV') 'CSV mode'}
    finally { $form.Dispose() }
}
Write-Host "[PASS] $checks recording picker checks."
