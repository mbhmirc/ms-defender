# Windows-only presentation. Load Forms on explicit selection, never on import.
function Resolve-ScanBatchSource([string]$Path) {
    $source=Resolve-LocalEvidencePath -Path $Path -InputFile
    if ([IO.Path]::GetExtension($source) -ine '.etl') { throw 'Expected a local ETL file.' }
    $file=[IO.FileInfo]::new($source)
    if (-not $file.Exists -or $file.Length -le 0 -or $file.Length -gt 2GB) {throw 'Provide a nonempty ETL of up to 2 GiB.'}
    $file
}

function Update-ScanBatchList($Window,[switch]$SelectionOnly) {
    $view=$Window.Tag
    $list=$view.List
    $count=$list.Items.Count
    $index=if ($list.SelectedIndices.Count -eq 1){ $list.SelectedIndices[0] }else{-1}
    $view.Up.Enabled=$index -gt 0
    $view.Down.Enabled=$index -ge 0 -and $index -lt ($count-1)
    $view.Remove.Enabled=$index -ge 0
    if ($SelectionOnly) {return}
    $view.Empty.Visible=$count -eq 0
    $list.Visible=$count -gt 0
    $view.Clear.Enabled=$count -gt 0
    $view.Accept.Enabled=$count -gt 0
    $view.Add.Enabled=$count -lt 128
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for ($i=0;$i -lt $count;$i++) {
        $row=$list.Items[$i]
        $row.Text=[string]($i+1)
        $null=$seen.Add($row.Tag.Path)
    }
    $view.Status.ForeColor=[Drawing.Color]::FromArgb(55,78,106)
    if (-not $count) { $view.Status.Text='No recordings selected. Add local .etl files to start.' }
    elseif ($count -gt $seen.Count) { $view.Status.Text="$count of 128 inputs. Repeated files stay in the list." }
    elseif ($count -eq 1) { $view.Status.Text='1 recording selected. Add a second recording to compare.' }
    else { $view.Status.Text="$count of 128 inputs. The first recording with matched scans is the starting baseline." }
}

function Set-ScanBatchNotice($Window,[string]$Message) {
    $Window.Tag.Status.ForeColor=[Drawing.Color]::FromArgb(164,51,28)
    $Window.Tag.Status.Text=$Message
}

function Add-ScanBatchFiles($Window,[string[]]$Paths) {
    $list=$Window.Tag.List
    if ($null -eq $Paths -or $Paths.Count -eq 0) {return}
    if ($Paths.Count -gt (128-$list.Items.Count)) {
        Set-ScanBatchNotice $Window 'No files added. Select at most 128 recordings in total.'
        return
    }
    # The whole drop must pass the same guard as the command line.
    try {
        $pending=@(foreach($path in $Paths) {
            $file=Resolve-ScanBatchSource $path
            $size=if ($file.Length -lt 1MB) { '{0:N0} bytes' -f $file.Length } else { '{0:N2} MiB' -f ($file.Length/1MB) }
            $item=[Windows.Forms.ListViewItem]::new([string[]]@('',$file.Name,$size,$file.DirectoryName))
            $item.Tag=[pscustomobject]@{Path=$file.FullName}
            $item.ToolTipText=$file.FullName
            $item
        })
    } catch {
        Set-ScanBatchNotice $Window 'No files added. Use local, nonempty .etl files up to 2 GiB each, outside sync folders.'
        return
    }
    $index=$list.Items.Count
    $list.BeginUpdate()
    try { $list.Items.AddRange([Windows.Forms.ListViewItem[]]$pending) }
    finally { $list.EndUpdate() }
    $list.Items[$index].Selected=$true
    $list.Items[$index].Focused=$true
    $list.EnsureVisible($index)
    Update-ScanBatchList $Window
}

function Add-ScanBatchDrop($Window,$Data) {
    $kind=[Windows.Forms.DataFormats]::FileDrop
    try {
        if ($Data.GetDataPresent($kind,$false)) {
            $paths=$Data.GetData($kind,$false)
            if ($paths -is [string[]] -and $paths.Length) {
                Add-ScanBatchFiles $Window $paths
                return
            }
        }
    } catch { }
    Set-ScanBatchNotice $Window 'No files added. Drop local .etl files or choose Add recordings.'
}

function Edit-ScanBatchList($Window,[ValidateSet('Up','Down','Remove','Clear')][string]$Action,[int]$Index) {
    $list=$Window.Tag.List
    if ($Action -eq 'Clear') {
        $list.Items.Clear()
        Update-ScanBatchList $Window
        return
    }
    if ($Index -lt 0 -or $Index -ge $list.Items.Count) {return}
    $next=switch ($Action) {
        Up {$Index-1}
        Down {$Index+1}
        Remove {$Index}
    }
    if ($next -lt 0 -or $next -ge $list.Items.Count) {return}
    $list.BeginUpdate()
    try {
        $row=$list.Items[$Index]
        $list.Items.RemoveAt($Index)
        if ($Action -ne 'Remove') { $null=$list.Items.Insert($next,$row) }
    } finally { $list.EndUpdate() }
    if ($list.Items.Count) {
        $next=[Math]::Min([int]$next,$list.Items.Count-1)
        $list.Items[$next].Selected=$true
        $list.Items[$next].Focused=$true
        $list.EnsureVisible($next)
    }
    Update-ScanBatchList $Window
}

function Show-ScanBatchFileDialog($Window) {
    $picker=[Windows.Forms.OpenFileDialog]::new()
    try {
        $picker.Title='Add local ETL recordings'
        $picker.Filter='Windows trace recordings (*.etl)|*.etl'
        $picker.Multiselect=$true
        $picker.RestoreDirectory=$true
        $picker.DereferenceLinks=$false
        $picker.CheckFileExists=$true
        if ($picker.PSObject.Properties['AddToRecent']) { $picker.AddToRecent=$false }
        if ($picker.ShowDialog($Window) -eq 'OK') { Add-ScanBatchFiles $Window $picker.FileNames }
    } finally { $picker.Dispose() }
}

function New-ScanBatchButton([string]$Name,[int]$X,[int]$Y,[int]$Width,[switch]$Primary) {
    $b=[Windows.Forms.Button]::new()
    $b.Text=$Name
    $b.AccessibleName=$Name
    $b.SetBounds($X,$Y,$Width,36)
    $b.FlatStyle='Flat'
    $b.Cursor=[Windows.Forms.Cursors]::Hand
    $b.Add_EnabledChanged({
        param($sender,$event)
        $sender.BackColor=if (-not $sender.Enabled) { [Drawing.Color]::FromArgb(225,232,243) }
            elseif ($sender.DialogResult -eq 'OK') { [Drawing.Color]::FromArgb(33,88,198) }
            else { [Drawing.Color]::White }
    })
    $b.BackColor=[Drawing.Color]::White
    $b.ForeColor=[Drawing.Color]::FromArgb(32,59,101)
    $b.FlatAppearance.BorderColor=[Drawing.Color]::FromArgb(197,208,225)
    $b.FlatAppearance.MouseOverBackColor=[Drawing.Color]::FromArgb(231,239,254)
    if ($Primary) {
        $b.ForeColor=[Drawing.Color]::White
        $b.BackColor=[Drawing.Color]::FromArgb(33,88,198)
        $b.FlatAppearance.BorderSize=0
        $b.FlatAppearance.MouseOverBackColor=[Drawing.Color]::FromArgb(21,69,166)
    }
    $b
}

function New-ScanBatchPicker([bool]$CsvOnly) {
    Add-Type -AssemblyName System.Windows.Forms,System.Drawing
    $form=[Windows.Forms.Form]::new()
    try {
        $form.SuspendLayout()
        $form.Text='Defender 2.0  |  Recording comparison'
        $form.StartPosition='CenterScreen'
        $form.AutoScaleDimensions=[Drawing.SizeF]::new(96,96)
        $form.AutoScaleMode='Dpi'
        $form.ClientSize=[Drawing.Size]::new(840,540)
        $form.MinimumSize=[Drawing.Size]::new(758,492)
        $form.BackColor=[Drawing.Color]::FromArgb(242,246,252)
        $form.ForeColor=[Drawing.Color]::FromArgb(17,34,60)
        $form.Font=[Drawing.Font]::new('Segoe UI',10)
        $form.ShowIcon=$false
        $title=[Windows.Forms.Label]::new()
        $title.Text='Compare recordings'
        $title.SetBounds(21,17,465,40)
        $title.Font=[Drawing.Font]::new('Segoe UI Semibold',18)
        $hint=[Windows.Forms.Label]::new()
        $hint.Text='Drop local .etl files here or choose Add recordings. Each file keeps its place in the report.'
        $hint.SetBounds(23,61,792,31)
        $hint.ForeColor=[Drawing.Color]::FromArgb(55,78,106)
        $hint.Anchor='Top,Left,Right'
        $add=New-ScanBatchButton 'Add recordings' 658 21 158
        $add.Anchor='Top,Right'
        $list=[Windows.Forms.ListView]::new()
        $list.AccessibleName='Selected recordings in input order'
        $list.SetBounds(24,98,792,263)
        $list.Anchor='Top,Left,Bottom,Right'
        $list.HeaderStyle='Nonclickable'
        $list.FullRowSelect=$true
        $list.HideSelection=$false
        $list.MultiSelect=$false
        $list.ShowItemToolTips=$true
        $list.BorderStyle='FixedSingle'
        $list.View='Details'
        $list.ForeColor=$form.ForeColor
        $null=$list.Columns.Add('Input',58)
        $null=$list.Columns.Add('Recording',205)
        $null=$list.Columns.Add('Size',116,[Windows.Forms.HorizontalAlignment]::Right)
        $null=$list.Columns.Add('Folder',382)
        $empty=[Windows.Forms.Label]::new()
        $empty.SetBounds(24,98,792,263)
        $empty.Anchor='Top,Left,Bottom,Right'
        $empty.Text="Drop ETL recordings here"+[Environment]::NewLine+"1 to 128 local files, up to 2 GiB each"
        $empty.TextAlign='MiddleCenter'
        $empty.Font=[Drawing.Font]::new('Segoe UI',12)
        $empty.ForeColor=[Drawing.Color]::FromArgb(45,76,125)
        $empty.BackColor=[Drawing.Color]::White
        $list.Add_SizeChanged({
            param($sender,$event)
            if ($sender.Columns.Count -eq 4) {
                $available=$sender.ClientSize.Width-$sender.Columns[0].Width-$sender.Columns[1].Width-$sender.Columns[2].Width-20
                $sender.Columns[3].Width=[Math]::Max(180,$available)
            }
        })
        $up=New-ScanBatchButton 'Move up' 24 375 105
        $down=New-ScanBatchButton 'Move down' 137 375 112
        $remove=New-ScanBatchButton 'Remove' 257 375 100
        $clear=New-ScanBatchButton 'Clear list' 365 375 100
        $status=[Windows.Forms.Label]::new()
        $status.SetBounds(22,423,794,32)
        $status.Anchor='Bottom,Left,Right'
        $status.AccessibleName='Selection status'
        $privacy=[Windows.Forms.Label]::new()
        $privacy.Text='Local replay only. No live scan or policy changes.'
        $privacy.SetBounds(22,478,416,30)
        $privacy.ForeColor=[Drawing.Color]::FromArgb(55,78,106)
        $privacy.Anchor='Bottom,Left'
        $caption=if ($CsvOnly) { 'Export CSV' } else { 'Create report' }
        $accept=New-ScanBatchButton $caption 658 470 158 -Primary
        $cancel=New-ScanBatchButton 'Cancel' 542 470 106
        $accept.Anchor='Bottom,Right'
        $cancel.Anchor='Bottom,Right'
        $cancel.DialogResult='Cancel'
        $accept.DialogResult='OK'
        $form.AcceptButton=$accept
        $form.CancelButton=$cancel
        $form.Tag=[pscustomobject]@{
            List=$list;Empty=$empty;Add=$add;Clear=$clear;Remove=$remove;Up=$up;Down=$down;Accept=$accept;Status=$status
        }
        foreach ($b in $up,$down,$remove,$clear) {
            $b.Anchor='Bottom,Left'
            $b.Add_Click({
                param($sender,$event)
                $owner=$sender.FindForm()
                $control=$owner.Tag.List
                $index=if ($control.SelectedIndices.Count -eq 1){ $control.SelectedIndices[0] }else{-1}
                Edit-ScanBatchList $owner $sender.Tag $index
            })
        }
        $up.Tag='Up'
        $down.Tag='Down'
        $remove.Tag='Remove'
        $clear.Tag='Clear'
        $add.Add_Click({param($sender,$event) Show-ScanBatchFileDialog $sender.FindForm()})
        $list.Add_SelectedIndexChanged({
            param($sender,$event)
            $owner=$sender.FindForm()
            if ($null -ne $owner -and -not $owner.Disposing) { Update-ScanBatchList $owner -SelectionOnly }
        })
        $list.Add_KeyDown({
            param($sender,$event)
            if ($event.KeyCode -eq 'Delete' -and $sender.SelectedIndices.Count -eq 1) {
                $event.SuppressKeyPress=$true
                Edit-ScanBatchList $sender.FindForm() Remove $sender.SelectedIndices[0]
            }
        })
        foreach ($target in $form,$list,$empty) {
            $target.AllowDrop=$true
            $target.Add_DragEnter({
                param($sender,$event)
                $event.Effect='None'
                try {
                    if (($event.AllowedEffect -band [Windows.Forms.DragDropEffects]::Copy) -and
                        $event.Data.GetDataPresent([Windows.Forms.DataFormats]::FileDrop,$false)) { $event.Effect='Copy' }
                } catch { $event.Effect='None' }
            })
            $target.Add_DragDrop({
                param($sender,$event)
                if ($event.AllowedEffect -band [Windows.Forms.DragDropEffects]::Copy) {
                    Add-ScanBatchDrop $sender.FindForm() $event.Data
                }
            })
        }
        $form.Controls.AddRange([Windows.Forms.Control[]]@($title,$hint,$add,$list,$empty,$up,$down,$remove,$clear,$status,$privacy,$accept,$cancel))
        Update-ScanBatchList $form
        $form.ResumeLayout($true)
        $form
    } catch { $form.Dispose();throw }
}

function Select-ScanBatchFiles([bool]$CsvOnly) {
    if (-not [Environment]::UserInteractive -or [Threading.Thread]::CurrentThread.GetApartmentState() -ne 'STA') {
        throw 'Use -Path for unattended or MTA sessions, or open a Windows desktop PowerShell session with -STA.'
    }
    $form=New-ScanBatchPicker $CsvOnly
    try {
        if ($form.ShowDialog() -eq 'OK') {
            foreach ($item in $form.Tag.List.Items) { $item.Tag.Path }
        }
    } finally { $form.Dispose() }
}
