# cso_ak.ps1 - t0 - 2026
# powershell script to help obfuscation of cobalt strike artifact kit files (c - .dll and .exe)
$RootFolder = Read-Host "Enter the root folder to process"
$DefinitionFile = Join-Path $PSScriptRoot "code_replacements.txt"

if (-not (Test-Path $RootFolder -PathType Container)) {
    Write-Host "Root folder not found." -ForegroundColor Red
    exit
}

if (-not (Test-Path $DefinitionFile -PathType Leaf)) {
    Write-Host "Replacements.txt not found in script folder." -ForegroundColor Red
    exit
}

$Definitions = @()
$CurrentFile = $null
$SearchBlock = $null
$ReplacementBlock = $null
$Section = ""

$Lines = [System.IO.File]::ReadAllLines($DefinitionFile)

foreach ($Line in $Lines) {

    if ($Line -match '^FILE:\s*(.+)$') {
        $CurrentFile = $Matches[1].Trim()
        $SearchBlock = $null
        $ReplacementBlock = $null
        $Section = ""
    }
    elseif ($Line -eq "SEARCH BLOCK:") {
        $SearchBlock = ""
        $ReplacementBlock = $null
        $Section = "SEARCH"
    }
    elseif ($Line -eq "REPLACEMENT BLOCK:") {
        $ReplacementBlock = ""
        $Section = "REPLACEMENT"
    }
    elseif ($Line -match '^={10,}$') {
        if ($CurrentFile -and $null -ne $SearchBlock -and $null -ne $ReplacementBlock) {
            $Definitions += [PSCustomObject]@{
                File        = $CurrentFile
                Search      = $SearchBlock
                Replacement = $ReplacementBlock
            }
        }

        $CurrentFile = $null
        $SearchBlock = $null
        $ReplacementBlock = $null
        $Section = ""
    }
    elseif ($Section -eq "SEARCH") {
        $SearchBlock += $Line + "`n"
    }
    elseif ($Section -eq "REPLACEMENT") {
        $ReplacementBlock += $Line + "`n"
    }
}

if ($CurrentFile -and $null -ne $SearchBlock -and $null -ne $ReplacementBlock) {
    $Definitions += [PSCustomObject]@{
        File        = $CurrentFile
        Search      = $SearchBlock
        Replacement = $ReplacementBlock
    }
}

foreach ($Definition in $Definitions) {
    $Definition.Search = $Definition.Search.TrimEnd("`n")
    $Definition.Replacement = $Definition.Replacement.TrimEnd("`n")
}

$FilesFound = 0
$FilesModified = 0
$FilesSkipped = 0
$TotalReplacements = 0
$MissingPatterns = 0

$TargetFiles = $Definitions.File | Sort-Object -Unique

foreach ($FileName in $TargetFiles) {
    $Files = Get-ChildItem -Path $RootFolder -Filter $FileName -File -Recurse
    foreach ($File in $Files) {
        $FilesFound++
        Write-Host "`nProcessing: $($File.FullName)" -ForegroundColor Cyan
        $Content = [System.IO.File]::ReadAllText($File.FullName)
        $NewContent = $Content
        $FileReplacementCount = 0

        foreach ($Definition in $Definitions | Where-Object { $_.File -eq $FileName }) {
            $Search = $Definition.Search
            $Replacement = $Definition.Replacement
            if ($Content.Contains("`r`n")) {
                $Search = $Search.Replace("`n", "`r`n")
                $Replacement = $Replacement.Replace("`n", "`r`n")
            }
            $Count = 0
            $Position = 0

            while (($Position = $NewContent.IndexOf(
                $Search,
                $Position,
                [System.StringComparison]::Ordinal
            )) -ge 0) {
                $Count++
                $Position += $Search.Length
            }

            Write-Host "  Search block: $Count occurrence(s)"
            if ($Count -eq 0) {
                Write-Host "  NOT FOUND" -ForegroundColor Yellow
                $MissingPatterns++
                continue
            }
            $NewContent = $NewContent.Replace($Search, $Replacement)
            $FileReplacementCount += $Count
            Write-Host "  Replacements performed: $Count" -ForegroundColor Green
        }

        if ($NewContent -ne $Content) {
            $BackupFile = $File.FullName + ".bak"
            if (Test-Path $BackupFile) {
                Write-Host "  Backup already exists. File skipped!" -ForegroundColor Red
                $FilesSkipped++
                continue
            }
            Copy-Item -LiteralPath $File.FullName -Destination $BackupFile

            [System.IO.File]::WriteAllText(
                $File.FullName,
                $NewContent,
                [System.Text.Encoding]::Default
            )
            $FilesModified++
            $TotalReplacements += $FileReplacementCount
            Write-Host "  Backup created: $BackupFile" -ForegroundColor Green
            Write-Host "  File modified successfully." -ForegroundColor Green
        }
        else {
            Write-Host "  No changes required."
        }
    }
}

# Final report.
Write-Host "`n========================================"
Write-Host "              SUMMARY"
Write-Host "========================================"
Write-Host "Files found:          $FilesFound"
Write-Host "Files modified:       $FilesModified"
Write-Host "Files skipped:        $FilesSkipped"
Write-Host "Total replacements:   $TotalReplacements"
Write-Host "Missing patterns:     $MissingPatterns"
Write-Host "`nFinished."
