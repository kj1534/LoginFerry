Unicode true
!include "LogicLib.nsh"
!include "FileFunc.nsh"
!include "WordFunc.nsh"
!include "x64.nsh"

!ifndef VERSION
  !error "VERSION is required"
!endif
!ifndef PAYLOAD
  !error "PAYLOAD is required"
!endif
!ifndef OUTFILE
  !error "OUTFILE is required"
!endif
!ifndef APPICON
  !error "APPICON is required"
!endif

!ifdef LF_FIXTURE_ROOT
  !ifndef LF_FIXTURE_KEY
    !error "Synthetic fixture requires an isolated registry key"
  !endif
  !define LF_REGKEY "${LF_FIXTURE_KEY}"
!else
  !ifdef LF_FIXTURE_KEY
    !error "Fixture registry key cannot be supplied without a fixture root"
  !endif
  !ifdef LF_FIXTURE_FAIL_ACTIVATE
    !error "Failure injection is fixture-only"
  !endif
  !define LF_REGKEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\LoginFerry"
!endif

Name "LoginFerry"
OutFile "${OUTFILE}"
InstallDir "$LOCALAPPDATA\Programs\LoginFerry"
RequestExecutionLevel user
ManifestDPIAware true
CRCCheck force
SetCompressor /SOLID lzma
AllowSkipFiles off
ShowInstDetails show
ShowUninstDetails show
Icon "${APPICON}"
UninstallIcon "${APPICON}"
VIProductVersion "${VERSION}.0"
VIAddVersionKey "ProductName" "LoginFerry"
VIAddVersionKey "FileDescription" "LoginFerry Installer"
VIAddVersionKey "FileVersion" "${VERSION}"
VIAddVersionKey "ProductVersion" "${VERSION}"
VIAddVersionKey "LegalCopyright" "LoginFerry contributors"
Page instfiles
UninstPage instfiles

Var Shortcut
Var InstallerLock
Var LockA
Var LockB
Var LockC
Var Tree
Var TreeVersion
Var TreeOk
Var HasConfig
Var DeletePath
Var DeleteHandles
Var DeleteStatus
Var CheckPath
Var CheckKind
Var ExpectedCount
Var Count
Var FindHandle
Var Entry
Var OldVersion
Var PreviousVersion
Var IsUpdate
Var NewShortcut
Var WasRenamed
Var ErrorText
Var Attempts

!macro InitPaths
  SetShellVarContext current
  SetRegView 64
  ; Never honor a runtime /D override, including in the uninstaller.
  !ifdef LF_FIXTURE_ROOT
    StrCpy $INSTDIR "${LF_FIXTURE_ROOT}"
    StrCpy $Shortcut "$INSTDIR\LoginFerry.lnk"
  !else
    StrCpy $INSTDIR "$LOCALAPPDATA\Programs\LoginFerry"
    StrCpy $Shortcut "$SMPROGRAMS\LoginFerry.lnk"
  !endif
!macroend

!macro CheckFile Prefix Path Fail
  StrCpy $CheckPath "${Path}"
  Call ${Prefix}CheckPath
  StrCmp $CheckKind "file" +2
    Goto ${Fail}
!macroend

!macro CheckDir Prefix Path Fail
  StrCpy $CheckPath "${Path}"
  Call ${Prefix}CheckPath
  StrCmp $CheckKind "dir" +2
    Goto ${Fail}
!macroend

!macro CheckCount Prefix Path Number Fail
  StrCpy $CheckPath "${Path}"
  StrCpy $ExpectedCount "${Number}"
  Call ${Prefix}CountEntries
  StrCmp $Count $ExpectedCount +2
    Goto ${Fail}
!macroend

!macro DeleteLock Prefix Path Fail
  StrCpy $DeletePath "${Path}"
  Call ${Prefix}OpenDeleteLock
  StrCmp $TreeOk 1 +2
    Goto ${Fail}
!macroend

!macro DeleteChecked Path Fail
  ; NSIS Delete can enumerate with incompatible access; these exact paths
  ; have already been validated and locked. Use the direct Win32 delete.
  System::Call 'kernel32::DeleteFileW(w "${Path}") i.r0'
  StrCmp $0 0 ${Fail}
!macroend

; Duplicate only the common subroutines required by the standalone uninstaller.
!macro Common Prefix
Function ${Prefix}CheckPath
  ; No traversal or recursive deletion through junctions/symlinks.
  System::Call 'kernel32::GetFileAttributesW(w "$CheckPath") i.r0 ?e'
  Pop $1
  StrCpy $CheckKind "unsafe"
  IntCmp $0 -1 0 attributes attributes
  StrCmp $1 2 missing
  StrCmp $1 3 missing
  Return
missing:
  StrCpy $CheckKind "missing"
  Return
attributes:
  IntOp $1 $0 & 0x400
  IntCmp $1 0 0 done done
  IntOp $1 $0 & 0x10
  IntCmp $1 0 0 dir dir
  StrCpy $CheckKind "file"
  Return
dir:
  StrCpy $CheckKind "dir"
done:
FunctionEnd

Function ${Prefix}CountEntries
  StrCpy $Count 0
  ClearErrors
  FindFirst $FindHandle $Entry "$CheckPath\*"
  IfErrors no_open
loop:
  StrCmp $Entry "." next
  StrCmp $Entry ".." next
  IntOp $Count $Count + 1
next:
  ClearErrors
  FindNext $FindHandle $Entry
  IfErrors closed loop
closed:
  FindClose $FindHandle
  Return
no_open:
  StrCpy $Count -1
FunctionEnd

Function ${Prefix}ValidateVersion
  ; Strict stable version; no slash, traversal, or unbounded text from disk.
  StrLen $0 $TreeVersion
  IntCmp $0 5 0 bad 0
  IntCmp $0 17 0 0 bad
  StrCpy $1 0 ; offset
  StrCpy $2 0 ; dots
  StrCpy $3 0 ; digits in component
again:
  StrCpy $4 $TreeVersion 1 $1
  StrCmp $4 "" end_version
  StrCmp $4 "." dot
  StrCmp $4 "0" digit
  StrCmp $4 "1" digit
  StrCmp $4 "2" digit
  StrCmp $4 "3" digit
  StrCmp $4 "4" digit
  StrCmp $4 "5" digit
  StrCmp $4 "6" digit
  StrCmp $4 "7" digit
  StrCmp $4 "8" digit
  StrCmp $4 "9" digit bad
digit:
  IntOp $3 $3 + 1
  IntCmp $3 5 0 0 bad
  Goto advance
dot:
  IntCmp $3 0 bad 0 0
  IntOp $2 $2 + 1
  IntCmp $2 2 0 0 bad
  StrCpy $3 0
advance:
  IntOp $1 $1 + 1
  Goto again
end_version:
  IntCmp $3 0 bad 0 0
  IntCmp $2 2 valid bad bad
valid:
  StrCpy $TreeOk 1
  Return
bad:
  StrCpy $TreeOk 0
FunctionEnd

Function ${Prefix}ValidateTree
  StrCpy $HasConfig 0
  StrCpy $TreeOk 0
  StrCpy $TreeVersion ""
  !insertmacro CheckDir "${Prefix}" "$Tree" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\install-kind.txt" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\version.txt" invalid
  ClearErrors
  FileOpen $0 "$Tree\install-kind.txt" r
  IfErrors invalid
  FileRead $0 $1
  FileClose $0
  StrCmp $1 "loginferry-nsis-v1" 0 invalid
  ClearErrors
  FileOpen $0 "$Tree\version.txt" r
  IfErrors invalid
  FileRead $0 $TreeVersion
  FileClose $0
  Call ${Prefix}ValidateVersion
  StrCmp $TreeOk 1 0 invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\account-switcher-desktop.exe" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\acct.exe" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\acct-scheduled.exe" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\uninstall.exe" invalid
  !insertmacro CheckDir "${Prefix}" "$Tree\licenses" invalid
  !insertmacro CheckDir "${Prefix}" "$Tree\offline" invalid
  !insertmacro CheckDir "${Prefix}" "$Tree\offline\$TreeVersion" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\licenses\LICENSE" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\licenses\THIRD-PARTY-NOTICES.txt" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\licenses\THIRD-PARTY-MANIFEST.json" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\licenses\Rust-Windows-LICENSE.html" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\licenses\Rust-Linux-LICENSE.html" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\offline\$TreeVersion\acct-x86_64-pc-windows-msvc.zip" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\offline\$TreeVersion\acct-x86_64-unknown-linux-musl.tar.gz" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\offline\$TreeVersion\acct-aarch64-unknown-linux-musl.tar.gz" invalid
  !insertmacro CheckFile "${Prefix}" "$Tree\offline\$TreeVersion\SHA256SUMS.txt" invalid
  !insertmacro CheckCount "${Prefix}" "$Tree\licenses" 5 invalid
  !insertmacro CheckCount "${Prefix}" "$Tree\offline" 1 invalid
  !insertmacro CheckCount "${Prefix}" "$Tree\offline\$TreeVersion" 4 invalid
  StrCpy $CheckPath "$Tree\update-config.json"
  Call ${Prefix}CheckPath
  StrCmp $CheckKind "file" with_config
  StrCmp $CheckKind "missing" 0 invalid
  !insertmacro CheckCount "${Prefix}" "$Tree" 8 invalid
  Goto valid
with_config:
  StrCpy $HasConfig 1
  !insertmacro CheckCount "${Prefix}" "$Tree" 9 invalid
valid:
  StrCpy $TreeOk 1
  Return
invalid:
  StrCpy $TreeOk 0
FunctionEnd

Function ${Prefix}ReleaseLocks
  StrCmp $LockA "-1" +2
    System::Call 'kernel32::CloseHandle(p $LockA)'
  StrCmp $LockB "-1" +2
    System::Call 'kernel32::CloseHandle(p $LockB)'
  StrCmp $LockC "-1" +2
    System::Call 'kernel32::CloseHandle(p $LockC)'
  StrCpy $LockA "-1"
  StrCpy $LockB "-1"
  StrCpy $LockC "-1"
FunctionEnd

Function ${Prefix}TryLocks
  ; Exclusive write access rejects a loaded executable image or active file
  ; handle. Keep all three open until the directory is no longer accessible.
  StrCpy $LockA "-1"
  StrCpy $LockB "-1"
  StrCpy $LockC "-1"
  System::Call 'kernel32::CreateFileW(w "$Tree\account-switcher-desktop.exe",i 0xC0000000,i 0,p 0,i 3,i 0x80,p 0)p.r0'
  StrCpy $LockA $0
  StrCmp $LockA "-1" blocked
  System::Call 'kernel32::CreateFileW(w "$Tree\acct.exe",i 0xC0000000,i 0,p 0,i 3,i 0x80,p 0)p.r0'
  StrCpy $LockB $0
  StrCmp $LockB "-1" blocked
  System::Call 'kernel32::CreateFileW(w "$Tree\acct-scheduled.exe",i 0xC0000000,i 0,p 0,i 3,i 0x80,p 0)p.r0'
  StrCpy $LockC $0
  StrCmp $LockC "-1" blocked
  StrCpy $TreeOk 1
  Return
blocked:
  Call ${Prefix}ReleaseLocks
  StrCpy $TreeOk 0
FunctionEnd

Function ${Prefix}OpenDeleteLock
  ; DELETE + share-delete only both verifies deletion permission and excludes
  ; new incompatible readers/writers before a known tree is removed.
  System::Call 'kernel32::GetFileAttributesW(w "$DeletePath") i.r0'
  IntCmp $0 -1 blocked 0 0
  IntOp $1 $0 & 0x400
  IntCmp $1 0 0 blocked blocked
  IntOp $1 $0 & 0x10
  IntCmp $1 0 0 open open
  IntOp $1 $0 & 1
  IntCmp $1 0 0 blocked blocked
open:
  ; OPEN_REPARSE_POINT | BACKUP_SEMANTICS handles both ordinary files and dirs.
  System::Call 'kernel32::CreateFileW(w "$DeletePath",i 0x10000,i 4,p 0,i 3,i 0x02200000,p 0)p.r0'
  StrCmp $0 "-1" blocked
  Push $0
  IntOp $DeleteHandles $DeleteHandles + 1
  StrCpy $TreeOk 1
  Return
blocked:
  StrCpy $TreeOk 0
FunctionEnd

Function ${Prefix}ReleaseDeleteLocks
loop:
  IntCmp $DeleteHandles 0 done done 0
  Pop $0
  System::Call 'kernel32::CloseHandle(p r0)'
  IntOp $DeleteHandles $DeleteHandles - 1
  Goto loop
done:
FunctionEnd

Function ${Prefix}AcquireDeleteTree
  StrCpy $DeleteHandles 0
  StrCpy $DeleteStatus "invalid"
  Call ${Prefix}ValidateTree
  StrCmp $TreeOk 1 0 done
  StrCpy $DeleteStatus "blocked"
  !insertmacro DeleteLock "${Prefix}" "$Tree" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\licenses" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\offline" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\offline\$TreeVersion" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\account-switcher-desktop.exe" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\acct.exe" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\acct-scheduled.exe" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\uninstall.exe" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\install-kind.txt" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\version.txt" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\licenses\LICENSE" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\licenses\THIRD-PARTY-NOTICES.txt" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\licenses\THIRD-PARTY-MANIFEST.json" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\licenses\Rust-Windows-LICENSE.html" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\licenses\Rust-Linux-LICENSE.html" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\offline\$TreeVersion\acct-x86_64-pc-windows-msvc.zip" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\offline\$TreeVersion\acct-x86_64-unknown-linux-musl.tar.gz" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\offline\$TreeVersion\acct-aarch64-unknown-linux-musl.tar.gz" blocked
  !insertmacro DeleteLock "${Prefix}" "$Tree\offline\$TreeVersion\SHA256SUMS.txt" blocked
  StrCmp $HasConfig 1 0 ready
  !insertmacro DeleteLock "${Prefix}" "$Tree\update-config.json" blocked
ready:
  StrCpy $DeleteStatus "ready"
  StrCpy $TreeOk 1
  Return
blocked:
  Call ${Prefix}ReleaseDeleteLocks
  StrCpy $TreeOk 0
done:
FunctionEnd

Function ${Prefix}RemoveTree
  ; Never delete the first file until *all* known files/dirs passed preflight.
  ; No recursive deletion, no incomplete or unrecognized tree is assumed ours.
  Call ${Prefix}AcquireDeleteTree
  StrCmp $TreeOk 1 0 done
  StrCpy $DeleteStatus "partial"
  !insertmacro DeleteChecked "$Tree\offline\$TreeVersion\acct-x86_64-pc-windows-msvc.zip" partial
  !insertmacro DeleteChecked "$Tree\offline\$TreeVersion\acct-x86_64-unknown-linux-musl.tar.gz" partial
  !insertmacro DeleteChecked "$Tree\offline\$TreeVersion\acct-aarch64-unknown-linux-musl.tar.gz" partial
  !insertmacro DeleteChecked "$Tree\offline\$TreeVersion\SHA256SUMS.txt" partial
  !insertmacro DeleteChecked "$Tree\licenses\LICENSE" partial
  !insertmacro DeleteChecked "$Tree\licenses\THIRD-PARTY-NOTICES.txt" partial
  !insertmacro DeleteChecked "$Tree\licenses\THIRD-PARTY-MANIFEST.json" partial
  !insertmacro DeleteChecked "$Tree\licenses\Rust-Windows-LICENSE.html" partial
  !insertmacro DeleteChecked "$Tree\licenses\Rust-Linux-LICENSE.html" partial
  StrCmp $HasConfig 1 0 binaries
  !insertmacro DeleteChecked "$Tree\update-config.json" partial
binaries:
  !insertmacro DeleteChecked "$Tree\account-switcher-desktop.exe" partial
  !insertmacro DeleteChecked "$Tree\acct.exe" partial
  !insertmacro DeleteChecked "$Tree\acct-scheduled.exe" partial
  ; Release delete-pending handles before removing their parent directories.
  ; Preserve ownership/version marker and uninstaller until payload/dirs finish.
  Call ${Prefix}ReleaseDeleteLocks
  ClearErrors
  RMDir "$Tree\offline\$TreeVersion"
  IfErrors partial
  ClearErrors
  RMDir "$Tree\offline"
  IfErrors partial
  ClearErrors
  RMDir "$Tree\licenses"
  IfErrors partial
  !insertmacro CheckCount "${Prefix}" "$Tree" 3 partial
  !insertmacro DeleteLock "${Prefix}" "$Tree\uninstall.exe" partial
  !insertmacro DeleteLock "${Prefix}" "$Tree\install-kind.txt" partial
  !insertmacro DeleteLock "${Prefix}" "$Tree\version.txt" partial
  !insertmacro DeleteChecked "$Tree\uninstall.exe" partial
  !insertmacro DeleteChecked "$Tree\version.txt" partial
  !insertmacro DeleteChecked "$Tree\install-kind.txt" partial
  Call ${Prefix}ReleaseDeleteLocks
  ClearErrors
  RMDir "$Tree"
  IfErrors partial
  StrCpy $CheckPath "$Tree"
  Call ${Prefix}CheckPath
  StrCmp $CheckKind "missing" 0 partial
  StrCpy $DeleteStatus "removed"
  StrCpy $TreeOk 1
  Return
partial:
  Call ${Prefix}ReleaseDeleteLocks
  StrCpy $TreeOk 0
done:
FunctionEnd

Function ${Prefix}Fail
  DetailPrint "$ErrorText"
  IfSilent +2
    MessageBox MB_OK|MB_ICONSTOP "$ErrorText" /SD IDOK
  SetErrorLevel 1
  Quit
FunctionEnd

Function ${Prefix}AcquireInstallerLock
  StrCpy $CheckPath "$INSTDIR\installer.lock"
  Call ${Prefix}CheckPath
  StrCmp $CheckKind "missing" open
  StrCmp $CheckKind "file" open
  Goto failed
open:
  System::Call 'kernel32::CreateFileW(w "$INSTDIR\installer.lock",i 0xC0000000,i 0,p 0,i 4,i 0x80,p 0)p.r0'
  StrCpy $InstallerLock $0
  StrCmp $InstallerLock "-1" failed
  Return
failed:
  StrCpy $ErrorText "LoginFerry installer is already running, or its lock is unavailable. Close the other installer and retry."
  Call ${Prefix}Fail
FunctionEnd
!macroend
!insertmacro Common ""
!insertmacro Common "un."

Function .onInit
  !insertmacro InitPaths
  StrCpy $IsUpdate 0
  ${GetParameters} $0
  ClearErrors
  ${GetOptions} $0 "/LFUPDATE" $1
  IfErrors no_update
  StrCpy $IsUpdate 1
no_update:
  ${IfNot} ${RunningX64}
    StrCpy $ErrorText "LoginFerry needs 64-bit Windows."
    Call Fail
  ${EndIf}
  !ifndef LF_FIXTURE_ROOT
    StrCpy $CheckPath "$LOCALAPPDATA\Programs"
    Call CheckPath
    StrCmp $CheckKind "missing" create_parent
    StrCmp $CheckKind "dir" check_root
    Goto unsafe
create_parent:
    ClearErrors
    CreateDirectory "$LOCALAPPDATA\Programs"
    IfErrors unsafe
check_root:
  !endif
  StrCpy $CheckPath "$INSTDIR"
  Call CheckPath
  StrCmp $CheckKind "dir" lock
  StrCmp $CheckKind "missing" 0 unsafe
  ClearErrors
  CreateDirectory "$INSTDIR"
  IfErrors unsafe
lock:
  Call AcquireInstallerLock
  Return
unsafe:
  StrCpy $ErrorText "LoginFerry could not use its fixed installation folder. It must be an ordinary, writable directory: $INSTDIR"
  Call Fail
FunctionEnd

Function PublishMetadata
  ; Stable paths; only DisplayVersion changes on a normal update.
  ClearErrors
  WriteRegStr HKCU "${LF_REGKEY}" "InstallLocation" "$INSTDIR"
  WriteRegStr HKCU "${LF_REGKEY}" "DisplayName" "LoginFerry"
  WriteRegStr HKCU "${LF_REGKEY}" "Publisher" "LoginFerry"
  WriteRegStr HKCU "${LF_REGKEY}" "DisplayIcon" "$INSTDIR\app\account-switcher-desktop.exe"
  WriteRegStr HKCU "${LF_REGKEY}" "UninstallString" '$\"$INSTDIR\app\uninstall.exe$\"'
  WriteRegDWORD HKCU "${LF_REGKEY}" "NoModify" 1
  WriteRegDWORD HKCU "${LF_REGKEY}" "NoRepair" 1
  WriteRegStr HKCU "${LF_REGKEY}" "DisplayVersion" "${VERSION}"
FunctionEnd

Function Rollback
  Call ReleaseLocks
  StrCmp $WasRenamed 1 0 metadata
  ClearErrors
  Rename "$INSTDIR\app.previous" "$INSTDIR\app"
  IfErrors recovery
metadata:
  StrCmp $OldVersion "" first_install
  ClearErrors
  WriteRegStr HKCU "${LF_REGKEY}" "DisplayVersion" "$OldVersion"
  IfErrors recovery
  Goto cleanup
first_install:
  ClearErrors
  DeleteRegKey HKCU "${LF_REGKEY}"
  IfErrors recovery
  StrCmp $NewShortcut 1 0 cleanup
    Delete "$Shortcut"
cleanup:
  ; A complete failed candidate can safely be removed to permit retry.
  StrCpy $Tree "$INSTDIR\app.next"
  Call RemoveTree
  StrCmp $TreeOk 1 done
  StrCpy $ErrorText "The previous app was restored, but the unused candidate at $INSTDIR\app.next could not be safely removed. Close file handles and retry only if that folder is still complete; if partially removed, preserve it for manual inspection and remove only known installer files. Leave the current app and account data intact."
  Call Fail
done:
  Return
recovery:
  StrCpy $ErrorText "Installation could not finish or restore its metadata. Your former files remain under $INSTDIR\app.previous or $INSTDIR\app. Close LoginFerry and retain both folders; inspect them before retrying."
  Call Fail
FunctionEnd

Section "Install LoginFerry"
  StrCpy $OldVersion ""
  StrCpy $NewShortcut 0
  StrCpy $WasRenamed 0
  StrCpy $LockA "-1"
  StrCpy $LockB "-1"
  StrCpy $LockC "-1"
  SetOutPath "$INSTDIR"

  ; Recover the one unambiguous interrupted directory swap. Never combine trees.
  StrCpy $CheckPath "$INSTDIR\app.previous"
  Call CheckPath
  StrCmp $CheckKind "missing" inspect_current
  StrCmp $CheckKind "dir" 0 recovery
  StrCpy $CheckPath "$INSTDIR\app"
  Call CheckPath
  StrCmp $CheckKind "dir" inspect_committed
  StrCmp $CheckKind "missing" 0 recovery
  ReadRegStr $0 HKCU "${LF_REGKEY}" "InstallLocation"
  StrCmp $0 "$INSTDIR" 0 recovery
  StrCpy $Tree "$INSTDIR\app.previous"
  Call ValidateTree
  StrCmp $TreeOk 1 0 recovery
  StrCpy $OldVersion $TreeVersion
  Call TryLocks
  StrCmp $TreeOk 1 0 recovery
  Call ReleaseLocks
  ClearErrors
  Rename "$INSTDIR\app.previous" "$INSTDIR\app"
  IfErrors recovery
  ClearErrors
  WriteRegStr HKCU "${LF_REGKEY}" "DisplayVersion" "$OldVersion"
  IfErrors recovery
  DetailPrint "Restored the previous complete application after an interrupted update."
  Goto inspect_current

inspect_committed:
  ; The stable app path exists only after successful activation. The registry
  ; must already name that complete version; only then discard its older copy.
  ReadRegStr $0 HKCU "${LF_REGKEY}" "InstallLocation"
  StrCmp $0 "$INSTDIR" 0 recovery
  StrCpy $Tree "$INSTDIR\app.previous"
  Call ValidateTree
  StrCmp $TreeOk 1 0 recovery
  StrCpy $PreviousVersion $TreeVersion
  StrCpy $Tree "$INSTDIR\app"
  Call ValidateTree
  StrCmp $TreeOk 1 0 recovery
  ReadRegStr $0 HKCU "${LF_REGKEY}" "DisplayVersion"
  StrCmp $0 $TreeVersion 0 recovery
  ${VersionCompare} "$TreeVersion" "$PreviousVersion" $0
  StrCmp $0 1 0 recovery
  StrCpy $Tree "$INSTDIR\app.previous"
  Call TryLocks
  StrCmp $TreeOk 1 0 recovery
  Call ReleaseLocks
  Call RemoveTree
  StrCmp $TreeOk 1 +2
    Goto backup_cleanup_failed
  DetailPrint "Removed an intact older backup from a committed update."

inspect_current:
  StrCpy $CheckPath "$INSTDIR\app"
  Call CheckPath
  StrCmp $CheckKind "missing" fresh_install
  StrCmp $CheckKind "dir" 0 recovery
  StrCpy $Tree "$INSTDIR\app"
  Call ValidateTree
  StrCmp $TreeOk 1 0 recovery
  StrCpy $OldVersion $TreeVersion
  ReadRegStr $0 HKCU "${LF_REGKEY}" "InstallLocation"
  StrCmp $0 "$INSTDIR" 0 recovery
  ReadRegStr $0 HKCU "${LF_REGKEY}" "DisplayVersion"
  StrCmp $0 $OldVersion 0 recovery
  ${VersionCompare} "${VERSION}" "$OldVersion" $0
  StrCmp $0 1 prepare
  StrCpy $ErrorText "LoginFerry $OldVersion is already installed or newer than this package. Same-version replacement and downgrade are not supported."
  Call Fail

fresh_install:
  StrCmp $IsUpdate 1 no_install
  ; Never overwrite an unrelated product registration or shortcut.
  ClearErrors
  EnumRegValue $0 HKCU "${LF_REGKEY}" 0
  IfErrors no_existing_reg
  Goto recovery
no_existing_reg:
  StrCpy $CheckPath "$Shortcut"
  Call CheckPath
  StrCmp $CheckKind "missing" prepare
  Goto recovery
no_install:
  StrCpy $ErrorText "This update requires a current LoginFerry direct-NSIS installation. Run a fresh installer instead."
  Call Fail

prepare:
  ; Leftovers are only removed if they are a complete known payload.
  StrCpy $CheckPath "$INSTDIR\app.next"
  Call CheckPath
  StrCmp $CheckKind "missing" extract
  StrCmp $CheckKind "dir" 0 recovery
  StrCpy $Tree "$INSTDIR\app.next"
  Call ValidateTree
  StrCmp $TreeOk 1 0 recovery
  Call TryLocks
  StrCmp $TreeOk 1 0 recovery
  Call ReleaseLocks
  Call RemoveTree
  StrCmp $TreeOk 1 0 candidate_cleanup_failed

extract:
  ClearErrors
  SetOutPath "$INSTDIR\app.next"
  File /r "${PAYLOAD}\*"
  WriteUninstaller "$INSTDIR\app.next\uninstall.exe"
  IfErrors extraction_failed
  SetOutPath "$INSTDIR"
  StrCpy $Tree "$INSTDIR\app.next"
  Call ValidateTree
  StrCmp $TreeOk 1 0 extraction_failed
  StrCmp $TreeVersion "${VERSION}" 0 extraction_failed

  StrCmp $OldVersion "" publish
  ; Wait for app & companion processes to exit on their own. No process killing.
  StrCpy $Attempts 0
  DetailPrint "Waiting for LoginFerry and its CLI tasks to finish (up to 30 seconds)..."
wait_close:
  StrCpy $Tree "$INSTDIR\app"
  Call TryLocks
  StrCmp $TreeOk 1 closed
  IntOp $Attempts $Attempts + 1
  IntCmp $Attempts 60 blocked 0 blocked
  Sleep 500
  Goto wait_close
closed:
  Call ReleaseLocks
  ; A non-executable payload can be open too. Check the complete old app
  ; before displacement as well, so a known cleanup blocker never activates.
  StrCpy $Tree "$INSTDIR\app"
  Call AcquireDeleteTree
  StrCmp $TreeOk 1 0 blocked
  Call ReleaseDeleteLocks
  ClearErrors
  Rename "$INSTDIR\app" "$INSTDIR\app.previous"
  IfErrors blocked
  StrCpy $WasRenamed 1
  ; Windows may rename a directory containing a loaded image. Check again
  ; at the displaced path; keep handles while the original path is absent.
  StrCpy $Tree "$INSTDIR\app.previous"
  Call TryLocks
  StrCmp $TreeOk 1 publish
  StrCpy $ErrorText "LoginFerry or a CLI task started while preparing the update. The new version was not activated. Close all LoginFerry windows and wait for CLI tasks, then retry."
  Call Rollback
  Call Fail

publish:
  StrCpy $CheckPath "$Shortcut"
  Call CheckPath
  StrCmp $CheckKind "file" register
  StrCmp $CheckKind "missing" 0 publication_failed
  ClearErrors
  CreateShortcut "$Shortcut" "$INSTDIR\app\account-switcher-desktop.exe" "" "$INSTDIR\app\account-switcher-desktop.exe"
  IfErrors publication_failed
  StrCpy $NewShortcut 1
register:
  Call PublishMetadata
  IfErrors publication_failed
  ClearErrors
  !ifdef LF_FIXTURE_FAIL_ACTIVATE
    SetErrors
  !else
    Rename "$INSTDIR\app.next" "$INSTDIR\app"
  !endif
  IfErrors publication_failed
  Call ReleaseLocks
  StrCmp $WasRenamed 1 0 success
  StrCpy $Tree "$INSTDIR\app.previous"
  Call RemoveTree
  StrCmp $TreeOk 1 success
  DetailPrint "Installed successfully. Previous files could not be removed: $INSTDIR\app.previous"
  StrCmp $DeleteStatus "blocked" complete_backup
  IfSilent success
    MessageBox MB_OK|MB_ICONEXCLAMATION "The new app is installed. Its previous backup was incomplete or cleanup failed after deletion began. Do not retry blindly or remove the current app. Preserve $INSTDIR\app.previous for manual inspection; remove only the verified old installer files, not unknown files or account data." /SD IDOK
  Goto success
complete_backup:
  IfSilent success
    MessageBox MB_OK|MB_ICONEXCLAMATION "The new app is installed. An open file prevented cleanup of the complete previous backup: $INSTDIR\app.previous. Close programs using those files; a later installer can remove the complete backup." /SD IDOK
success:
  DetailPrint "LoginFerry ${VERSION} installed. Open LoginFerry from the Start menu. Account data was not changed."
  SetErrorLevel 0
  Goto finished

blocked:
  StrCpy $ErrorText "LoginFerry is still running, or its files are locked. End CLI tasks normally and close LoginFerry (including the tray), then retry. The previous application was not changed."
  Call ReleaseLocks
  StrCpy $Tree "$INSTDIR\app.next"
  Call RemoveTree
  StrCmp $TreeOk 1 +2
    Goto candidate_cleanup_failed
  Call Fail

publication_failed:
  StrCpy $ErrorText "LoginFerry installation could not publish the new version. The previous complete application is being restored. Close active processes and retry."
  Call Rollback
  Call Fail

extraction_failed:
  StrCpy $ErrorText "The new LoginFerry files could not be fully extracted or verified. The previous application was not changed. Close the installer and inspect $INSTDIR\app.next before retrying."
  Call Fail
backup_cleanup_failed:
  StrCmp $DeleteStatus "blocked" 0 backup_manual
  StrCpy $ErrorText "The complete previous backup is still in use: $INSTDIR\app.previous. Close all file handles and retry. The current app remains installed."
  Call Fail
backup_manual:
  StrCpy $ErrorText "The previous backup was incomplete or cleanup stopped after deletion began. Preserve $INSTDIR\app.previous for manual inspection. Do not retry blindly or delete unknown files. Leave the complete current app and account data untouched."
  Call Fail
candidate_cleanup_failed:
  StrCmp $DeleteStatus "blocked" 0 candidate_manual
  StrCpy $ErrorText "An open file prevents removal of the complete unused candidate at $INSTDIR\app.next. Close its file handles and retry. The previous app was not replaced."
  Call Fail
candidate_manual:
  StrCpy $ErrorText "An unused candidate at $INSTDIR\app.next was incomplete or cleanup stopped after deletion began. Preserve it for manual inspection; remove only verified installer files. Do not retry blindly, delete unknown files, or remove the current app/account data."
  Call Fail
recovery:
  StrCpy $ErrorText "The installation folders or registration are inconsistent or contain unexpected files. Close LoginFerry and preserve the complete application. Manually inspect $INSTDIR\app, app.previous, and app.next before any further install; do not delete unknown files or retry blindly."
  Call Fail
finished:
SectionEnd

Function un.onInit
  !insertmacro InitPaths
  !ifndef LF_FIXTURE_ROOT
    !insertmacro CheckDir "un." "$LOCALAPPDATA\Programs" unsafe
  !endif
  StrCpy $CheckPath "$INSTDIR"
  Call un.CheckPath
  StrCmp $CheckKind "dir" 0 unsafe
  Call un.AcquireInstallerLock
  IfSilent proceed
    MessageBox MB_YESNO|MB_ICONEXCLAMATION|MB_DEFBUTTON2 "This removes only LoginFerry application files. Account data and settings are retained. Existing scheduled tasks are not removed; disable them from LoginFerry before uninstalling if you no longer need them. Continue?" IDYES proceed
    SetErrorLevel 1
    Quit
proceed:
  Return
unsafe:
  StrCpy $ErrorText "LoginFerry installation folder is not available or is not an ordinary directory."
  Call un.Fail
FunctionEnd

Section "Uninstall"
  SetOutPath "$INSTDIR"
  StrCpy $Tree "$INSTDIR\app"
  Call un.ValidateTree
  StrCmp $TreeOk 1 0 unsafe
  ReadRegStr $0 HKCU "${LF_REGKEY}" "InstallLocation"
  StrCmp $0 "$INSTDIR" 0 unsafe
  ReadRegStr $0 HKCU "${LF_REGKEY}" "DisplayVersion"
  StrCmp $0 $TreeVersion 0 unsafe
  StrCpy $CheckPath "$INSTDIR\app.previous"
  Call un.CheckPath
  StrCmp $CheckKind "missing" 0 unsafe
  StrCpy $CheckPath "$INSTDIR\app.next"
  Call un.CheckPath
  StrCmp $CheckKind "missing" 0 unsafe
  ; Refuse unexpected shortcut types before touching the installed app.
  StrCpy $CheckPath "$Shortcut"
  Call un.CheckPath
  StrCmp $CheckKind "missing" shortcut_ok
  StrCmp $CheckKind "file" 0 unsafe
shortcut_ok:
  Call un.TryLocks
  StrCmp $TreeOk 1 0 locked
  Call un.ReleaseLocks
  Call un.AcquireDeleteTree
  StrCmp $TreeOk 1 0 locked
  Call un.ReleaseDeleteLocks
  ClearErrors
  Rename "$INSTDIR\app" "$INSTDIR\app.previous"
  IfErrors locked
  StrCpy $Tree "$INSTDIR\app.previous"
  Call un.TryLocks
  StrCmp $TreeOk 1 remove
restore:
  ClearErrors
  Rename "$INSTDIR\app.previous" "$INSTDIR\app"
  IfErrors unsafe
  Goto locked
remove:
  Call un.ReleaseLocks
  Call un.RemoveTree
  StrCmp $TreeOk 1 removed
  ; A preflight refusal did not delete anything and can restore the whole app.
  StrCmp $DeleteStatus "partial" partial_uninstall restore
removed:
  ClearErrors
  Delete "$Shortcut"
  DeleteRegKey HKCU "${LF_REGKEY}"
  IfErrors unsafe
  System::Call 'kernel32::CloseHandle(p $InstallerLock)'
  Delete "$INSTDIR\installer.lock"
  SetOutPath "$TEMP"
  RMDir "$INSTDIR"
  DetailPrint "LoginFerry removed. Account data and personal settings were retained."
  SetErrorLevel 0
  Goto done
locked:
  StrCpy $ErrorText "LoginFerry or a CLI task is still running, or files are locked. Close them normally and retry; no process was terminated."
  Call un.Fail
partial_uninstall:
  StrCpy $ErrorText "Uninstall stopped after deletion began. The remaining app.previous files under $INSTDIR are NOT a complete application; registration may still exist. Preserve them for manual inspection/recovery, not an ordinary retry. Do not delete unknown files or account data."
  Call un.Fail
unsafe:
  StrCpy $ErrorText "Uninstall could not safely complete. Preserve app and app.previous under $INSTDIR and inspect the retained files and registration before further action. Do not delete unknown files or retry blindly. Account data was not removed."
  Call un.Fail
done:
SectionEnd
