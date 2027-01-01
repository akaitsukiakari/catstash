; An upgrade runs the old uninstaller first, unless the person chooses otherwise, and that removes the entry for
; "Start with Windows". So look whether there is one before the first page, and put it back at the end.
;
; Up to 0.4.1 the app was called Password Vault, which Windows sees as another program. It is removed here, or both
; would be installed, and the old one could be the one that starts with Windows. Settings and backups are in a
; folder that has the same name for both; the uninstaller leaves it alone unless told to delete it.

!define RUN_KEY "Software\Microsoft\Windows\CurrentVersion\Run"
!define OLD_NAME "Password Vault"
!define OLD_BINARY "password-vault.exe"
!define OLD_UNINSTALL_KEY "Software\Microsoft\Windows\CurrentVersion\Uninstall\${OLD_NAME}"

Var StartsWithWindows
Var OldDir

!define MUI_CUSTOMFUNCTION_GUIINIT RememberAutostart

; Only a place outside of functions: the names that are used here aren't defined yet when this file is included.
!macro NSIS_HOOK_PREFINISHPAGE
  Function RememberAutostart
    ReadRegStr $StartsWithWindows HKCU "${RUN_KEY}" "${PRODUCTNAME}"
  FunctionEnd
!macroend

!macro NSIS_HOOK_PREINSTALL
  ReadRegStr $OldDir HKCU "${OLD_UNINSTALL_KEY}" "UninstallString"
  ${If} $OldDir != ""
    ; It is in quotes
    StrCpy $OldDir $OldDir -1 1
    ${GetParent} $OldDir $OldDir
    ${If} ${FileExists} "$OldDir\uninstall.exe"
      ; Asks before it closes the app. The silent uninstaller wouldn't.
      !insertmacro CheckIfAppIsRunning "$OldDir\${OLD_BINARY}" "${OLD_NAME}"
      ${If} $StartsWithWindows == ""
        ReadRegStr $StartsWithWindows HKCU "${RUN_KEY}" "${OLD_NAME}"
      ${EndIf}
      ; With _?= it runs where it is, so that ExecWait really waits. Then it can't delete itself.
      ExecWait '"$OldDir\uninstall.exe" /S _?=$OldDir'
      ${If} ${FileExists} "$OldDir\${OLD_BINARY}"
        Abort "${OLD_NAME}, the earlier name of this app, couldn't be removed. Quit it, then run this again."
      ${EndIf}
      Delete "$OldDir\uninstall.exe"
      RMDir "$OldDir"
    ${EndIf}
  ${EndIf}
!macroend

!macro NSIS_HOOK_POSTINSTALL
  ${If} $StartsWithWindows != ""
    ; As the app writes it, see HIDDEN_ARG in main.rs
    WriteRegStr HKCU "${RUN_KEY}" "${PRODUCTNAME}" '"$INSTDIR\${MAINBINARYNAME}.exe" --hidden'
  ${EndIf}
!macroend
