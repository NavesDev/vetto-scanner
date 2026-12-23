; Vetto keeps its data in %LOCALAPPDATA%\<product name> (vetto-core/src/locations.rs),
; which is also the default per-user install folder. The uninstaller removes
; only the files it installed, so reports and the ClamAV database survive.
; They are deleted only when the user ticks "Delete the application data",
; and never during an update.
!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    RmDir /r "$LOCALAPPDATA\${PRODUCTNAME}\reports"
    RmDir /r "$LOCALAPPDATA\${PRODUCTNAME}\cache"
    RmDir /r "$LOCALAPPDATA\${PRODUCTNAME}\logs"
    RmDir /r "$LOCALAPPDATA\${PRODUCTNAME}\clamav\db"
    Delete "$LOCALAPPDATA\${PRODUCTNAME}\clamav\freshclam.conf"
    RmDir "$LOCALAPPDATA\${PRODUCTNAME}\clamav"
    RmDir "$LOCALAPPDATA\${PRODUCTNAME}"
  ${EndIf}
!macroend
