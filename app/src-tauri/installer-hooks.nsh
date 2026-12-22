; Vetto keeps its data in %LOCALAPPDATA%\Vetto (vetto-core/src/locations.rs),
; which is also the default per-user install folder. The uninstaller removes
; only the files it installed, so reports and the ClamAV database survive.
; They are deleted only when the user ticks "Delete the application data",
; and never during an update.
!macro NSIS_HOOK_POSTUNINSTALL
  ${If} $DeleteAppDataCheckboxState = 1
  ${AndIf} $UpdateMode <> 1
    RmDir /r "$LOCALAPPDATA\Vetto\reports"
    RmDir /r "$LOCALAPPDATA\Vetto\cache"
    RmDir /r "$LOCALAPPDATA\Vetto\clamav\db"
    Delete "$LOCALAPPDATA\Vetto\clamav\freshclam.conf"
    RmDir "$LOCALAPPDATA\Vetto\clamav"
    RmDir "$LOCALAPPDATA\Vetto"
  ${EndIf}
!macroend
