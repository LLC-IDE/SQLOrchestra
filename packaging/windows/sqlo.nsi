; SQLOrchestra (SQLO) — NSIS installer script (Windows, п.3 ТЗ).
; Сборка:  makensis sqlo.nsi   ->  sqlo-4.0.0-setup.exe
Unicode true
!define APPNAME "SQLOrchestra"
!define VER "4.0.0"
!define SRCDIR "..\.."      ; корень репозитория относительно packaging/windows

Name "${APPNAME} ${VER}"
OutFile "${APPNAME}-${VER}-setup.exe"
InstallDir "$PROGRAMFILES64\${APPNAME}"
RequestExecutionLevel admin
SetCompressor /SOLID lzma

Page directory
Page instfiles

Section "SQLO core + launcher" SecMain
  SetOutPath "$INSTDIR"
  File /r "${SRCDIR}\sqlo"
  File /r "${SRCDIR}\tools"
  File /r "${SRCDIR}\scripts"
  File "${SRCDIR}\db_matrix.py"
  File "${SRCDIR}\models.py"
  File /r "${SRCDIR}\bin"
  File "${SRCDIR}\sqli_orchestrator.py"
  DetailPrint "Ядро и лаунчеры скопированы в $INSTDIR"
SectionEnd

Section "Command wrappers" SecCmd
  SetOutPath "$INSTDIR"
  File "sqlo.cmd"
  File "sqlo-gui.cmd"
  ; добавляем $INSTDIR в PATH системы
  ReadRegStr $0 HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path"
  StrCpy $1 "$0;$INSTDIR"
  WriteRegExpandStr HKLM "SYSTEM\CurrentControlSet\Control\Session Manager\Environment" "Path" "$1"
  SendMessage ${HWND_BROADCAST} ${WM_WININICHANGE} 0 "STRT:Environment" /TIMEOUT=5000
SectionEnd

Section "Uninstaller"
  WriteUninstaller "$INSTDIR\uninstall.exe"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "DisplayName" "${APPNAME}"
  WriteRegStr HKLM "Software\Microsoft\Windows\CurrentVersion\Uninstall\${APPNAME}" "UninstallString" "$INSTDIR\uninstall.exe"
SectionEnd

Section "Uninstall"
  Delete "$INSTDIR\sqlo.cmd"
  Delete "$INSTDIR\sqlo-gui.cmd"
  RMDir /r "$INSTDIR\sqlo"
  RMDir /r "$INSTDIR\bin"
  Delete "$INSTDIR\sqli_orchestrator.py"
  Delete "$INSTDIR\uninstall.exe"
  RMDir "$INSTDIR"
SectionEnd
