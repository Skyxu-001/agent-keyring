@echo off
setlocal
rem Windows shim for apikey.py in the same folder, so PowerShell and cmd /c can run `apikey`.
rem ASCII only: cmd.exe reads .cmd files in the console code page.
rem No parenthesized if/else block around %*: a closing paren in the arguments (py -c "print(1)") would end the
rem block early and run apikey.py twice. ERRORLEVEL is read on its own line, never inside a block.
where py >nul 2>nul
if errorlevel 1 goto use_python
py -3 "%~dp0apikey.py" %*
exit /b %ERRORLEVEL%
:use_python
python "%~dp0apikey.py" %*
exit /b %ERRORLEVEL%
