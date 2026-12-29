Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
Dim opsDir, repoDir
opsDir = fso.GetParentFolderName(WScript.ScriptFullName)
repoDir = fso.GetParentFolderName(opsDir)
WshShell.CurrentDirectory = repoDir

Set env = WshShell.Environment("PROCESS")
env("PYTHONIOENCODING") = "utf-8"
env("RADAR_ALLOW_TUN_FAKEIP") = "1"
env("KEENABLE_MODE") = "disabled"
env("PROVIDER_MODE") = "disabled"
env("ENABLE_BROWSER_WAF_FALLBACK") = "0"

Dim pyw
pyw = repoDir & "\.venv\Scripts\pythonw.exe"
If Not fso.FileExists(pyw) Then
    pyw = WshShell.ExpandEnvironmentStrings("%LOCALAPPDATA%\Programs\Python\Python313\pythonw.exe")
End If
If Not fso.FileExists(pyw) Then
    pyw = "pythonw.exe"
End If

WshShell.Run """" & pyw & """ """ & repoDir & "\run_local_llm_radar.py"" --fetch --push --log """ & opsDir & "\local_llm_radar.log""", 0, False
