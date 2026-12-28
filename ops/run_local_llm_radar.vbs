Set WshShell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
WshShell.CurrentDirectory = "K:\hackathon-radar"

Set env = WshShell.Environment("PROCESS")
env("PYTHONIOENCODING") = "utf-8"
env("RADAR_ALLOW_TUN_FAKEIP") = "1"
env("KEENABLE_MODE") = "disabled"
env("PROVIDER_MODE") = "disabled"
env("ENABLE_BROWSER_WAF_FALLBACK") = "0"

Dim pyw
pyw = "K:\hackathon-radar\.venv\Scripts\pythonw.exe"
If Not fso.FileExists(pyw) Then
    pyw = "C:\Users\user\AppData\Local\Programs\Python\Python313\pythonw.exe"
End If

WshShell.Run """" & pyw & """ ""K:\hackathon-radar\run_local_llm_radar.py"" --fetch --push --log ""K:\hackathon-radar\ops\local_llm_radar.log""", 0, False
