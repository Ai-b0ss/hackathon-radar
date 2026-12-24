Set WshShell = CreateObject("WScript.Shell")
WshShell.CurrentDirectory = "K:\hackathon-radar"
WshShell.Run "cmd.exe /c set ""PYTHONIOENCODING=utf-8""&& set ""RADAR_ALLOW_TUN_FAKEIP=1""&& C:\Users\user\AppData\Local\Programs\Python\Python313\python.exe K:\hackathon-radar\run_local_llm_radar.py --fetch --push >> K:\hackathon-radar\ops\local_llm_radar.log 2>&1", 0, False
