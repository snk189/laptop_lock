' Windowless launcher for AppLock Guard
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
shell.Run "pythonw.exe """ & dir & "\app_lock.py""", 0, False
