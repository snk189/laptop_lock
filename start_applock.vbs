' Windowless silent background launcher for AppLock Guard (no taskbar window)
Set shell = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
dir = fso.GetParentFolderName(WScript.ScriptFullName)
shell.Run "pythonw.exe """ & dir & "\app_lock.py"" --daemon", 0, False
