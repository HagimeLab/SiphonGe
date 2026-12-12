' Start SiphonGe console without a console window.
' Tray icon is created by app\webui_host.py; quit from the tray menu.
Set sh = CreateObject("WScript.Shell")
Set fso = CreateObject("Scripting.FileSystemObject")
root = fso.GetParentFolderName(fso.GetParentFolderName(WScript.ScriptFullName))
sh.CurrentDirectory = root
sh.Run "pythonw """ & root & "\app\webui_host.py""", 0, False
