' Hidden launcher: clear inherited legacy env vars via the generated batch,
' then start the IDE with no console window.
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
bat = fso.BuildPath(fso.GetParentFolderName(WScript.ScriptFullName), "CodeBuddy_Dismantled.bat")
sh.Run """" & bat & """", 0, False
