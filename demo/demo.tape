Output assets/demo.gif
Set Shell "bash"
Set FontSize 14
Set Width 1180
Set Height 640
Set Padding 16
Set TypingSpeed 40ms

Type "node demo/run-demo.mjs"
Enter
Sleep 4s
Type "npm run pack:vsix && ls -lh sarif-triage-studio-0.1.0.vsix"
Enter
Sleep 3s
