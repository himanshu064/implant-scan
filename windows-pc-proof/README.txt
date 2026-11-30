implant-scan - Windows PC proof run
===================================
Needs: Windows 10/11, Node.js 18+ (22+ for the test suite), Git. About 15 minutes including one sign-out.
Safe for a work PC: everything it adds is removed again (see the top of windows-pc-proof.ps1, and part B step 6).

Copy the WHOLE implant-scan folder (src, test, scripts, windows-pc-proof) to the PC, e.g. Desktop\implant-scan.
Open PowerShell in Desktop\implant-scan\windows-pc-proof.

PART A - safe system checks + a sign-in test with a throw-away start-up item
 1. powershell -NoProfile -ExecutionPolicy Bypass -File .\windows-pc-proof.ps1 -Step checks
 2. powershell -NoProfile -ExecutionPolicy Bypass -File .\windows-pc-proof.ps1 -Step install
 3. Sign out of Windows and sign back in. A window should ask "Start implant scan now? [Enter] = scan | s = skip".
    Press Enter or s.
 4. powershell -NoProfile -ExecutionPolicy Bypass -File .\windows-pc-proof.ps1 -Step collect   (also removes it)
 5. Optional: -Step ssh   (adds and removes ONE temporary test key; your keys are not touched)

PART B - the real tool
 1. cd ..                      (the implant-scan folder)
 2. npm test            (save the output: expected 37 tests, 30 pass, 7 skipped, 0 fail)
 3. node src\install.mjs --dev --yes      (installs to %LOCALAPPDATA%\implant-scan and sets up the log-in item)
 4. Open a NEW PowerShell window: implant-scan version
 5. Sign out and sign back in: the real "scan or skip" window should appear. Press s (or Enter to try a scan).
 6. implant-scan uninstall-login      then delete %LOCALAPPDATA%\implant-scan if you don't want to keep it.

Send back: windows-pc-proof-result.txt, the output of PART B step 2, and a note/screenshot of what you saw at sign-in.
