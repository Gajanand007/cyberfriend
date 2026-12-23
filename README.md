# Cyberfriend

Practice and investigation tools for SOC analysts. It runs on your own computer, with no account and no internet connection. What you paste into it stays on your computer.

![Raw logs: finds the fields and writes the Splunk rex](docs/raw-logs.png)

## Windows app

1. Open the [latest release](../../releases/latest) and download `Cyberfriend-Setup-1.0.1.exe`.
2. Double-click it. It installs without admin rights and opens in its own window.
3. Windows may warn you, because the installer is not signed. Choose "More info", then "Run anyway". The release page shows a SHA-256 value, so you can check the file first.

It was tested in Wine, a Windows test environment on Linux, and not yet on many real Windows computers. If it does not open, please report it under Issues, or use the browser version.

On a work computer, ask your IT team before you install it.

## Browser version (Windows, Mac and Linux)

1. Download `cyberfriend.zip` from [Releases](../../releases/latest), or choose **Code**, **Download ZIP** at the top of this page. Unzip it. Do not run it from inside the zip.
2. Windows: double-click `start.bat`. If Windows shows a warning, choose "More info", then "Run anyway".
   Mac or Linux: open a terminal in this folder and run `sh start.sh`.
3. Your browser opens http://localhost:8765. Keep the black window open while you use the app.

To stop, press Ctrl+C in that window or close it.

No Python on your computer? Double-click `index.html` instead. Everything works the same way. If you want localhost, install Python from https://www.python.org/downloads/.

Your progress and library belong to the address you open. If you change between `index.html` and localhost, use "Download a backup" and "Load a backup" on the Library page.

To move your work between versions, use Library, "Download a backup", and then "Load a backup" in the other one.

## What is inside

- **Convert:** Sigma, SPL, KQL and EQL, with an explanation, warnings, ATT&CK links and a test on sample logs. It also reads `eval` and `rex` in Splunk searches
- **Investigate:** tools for an alert
  - URL: takes an address apart, decodes every value and finds attacks and phishing tricks
  - Raw logs: finds the fields and writes the Splunk `rex`, and runs a Splunk search on the lines you paste
  - Email header: sender, SPF, DKIM, DMARC and the way the mail travelled
  - Event IDs: Windows and Sysmon events, failure codes and logon types
  - Timeline: puts lines from different logs in time order
  - Alert guides: 16 common alerts, step by step, with Splunk searches
  - Incident note: ticket note, escalation, closing note and shift handover
- **Toolkit:** regex, decoders, hashes, and a tool that hides sensitive details
- **Scripts:** explains and checks PowerShell, Python, Bash, Perl and Batch, and builds common scripts
- **YAML / XML:** checks Sigma rules, Wazuh rules and Sysmon configs
- **Practice:** 96 challenges. 56 of them are Python, Bash and PowerShell exercises that really run your answer
- **Cheat sheet** and **Library** (rules, scripts and notes)

## Good to know

- Converted rules are a starting point. Field names differ between companies, so test each rule on real logs.
- "No warning sign" for a URL or an email does not prove that it is safe.
- Links to VirusTotal, AbuseIPDB and urlscan.io send nothing until you click them. Then they send only the site name or IP address.
- The incident note, your log names and your company's domains are saved on this computer. "Download a backup" keeps them together with the library and practice progress. The file is plain text, so treat it like your notes.
- The Splunk search in Raw logs is a small copy of Splunk. It tells you when it does not know a command.
- The script checker knows common warning signs. It cannot prove that a script is safe.
- Practice answers run in a closed box, with pretend files. Nothing runs on your computer. The first Python check takes a few seconds.
- PowerShell practice uses a small copy of PowerShell written for this app. If it does not know a command, it says the answer could not be checked. It does not call it wrong.
- The explanations come from built-in rules, not from AI, so unusual code can get a short note or none.

## Screenshots

| Convert a rule | Alert guide list |
|---|---|
| ![Convert](docs/convert.png) | ![Alert guides](docs/alert-guide.png) |

| Practice | Timeline |
|---|---|
| ![Practice](docs/practice.png) | ![Timeline](docs/timeline.png) |

## For developers

The app is plain JavaScript with no build step. `node tests/run.js` runs the checks (Node 22).

- `index.html`, `css`, `js`: the app
- `js/core`: the logic, with no page code. `js/ui`: the pages. `js/data`: rules, guides and challenges
- `desktop`: the Windows window, made with Electron. It blocks all network traffic from the app

To build the installer:

```
cd desktop
npm ci
npm run build
```

The installer appears in `desktop/dist`. On Linux, the build also needs Wine.

All names, addresses and logs in the examples are made up.

## License

MIT, see [LICENSE](LICENSE). Software made by others is listed in [THIRD-PARTY.md](THIRD-PARTY.md).
