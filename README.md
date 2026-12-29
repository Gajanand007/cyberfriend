# Cyberfriend

Practice and investigation tools for SOC analysts. It runs on your own computer, with no account and no internet connection. What you paste into it stays on your computer.

**New here? Read the [user guide](docs/USER-GUIDE.md).** It shows how to start the app, a first case in 10 minutes, and what each page is for.

![Raw logs: finds the fields and writes the Splunk rex](docs/raw-logs.png)

## Windows: install the app

**[Download the Windows app (.exe)](../../releases/latest)**

1. On the page that opens, click the file that starts with `Cyberfriend-Setup` under **Assets**. If no file is listed yet, use the app without installing, as shown below.
2. Double-click the downloaded file. It installs without admin rights and opens in its own window.
3. Next time, use the **Cyberfriend** icon on your desktop.

Windows may warn you, because the installer is not signed. Choose "More info", then "Run anyway". The release page shows a SHA-256 value, so you can check the file first.

It was tested in Wine, a Windows test environment on Linux, and not yet on many real Windows computers. If it does not open, please report it under Issues, or use the way below. On a work computer, ask your IT team before you install it.

## Windows: use it without installing

1. Choose **Code**, then **Download ZIP** at the top of this page.
2. Right-click the ZIP file and choose **Extract All**.
3. Open the new folder and double-click **Open-Cyberfriend-Windows**. If Windows shows a warning, choose "More info", then "Run anyway".

The app opens in its own window, with the help of Microsoft Edge or Chrome. You need no Python and no internet. If you move the folder, the app may not find your saved work, so make a backup on the Library page first.

## Mac and Linux

1. Choose **Code**, then **Download ZIP**, and unzip it.
2. Open `index.html` in your browser. Or, with Python 3, run `sh mac-linux/start.sh` in a terminal and use http://localhost:8765.

Your progress and library belong to the address you open, so keep using the same way.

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
- **Malware:** help when you suspect malware
  - Process check: finds a strange parent, folder, name or command, and decodes hidden PowerShell
  - What did you see?: suggests the type of malware and what to look for next
  - Hiding places: where malware survives a restart, with events and searches
  - Who else has it?: Splunk searches for the same file, hash, domain or address
  - Stop and clean: checklists for ransomware, password stealers, remote control and web shells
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
- The Malware page gives hints from known signs, not proof. It never opens or runs a file.
- The script checker knows common warning signs. It cannot prove that a script is safe.
- Practice answers run in a closed box, with pretend files. Nothing runs on your computer. The first Python check takes a few seconds.
- PowerShell practice uses a small copy of PowerShell written for this app. If it does not know a command, it says the answer could not be checked. It does not call it wrong.
- The explanations come from built-in rules, not from AI, so unusual code can get a short note or none.

## Screenshots

| Convert a rule | Alert guide list |
|---|---|
| ![Convert](docs/convert.png) | ![Alert guides](docs/alert-guide.png) |

| Malware: process check | Malware: what did you see? |
|---|---|
| ![Process check](docs/malware-process.png) | ![Signs of malware](docs/malware-signs.png) |

| Practice | Timeline |
|---|---|
| ![Practice](docs/practice.png) | ![Timeline](docs/timeline.png) |

## For developers

The app is plain JavaScript with no build step. `node tests/run.js` runs the checks (Node 22).

- `index.html`, `css`, `js`: the app
- `js/core`: the logic, with no page code. `js/ui`: the pages. `js/data`: rules, guides and challenges
- `mac-linux`: starts the app at a localhost address
- `desktop`: the Windows app, made with Electron. It blocks all network traffic from the app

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
