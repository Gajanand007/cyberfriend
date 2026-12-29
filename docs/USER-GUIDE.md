# Cyberfriend user guide

Cyberfriend helps you investigate alerts and practise the skills behind them. This guide starts with a short example case, and then explains each page.

- [Start the app](#start-the-app)
- [Your first case, in 10 minutes](#your-first-case-in-10-minutes)
- [Before you use it at work](#before-you-use-it-at-work)
- [Investigate](#investigate)
- [Malware](#malware)
- [Convert](#convert)
- [Toolkit, Scripts and YAML / XML](#toolkit-scripts-and-yaml--xml)
- [Practice](#practice)
- [Library and backups](#library-and-backups)
- [Which tool do I need?](#which-tool-do-i-need)
- [If something does not work](#if-something-does-not-work)

## Start the app

**Windows, without installing**

1. On the [project page](../README.md), choose **Code**, then **Download ZIP**.
2. Right-click the ZIP file and choose **Extract All**.
3. Open the new folder and double-click **Open-Cyberfriend-Windows**.

**Windows, installed like a normal program**

1. Open the [releases page](https://github.com/Gajanand007/cyberfriend/releases). If a release is listed, click the file that starts with `Cyberfriend-Setup`. If the page is empty, use the way above.
2. Double-click the downloaded file. After that, use the **Cyberfriend** icon on your desktop.

Windows may show a warning, because the files are not signed. Choose **More info**, then **Run anyway**. On a work computer, ask your IT team first.

**Mac and Linux**

Download the ZIP in the same way, unzip it, and open `index.html` in your browser.

You need no account and no internet connection. What you paste stays on your computer.

## Your first case, in 10 minutes

This example uses the sample data in the app, so you can try it without real logs. The story: a user reports a strange email, and then PowerShell starts on the computer.

**1. Check the email.** Open **Investigate**, then **Email header**. Click **Try an example**. You see who really sent it, whether SPF, DKIM and DMARC passed, and the warning signs. Click **Add to my note**.

![Email header check with warning signs](guide-email.png)

**2. Check the program.** Open **Malware**, then **Process check**. Click **Harmful attachment**. The app explains why Word should not start PowerShell, and shows the hidden command in plain text. Click **Add to my note**.

![Process check: Word started PowerShell](malware-process.png)

**3. Say what you saw.** Open **What did you see?** and tick the signs. The app suggests what kind of malware it could be and what to look for next. It is a guess from your ticks, not proof.

**4. Stop it.** Click **Open the checklist**. Tick each step that you finish, then click **Add finished steps to my note**.

![Checklist to stop and clean malware](guide-contain.png)

**5. Write it down.** Open **Investigate**, then **Incident note**. Your findings are already there. Fill in the missing facts, choose the kind of note, and click **Copy**.

![Incident note with the findings](guide-note.png)

## Before you use it at work

**Set your log names once.** Every company names its Splunk logs differently. Open **Investigate**, then **Alert guides**, and open **Your log names** at the bottom of the page. Write the start of the search you use for each log, for example `index=windows sourcetype=XmlWinEventLog`. The app then uses your names in the alert guides and on the Malware page.

**Check the field names.** The searches use common names such as `EventCode`, `Computer` and `IpAddress`. If a search finds nothing, compare the names with one real event in your Splunk.

**Follow your company's rules.** Ask before you isolate a computer or disable an account.

## Investigate

Use these tools when you have an alert in front of you.

| Tab | What you paste | What you get |
|---|---|---|
| **URL** | A link, or a line from a web log | Each part explained, hidden values decoded, and signs of an attack or phishing |
| **Raw logs** | Log lines from any system | The fields, and a Splunk `rex` to extract them |
| **Email header** | The full headers of an email | The real sender, SPF, DKIM and DMARC, and the path of the email |
| **Event IDs** | A number such as 4625, or a word | What a Windows or Sysmon event means and when it is normal |
| **Timeline** | Lines from two or more logs | Everything in one time order, also with different time zones |
| **Alert guides** | Nothing, choose an alert | Steps, searches, and signs of a real attack or a false alarm |
| **Incident note** | Your findings | A clean text for your ticket, escalation or handover |

### Get fields out of raw logs

1. Open **Raw logs** and paste a few lines, or choose an example.
2. Look at the fields the app found. Change a name, or remove the tick from a field you do not need.
3. Is a value missing? Highlight it in one of your lines, give it a name, and click **Add**.
4. Copy the text under **Add this to your Splunk search** and put it after your own search.

The table **Tested on your lines** shows the result before you use it. To try `eval`, `stats` or `where` on the same lines, open **Run a Splunk search on these logs**.

![Raw logs with the fields that were found](raw-logs.png)

## Malware

| Tab | Use it to answer |
|---|---|
| **Process check** | Is this program normal? Fill in the parent, the program and the command, or paste a whole Sysmon event 1 or Windows event 4688 |
| **What did you see?** | What kind of malware could it be, and what should I check next? |
| **Hiding places** | Where could it start again after a restart? |
| **Who else has it?** | Did other computers see the same file, hash, domain or address? |
| **Stop and clean** | What do I do now, and in which order? |

This page never opens or runs a file. "No warning sign found" does not prove that something is safe.

![What did you see: ticks on the left, the result on the right](malware-signs.png)

## Convert

1. Paste a rule in Sigma, SPL (Splunk), KQL (Microsoft) or EQL (Elastic), or load an example.
2. Choose the language you want on the right.
3. Read **Check before using**. It tells you what could not be converted exactly.
4. Open **Explanation** to learn what each part does, or **Test on sample logs** to see which events the rule finds.

A converted rule is a starting point. Test it on real logs before you use it.

![A Splunk search converted to Sigma](convert.png)

## Toolkit, Scripts and YAML / XML

- **Toolkit, Regex:** test a pattern on sample logs, and copy it for Splunk, KQL, Sigma, Python, PowerShell or Bash.
- **Toolkit, Decoders:** decode Base64, PowerShell `-EncodedCommand`, URL encoding and more. It can remove several layers by itself.
- **Toolkit, Hashes:** get the hash of a text or a file, find out what type a hash is, and compare two hashes.
- **Toolkit, Mask and collect:** hide names and addresses before you share a log, or collect all IPs, domains and hashes from a text.
- **Scripts:** paste a script to get each line explained and the risky parts marked. **Build a script** gives you ready scripts for common jobs.
- **YAML / XML:** finds mistakes in Sigma rules, Wazuh rules and Sysmon configs, and says how to fix them.

## Practice

There are 96 short challenges in Python, Bash, PowerShell, queries, regex, decoding, YAML and XML, reading scripts, and interview questions.

1. Open **Practice** and choose a topic, or click **Start**.
2. Read the task and write your answer. If you paste one, it is checked at once.
3. If you are stuck, click **Hint**. **Show the answer** is there too.

Your code runs in a closed box with pretend files, separate from your real files. The first Python check takes a few seconds.

![A solved Python challenge](practice.png)

## Library and backups

Click **Save to library** on the Convert and Scripts pages, or in Incident note, to keep something for later. You find it again under **Library**.

Your work is stored only on your computer, so make a backup now and then: open **Library** and click **Download a backup**. To move to another computer, or from the ZIP version to the installed app, click **Load a backup** there and choose that file.

The backup holds your library, practice progress, incident note, log names and malware ticks. It is a plain text file, so keep it as safe as your notes.

## Which tool do I need?

| You have | Go to |
|---|---|
| A strange link | Investigate, URL |
| A reported email | Investigate, Email header |
| Log lines without fields | Investigate, Raw logs |
| An event number you do not know | Investigate, Event IDs |
| An alert and no plan | Investigate, Alert guides |
| A program or command that looks wrong | Malware, Process check |
| One infected computer | Malware, Who else has it? |
| Text that looks encoded | Toolkit, Decoders |
| A script you do not trust | Scripts, Explain a script |
| A rule for another SIEM | Convert |
| A ticket to write | Investigate, Incident note |

## If something does not work

**Windows asks which program should open the file.** You probably clicked a file for Mac and Linux. Double-click **Open-Cyberfriend-Windows** instead.

**It says Cyberfriend is still inside the ZIP file.** Right-click the ZIP file, choose **Extract All**, and start it from the new folder.

**Windows shows "Windows protected your PC".** Choose **More info**, then **Run anyway**. If there is no such button, your computer or company blocks unsigned files. Open `index.html` from the ZIP version instead.

**My progress is gone.** The installed app, the ZIP version and each browser keep their own data. Go back to the way you opened it before, download a backup, and load it in the new one.

**A search finds nothing in Splunk.** Check **Your log names**, the time range and the field names.

**Does it send my data anywhere?** No. Links to sites such as VirusTotal open only when you click them. They then send the site name, address or hash that you are looking up.

Something else? Open an [issue](https://github.com/Gajanand007/cyberfriend/issues) and say what you clicked and what you saw. Do not include real logs, names or addresses from your company.
