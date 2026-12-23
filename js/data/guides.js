/* Step-by-step help for common alerts.
   {win} {sys} {ps} {linux} {web} {proxy} {dns} {fw} {mail} are searches the person can set once.
   {user} {host} {ip} {domain} {sender} are filled in for each alert. */
(function (root) {
  const CF = root.CF, R = String.raw;
  CF.GUIDE_SOURCES = {
    win: ['Windows Security log', 'index=* source="XmlWinEventLog:Security"'], sys: ['Sysmon', 'index=* source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"'], ps: ['PowerShell log', 'index=* source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"'], system: ['Windows System log', 'index=* source="XmlWinEventLog:System"'],
    linux: ['Linux sign-in log', 'index=* sourcetype=linux_secure'], web: ['Web server log', 'index=* sourcetype=access_combined'], proxy: ['Web proxy log', 'index=* tag=proxy'], dns: ['DNS log', 'index=* tag=dns'], fw: ['Firewall log', 'index=* tag=network tag=communicate'], mail: ['Email log', 'index=* tag=email'], cloud: ['Cloud sign-in log (Entra ID)', 'index=* sourcetype="azure:monitor:aad"']
  };
  CF.GUIDE_VARS = { user: ['User', 'asha'], host: ['Computer', 'WS-042'], ip: ['IP address', '203.0.113.45'], domain: ['Domain', 'evil.example'], sender: ['Sender address', 'billing@evil.example'] };
  const g = (id, title, level, what, attack, first, steps, tp, fp, act, extra) => ({ id, title, level, what, attack, first, steps, tp, fp, act, ...extra });
  CF.GUIDES = [
    g('brute-force', 'Brute force: many failed sign-ins on one account', 'Medium. High if one sign-in worked.', 'Someone tries many passwords on one account until one works.', ['T1110.001 Password Guessing'],
      'Did any sign-in succeed after the failures? That one answer decides how serious it is.', [
        ['Count the failures by account, address and reason', 'Shows if it is one source or many, and if the account is real. SubStatus 0xC000006A means the account exists.', R`{win} EventCode=4625 TargetUserName="{user}"
| stats count min(_time) as first max(_time) as last by IpAddress, LogonType, SubStatus
| sort - count`],
        ['Look for a success from the same address', 'A 4624 after many 4625 means the password was found.', R`{win} (EventCode=4624 OR EventCode=4625) IpAddress="{ip}"
| eval result=if(EventCode=4624, "worked", "failed")
| table _time, result, TargetUserName, LogonType, Computer
| sort _time`],
        ['See what else this address touched', 'An attacker rarely stops at one account.', R`{win} EventCode=4625 IpAddress="{ip}"
| stats dc(TargetUserName) as accounts values(TargetUserName) as names count by IpAddress`],
        ['If it worked: what did the account do next?', 'New processes, admin rights and other computers show how far it went.', R`{win} (EventCode=4688 OR EventCode=4672 OR EventCode=4648) SubjectUserName="{user}"
| table _time, EventCode, Computer, NewProcessName, CommandLine
| sort _time`],
        ['Find out what the source is', 'An internal address can be a computer with an old saved password. An outside address should not reach a sign-in page at all.', null]],
      ['A success right after the failures', 'The address is outside your company, or the user does not know it', 'Many accounts from the same address', 'Fast and even speed, such as one try each second'], ['The person changed the password a short time ago, and a phone or service still uses the old one', 'The source is the person\'s own computer', 'LogonType 4 or 5: a task or service with an old password'], ['Block the address', 'If one sign-in worked: reset the password, end all sessions and check MFA', 'Ask the person if it was them'], { linux: R`{linux} "Failed password" OR "Accepted"
| rex "(?<result>Failed|Accepted) \S+ for (?:invalid user )?(?<user>\S+) from (?<src_ip>\S+)"
| stats count by src_ip, user, result
| sort - count` }),
    g('password-spray', 'Password spray: one address, many accounts', 'High', 'Someone tries one or two common passwords on many accounts, so no account gets locked.', ['T1110.003 Password Spraying'],
      'How many different accounts failed from one address, and did any of them succeed?', [
        ['Count the accounts for each address', 'Ten or more accounts with only a few tries each is the pattern.', R`{win} EventCode=4625
| bin _time span=10m
| stats dc(TargetUserName) as accounts count by _time, IpAddress
| where accounts >= 10
| sort - accounts`],
        ['List accounts that worked from that address', 'Each one must be treated as stolen.', R`{win} EventCode=4624 IpAddress="{ip}"
| stats count min(_time) as first by TargetUserName, Computer, LogonType`],
        ['Check Kerberos too', 'A spray against a domain controller shows as 4771 with status 0x18, and not as 4625.', R`{win} EventCode=4771 Status=0x18
| stats dc(TargetUserName) as accounts count by IpAddress
| sort - accounts`],
        ['Check cloud sign-ins', 'Sprays often go to Microsoft 365. Error 50126 means a wrong password.', R`{cloud} "{ip}"
| stats count by user, result
| sort - count`]],
      ['Accounts in alphabetical order', 'The same small number of tries on each account', 'One success among many failures'], ['A shared proxy or VPN address where many people sign in', 'A server whose saved passwords all expired'], ['Block the address', 'Reset every account that worked, and end the sessions', 'Check that MFA is on for all of them']),
    g('strange-signin', 'Strange sign-in: new country or impossible travel', 'Medium. High if there is no MFA.', 'An account signs in from two far places in a short time, or from a place it never used.', ['T1078 Valid Accounts'],
      'Ask the person, by phone or chat and never by email, if they are there now or use a VPN.', [
        ['List recent sign-ins of the account', 'Compare the place, the device and the app with the usual ones.', R`{cloud} "{user}"
| stats count min(_time) as first max(_time) as last by src_ip, app, result
| sort first`],
        ['Who else used this address?', 'Several of your users from one unknown address is a bad sign, or it is a new office.', R`{cloud} "{ip}"
| stats dc(user) as people values(user) as names count by src_ip`],
        ['Look for changes after the sign-in', 'Attackers add an MFA device, make mailbox rules and give apps access.', R`index=* sourcetype="o365:management:activity" "{user}" ("New-InboxRule" OR "Set-InboxRule" OR "UpdateInboxRules" OR "Consent to application" OR "registered security info")
| table _time, Operation, ClientIP, _raw`],
        ['Look for phishing before it', 'It tells you how the password was lost, and who else got the mail.', R`{mail} recipient="{user}*"
| table _time, src_user, subject, url`]],
      ['The person says it was not them', 'MFA was accepted after many requests (MFA fatigue)', 'A new mailbox rule that hides or forwards mail', 'The address belongs to a hosting company'], ['VPN, travel or a phone network that shows another city', 'A mail app that signs in from the provider\'s own servers'], ['End all sessions and reset the password', 'Remove unknown MFA devices, mailbox rules and app access', 'Report it if mail or files were read']),
    g('phishing', 'Phishing: a user reported a mail', 'Medium. High if someone clicked or typed a password.', 'A fake mail tries to steal a password, send malware or start a payment.', ['T1566 Phishing'],
      'Did anyone click, open the file or type a password? Reported early, a mail is a small problem.', [
        ['Check the headers', 'Use the Email header tool in this app. Look at SPF, DKIM, DMARC and Reply-To.', null, 'email'],
        ['Take the links apart without opening them', 'Use the URL tool in this app. Look at the real domain.', null, 'url'],
        ['Find everyone who got it', 'Search by sender, subject and link. Attackers change the sender but keep the link.', R`{mail} (src_user="{sender}" OR url="*{domain}*")
| stats count values(subject) as subjects by recipient`],
        ['Find who clicked', 'Status 200 or 302 means the page opened. POST after it can mean a password was typed.', R`{proxy} url="*{domain}*"
| stats count values(http_method) as methods values(status) as status min(_time) as first by user, src
| sort first`],
        ['If someone clicked: check the account and the computer', 'Look for new sign-ins and new programs after the click.', R`{sys} EventCode=1 Computer="{host}*" (ParentImage="*\\outlook.exe" OR ParentImage="*\\winword.exe" OR ParentImage="*\\excel.exe" OR ParentImage="*\\chrome.exe" OR ParentImage="*\\msedge.exe")
| table _time, User, ParentImage, Image, CommandLine`]],
      ['SPF or DMARC failed, or Reply-To is another domain', 'The link goes to a lookalike domain or a new domain', 'It asks for a password, a payment or secrecy', 'POST to the fake page in the proxy log'], ['A real newsletter or a mailing service', 'A phishing test from your own company. Ask first'], ['Delete the mail from all mailboxes', 'Block the domain and the sender', 'If a password was typed: reset it and end all sessions', 'Thank the person who reported it']),
    g('malware', 'Malware found on a computer', 'High if it ran. Low if it was blocked before running.', 'The antivirus or EDR found a harmful file.', ['T1204 User Execution', 'T1105 Ingress Tool Transfer'],
      'Was it blocked, or did it run? Read the action in the alert, not only the name.', [
        ['Read the antivirus events', '1116 is found, 1117 is an action, and 1118 means the action failed.', R`index=* source="XmlWinEventLog:Microsoft-Windows-Windows Defender/Operational" Computer="{host}*" (EventCode=1116 OR EventCode=1117 OR EventCode=1118 OR EventCode=5001)
| table _time, EventCode, _raw
| sort _time`],
        ['How did the file get there?', 'The program that wrote it tells you: a browser, a mail program or a script.', R`{sys} EventCode=11 Computer="{host}*" (TargetFilename="*\\Downloads\\*" OR TargetFilename="*\\Temp\\*" OR TargetFilename="*\\Public\\*")
| table _time, Image, TargetFilename
| sort _time`],
        ['Did it run, and what did it start?', 'Child processes show what the malware did.', R`{sys} EventCode=1 Computer="{host}*"
| search Image="*\\Users\\*" OR Image="*\\Temp\\*" OR ParentImage="*\\Users\\*" OR ParentImage="*\\Temp\\*"
| table _time, User, ParentImage, Image, CommandLine, Hashes
| sort _time`],
        ['Did it talk to the internet?', 'An outside address is the control server, or a place to get more tools.', R`{sys} EventCode=3 Computer="{host}*" Initiated=true
| stats count min(_time) as first by Image, DestinationIp, DestinationPort, DestinationHostname
| sort - count`],
        ['Is the same file on other computers?', 'Search the hash everywhere. Look the hash up on VirusTotal, but never upload a file that can hold company data.', R`{sys} EventCode=1 Hashes="*PUT_THE_HASH_HERE*"
| stats count min(_time) as first by Computer, User, Image`],
        ['Will it start again?', 'Look for run keys, services and tasks made at the same time.', R`{sys} Computer="{host}*" ((EventCode=13 TargetObject="*\\CurrentVersion\\Run*") OR (EventCode=11 TargetFilename="*\\Startup\\*"))
| table _time, EventCode, Image, TargetObject, Details, TargetFilename`]],
      ['It ran from Downloads, Temp, Public or AppData', 'It has no signature, or a strange one', 'It made network connections or a new start entry', 'The same hash is on several computers'], ['An admin or security tool that IT uses', 'A false detection right after an update: many computers, same signed file', 'A file found inside an old backup or mail archive'], ['Isolate the computer from the network, but do not turn it off', 'Block the hash, the domain and the address', 'Reset passwords used on that computer', 'Reinstall the computer if you are not sure it is clean']),
    g('powershell', 'Suspicious PowerShell', 'High if it downloads or decodes something', 'PowerShell runs hidden, encoded or downloaded code.', ['T1059.001 PowerShell', 'T1027.010 Command Obfuscation'],
      'Decode the command first. Paste it in Toolkit, Decode in this app.', [
        ['See the full command and its parent', 'Word, Excel, mshta or a web server as the parent is a very bad sign.', R`{sys} EventCode=1 Computer="{host}*" (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| table _time, User, ParentImage, ParentCommandLine, CommandLine
| sort _time`],
        ['Read the real code', 'Event 4104 shows the script after decoding.', R`{ps} EventCode=4104 Computer="{host}*"
| table _time, ScriptBlockText, Path
| sort _time`],
        ['Look for known bad words', 'IEX, DownloadString, FromBase64String, hidden window and bypass often come together.', R`{ps} EventCode=4104
| regex ScriptBlockText="(?i)(iex|invoke-expression|downloadstring|frombase64string|-w\w* hid|bypass|amsiutils|virtualalloc|invoke-mimikatz)"
| stats count min(_time) as first by Computer, UserID`],
        ['Where did it connect?', 'Gives you the address to block.', R`{sys} EventCode=3 Computer="{host}*" (Image="*\\powershell.exe" OR Image="*\\pwsh.exe")
| stats count min(_time) as first by DestinationIp, DestinationPort, DestinationHostname`],
        ['What did it start or write?', 'Shows the next stage.', R`{sys} Computer="{host}*" ((EventCode=1 ParentImage="*\\powershell.exe") OR (EventCode=11 Image="*\\powershell.exe"))
| table _time, EventCode, Image, CommandLine, TargetFilename
| sort _time`]],
      ['Encoded and hidden together', 'The parent is Office, a browser, mshta or a web server', 'It downloads from an address nobody knows', 'It changes Defender settings'], ['Management tools such as SCCM, Intune or monitoring, which often use -EncodedCommand', 'A known admin script. Ask the owner and check the path'], ['Isolate the computer if code was downloaded', 'Block the address', 'Save the script from event 4104 as evidence']),
    g('web-attack', 'Web attack: SQL injection, XSS, path traversal', 'Low if every request was blocked. High if one worked.', 'Someone sends attack text to your web site.', ['T1190 Exploit Public-Facing Application'],
      'What did the server answer? 403 or 404 means it probably failed. 200 with a different size needs a look.', [
        ['Decode the request', 'Use the URL tool in this app to see the real attack text.', null, 'url'],
        ['List everything from this address', 'You see if it is a scanner, and what it tried.', R`{web} clientip="{ip}"
| stats count values(status) as status min(_time) as first max(_time) as last by uri_path
| sort - count`],
        ['Compare the answers', 'One request with 200 and an unusual size among many errors can be the one that worked.', R`{web} clientip="{ip}" uri_query=*
| table _time, method, uri_path, uri_query, status, bytes
| sort - bytes`],
        ['Who else sends the same attack?', 'Attackers change addresses.', R`{web} (uri_query="*union*select*" OR uri_query="*%27*" OR uri_query="*../*" OR uri_query="*<script*" OR uri_query="*jndi:*")
| stats count dc(uri_path) as pages by clientip, status
| sort - count`],
        ['Did the web server start a shell?', 'If the web server process starts cmd, sh or PowerShell, the attack worked.', R`{sys} EventCode=1 (ParentImage="*\\w3wp.exe" OR ParentImage="*\\httpd.exe" OR ParentImage="*\\nginx.exe" OR ParentImage="*\\tomcat*.exe" OR ParentImage="*\\php-cgi.exe") (Image="*\\cmd.exe" OR Image="*\\powershell.exe")
| table _time, Computer, ParentImage, CommandLine`]],
      ['Status 200 with a larger answer than normal', 'Status 500 after a quote, which means the text reached the database', 'A new file in the web folder, then requests to it', 'A shell started by the web server'], ['A vulnerability scan by your own team. Check the address and the calendar', 'Normal text that has words such as select or a name such as O\'Brien', 'All requests blocked by the WAF'], ['Block the address, knowing that attackers can change it', 'Tell the owner of the web site which page and value was attacked', 'If it worked: isolate the server and check the database and web folder']),
    g('new-admin', 'New account or new admin rights', 'High if there is no request for it', 'An account was made, or added to a powerful group.', ['T1136 Create Account', 'T1098 Account Manipulation'],
      'Is there a ticket or a request for this change? Ask the person who made it.', [
        ['See who changed what', 'SubjectUserName made the change. TargetUserName is the account or the group.', R`{win} (EventCode=4720 OR EventCode=4722 OR EventCode=4728 OR EventCode=4732 OR EventCode=4756)
| table _time, EventCode, SubjectUserName, TargetUserName, MemberName, MemberSid, Computer
| sort - _time`],
        ['Where did the changing account sign in from?', 'An admin account on an unknown computer is a bad sign.', R`{win} EventCode=4624 TargetUserName="{user}"
| stats count min(_time) as first by IpAddress, LogonType, Computer
| sort - first`],
        ['Was it removed again soon?', 'Add, use and remove within an hour is a way to hide.', R`{win} (EventCode=4728 OR EventCode=4729 OR EventCode=4732 OR EventCode=4733 OR EventCode=4726)
| table _time, EventCode, SubjectUserName, TargetUserName, MemberName
| sort _time`],
        ['What did the new account do?', 'Look for sign-ins to servers.', R`{win} EventCode=4624 TargetUserName="{user}"
| stats count by Computer, IpAddress, LogonType`]],
      ['Nobody knows about it', 'It was made at night or at the weekend', 'The name copies a real account, such as admin1 or svc_backup2', 'It was made from a workstation and not from an admin server'], ['A help desk or HR request', 'Setup of a new server'], ['Disable the account and do not delete it, because you need the evidence', 'Remove the group rights', 'Treat the account that made it as stolen']),
    g('persistence', 'New service or scheduled task', 'Medium. High if the file is in a user folder.', 'A service or task keeps a program running after a restart.', ['T1543.003 Windows Service', 'T1053.005 Scheduled Task'],
      'Look at the file path. Normal services live in Program Files or System32.', [
        ['Read the service details', 'Look for cmd, powershell, random names, and files in Temp or Users.', R`{system} EventCode=7045 Computer="{host}*"
| table _time, Computer, ServiceName, ImagePath, AccountName, StartType`],
        ['Read the task details', 'TaskContent shows the command and when it runs.', R`{win} EventCode=4698 Computer="{host}*"
| table _time, SubjectUserName, TaskName, TaskContent`],
        ['Is it on other computers?', 'On one computer only it is odd. On all at the same time it is probably an update, or an attacker with admin rights.', R`{system} EventCode=7045
| stats dc(Computer) as computers min(_time) as first by ServiceName, ImagePath
| where computers <= 3
| sort - first`],
        ['What ran just before?', 'Finds the program that made it.', R`{sys} EventCode=1 Computer="{host}*" (CommandLine="*schtasks*" OR CommandLine="*sc create*" OR CommandLine="*sc.exe create*" OR CommandLine="*New-Service*" OR CommandLine="*Register-ScheduledTask*")
| table _time, User, ParentImage, CommandLine`]],
      ['A random name, such as kqzxwp', 'The path is in Users, Temp, ProgramData or Public', 'The command is PowerShell, cmd or rundll32', 'PSEXESVC when nobody uses PsExec'], ['Software install or update', 'Remote support and monitoring tools'], ['Save the file and its hash', 'Stop and remove the service or task', 'Look for the first way in']),
    g('lateral', 'Movement to other computers', 'High', 'An attacker uses a stolen account to reach more computers.', ['T1021.001 Remote Desktop Protocol', 'T1021.002 SMB/Windows Admin Shares', 'T1550.002 Pass the Hash'],
      'Should this account ever sign in to these computers?', [
        ['Which computers did the account reach?', 'Many new computers in a short time is the sign.', R`{win} EventCode=4624 TargetUserName="{user}" (LogonType=3 OR LogonType=10)
| stats count min(_time) as first by Computer, IpAddress, LogonType
| sort first`],
        ['Look for admin shares', 'ADMIN$ and C$ are used to copy tools.', R`{win} EventCode=5140 (ShareName="*ADMIN$" OR ShareName="*C$")
| stats count min(_time) as first by SubjectUserName, IpAddress, Computer, ShareName
| sort first`],
        ['Look for remote start of programs', 'PsExec leaves a service. WMI and WinRM show as the parent process.', R`{sys} EventCode=1 (ParentImage="*\\wmiprvse.exe" OR ParentImage="*\\wsmprovhost.exe" OR ParentImage="*\\PSEXESVC.exe" OR ParentImage="*\\services.exe") (Image="*\\cmd.exe" OR Image="*\\powershell.exe")
| table _time, Computer, User, ParentImage, CommandLine`],
        ['Find the first computer', 'Follow IpAddress back, step by step. The first one is where the attack began.', R`{win} EventCode=4624 IpAddress="{ip}"
| stats count min(_time) as first by TargetUserName, Computer
| sort first`]],
      ['A workstation signs in to other workstations', 'A user account reaches servers it never used', 'Tools such as PsExec appear at the same time', 'LogonType 9 or NTLM where Kerberos is normal'], ['Admins, backup, vulnerability scan and software deployment'], ['Isolate the first computer and each one it reached', 'Disable the account', 'Tell your lead now, because this can become ransomware']),
    g('ransomware', 'Ransomware signs', 'Critical', 'Files are being locked, or backups are being deleted.', ['T1486 Data Encrypted for Impact', 'T1490 Inhibit System Recovery'],
      'Isolate first, investigate second. Call your lead now. Minutes matter.', [
        ['Who deletes backups or shadow copies?', 'This is one of the last steps before files are locked.', R`{sys} EventCode=1 (CommandLine="*vssadmin*delete*" OR CommandLine="*shadowcopy*delete*" OR CommandLine="*wbadmin*delete*" OR CommandLine="*bcdedit*recoveryenabled*no*")
| table _time, Computer, User, ParentImage, CommandLine`],
        ['Which computers write very many files?', 'Hundreds of new files in a minute with the same new ending.', R`{sys} EventCode=11
| bin _time span=1m
| stats count by _time, Computer, Image
| where count > 300
| sort - count`],
        ['Find the ransom note', 'The same text file in many folders.', R`{sys} EventCode=11 (TargetFilename="*readme*.txt" OR TargetFilename="*decrypt*" OR TargetFilename="*recover*" OR TargetFilename="*restore*.txt" OR TargetFilename="*.hta")
| stats count min(_time) as first by Computer, TargetFilename
| sort first`],
        ['Which account is used?', 'Usually a domain admin. Disable it.', R`{win} EventCode=4624 LogonType=3
| stats dc(Computer) as computers min(_time) as first by TargetUserName, IpAddress
| where computers > 10
| sort - computers`]],
      ['Shadow copies deleted', 'Security tools stopped on many computers', 'Files with a new ending, and a note'], ['A backup program that cleans old copies. Check the parent process', 'A big file copy or an unzip'], ['Isolate computers from the network, and leave them on', 'Protect the backups: take them offline', 'Disable the used accounts', 'Start your company\'s incident plan']),
    g('beacon', 'Connection to a bad address (command and control)', 'High if the connection was allowed', 'A program on a computer talks to an attacker\'s server, often at an even rhythm.', ['T1071 Application Layer Protocol'],
      'Was the connection allowed, and which program made it?', [
        ['Who talks to this address?', 'Shows every computer, not only the one in the alert.', R`{fw} dest_ip="{ip}"
| stats count sum(bytes_out) as sent min(_time) as first max(_time) as last by src_ip, dest_port, action
| sort - count`],
        ['Which program does it?', 'A browser is less strange than rundll32 or an unknown file.', R`{sys} EventCode=3 (DestinationIp="{ip}" OR DestinationHostname="*{domain}")
| stats count min(_time) as first by Computer, User, Image, DestinationPort`],
        ['Is the rhythm even?', 'Malware calls home every 60 seconds or so. People do not. Count for each minute and look for the same number.', R`{proxy} url="*{domain}*"
| bin _time span=5m
| stats count by _time, src
| sort _time`],
        ['Who looked up the name?', 'Finds computers that tried but were blocked.', R`{sys} EventCode=22 QueryName="*{domain}"
| stats count min(_time) as first by Computer, Image, QueryName`]],
      ['A program that should not use the internet', 'An even rhythm, day and night', 'A new domain, or a bare IP address', 'More data sent out than received'], ['Software that checks for updates', 'An old threat list entry. The address may now belong to someone else', 'Shared hosting or a CDN with many sites on one address'], ['Block the address and the domain', 'Isolate the computer', 'Save the file and its hash before you clean it']),
    g('exfil', 'Large upload (data leaving)', 'High if the data is sensitive', 'Someone sends a lot of data out of the company.', ['T1567 Exfiltration Over Web Service', 'T1048 Exfiltration Over Alternative Protocol'],
      'Where did it go, and is that normal for this person?', [
        ['How much, and to where?', 'Compare with the last 30 days of the same person.', R`{proxy} user="{user}"
| stats sum(bytes_out) as sent count by dest, http_method
| eval MB=round(sent/1024/1024, 1)
| sort - MB
| head 20`],
        ['Who else sends a lot?', 'If many people do, it is probably a business tool.', R`{proxy} http_method=POST
| stats sum(bytes_out) as sent by user, dest
| eval MB=round(sent/1024/1024, 1)
| where MB > 500
| sort - MB`],
        ['Was the data packed first?', 'Attackers make a zip or rar file before they send it.', R`{sys} EventCode=1 Computer="{host}*" (CommandLine="*rar* a *" OR CommandLine="*7z* a *" OR CommandLine="*Compress-Archive*" OR CommandLine="*rclone*" OR CommandLine="*megacmd*")
| table _time, User, Image, CommandLine`],
        ['Which files were opened?', 'Works when file auditing is on.', R`{win} (EventCode=4663 OR EventCode=5145) SubjectUserName="{user}"
| stats dc(ObjectName) as files count by Computer
| sort - files`]],
      ['rclone or MEGA on a server', 'At night, or just before the person leaves the company', 'A new site that nobody else uses'], ['Cloud backup, video calls or OneDrive sync', 'A planned transfer to a partner'], ['Block the site and save the logs', 'Talk to your lead before you talk to the person, because HR or legal may be needed']),
    g('lsass', 'Password theft from memory (LSASS)', 'High', 'A tool reads the memory of lsass.exe to get passwords and hashes.', ['T1003.001 OS Credential Dumping: LSASS Memory'],
      'Which program opened lsass.exe? Security tools do this too.', [
        ['See who opened it', 'GrantedAccess 0x1010, 0x1410 and 0x1fffff are common in attacks.', R`{sys} EventCode=10 TargetImage="*\\lsass.exe"
| stats count min(_time) as first by Computer, SourceImage, GrantedAccess, SourceUser
| sort - first`],
        ['Look for known commands', 'rundll32 with comsvcs.dll and procdump are the usual ways.', R`{sys} EventCode=1 (CommandLine="*comsvcs*" OR CommandLine="*procdump*lsass*" OR CommandLine="*sekurlsa*" OR CommandLine="*lsass.dmp*")
| table _time, Computer, User, ParentImage, CommandLine`],
        ['Was a dump file written?', 'The file can be copied and read later on another computer.', R`{sys} EventCode=11 (TargetFilename="*lsass*" OR TargetFilename="*.dmp")
| table _time, Computer, Image, TargetFilename`],
        ['Which accounts were on that computer?', 'All of them can be stolen. Admins first.', R`{win} EventCode=4624 Computer="{host}*"
| stats count max(_time) as last by TargetUserName, LogonType
| sort - last`]],
      ['The program is in a user folder, or is rundll32, procdump or taskmgr', 'A .dmp file was made', 'New sign-ins to other computers follow'], ['Antivirus, EDR and monitoring agents. Check the signature and the path'], ['Isolate the computer', 'Reset the passwords of every account that was signed in', 'Look for movement to other computers']),
    g('log-cleared', 'Logs were cleared', 'High', 'Someone deleted the event log to hide.', ['T1070.001 Clear Windows Event Logs'],
      'Who did it, and what happened in the hour before? Splunk still has the copies.', [
        ['See who cleared it', '1102 is the Security log. 104 is any other log.', R`index=* (EventCode=1102 OR EventCode=104) Computer="{host}*"
| table _time, EventCode, SubjectUserName, Computer, _raw`],
        ['Read the hour before', 'The logs were already sent to Splunk, so the evidence is still there.', R`{win} Computer="{host}*"
| stats count values(TargetUserName) as accounts by EventCode
| sort - count`],
        ['Look for the command', 'wevtutil cl and Clear-EventLog.', R`{sys} EventCode=1 (CommandLine="*wevtutil* cl *" OR CommandLine="*Clear-EventLog*" OR CommandLine="*Remove-EventLog*")
| table _time, Computer, User, ParentImage, CommandLine`],
        ['Did the computer stop sending logs?', 'Silence is a sign too.', R`{win} Computer="{host}*"
| bin _time span=10m
| stats count by _time
| sort _time`]],
      ['There is no ticket for it', 'New accounts, services or sign-ins just before', 'Several logs cleared at once'], ['A new computer image or planned maintenance'], ['Isolate the computer', 'Save the Splunk results of that day', 'Treat the account as stolen']),
    g('dns-tunnel', 'Strange DNS (tunnel or generated names)', 'Medium', 'Malware hides data in DNS names, or tries many random names to find its server.', ['T1071.004 DNS', 'T1568.002 Domain Generation Algorithms'],
      'Are the names long and random, and do they all end with the same domain?', [
        ['Find long names', 'Normal names are short. Data hidden in DNS makes them long.', R`{sys} EventCode=22
| eval size=len(QueryName)
| where size > 60
| stats count max(size) as longest by Computer, Image
| sort - count`],
        ['Count different names below one domain', 'Hundreds of names used once each is a tunnel.', R`{sys} EventCode=22
| rex field=QueryName "(?<parent>[^.]+\.[^.]+)$"
| stats dc(QueryName) as names count by Computer, parent
| where names > 100
| sort - names`],
        ['See the names for this domain', 'Random letters are the sign. Real words are less strange.', R`{sys} EventCode=22 QueryName="*{domain}"
| stats count by QueryName, Computer, Image
| head 50`]],
      ['Many names, each used once', 'TXT or NULL record types', 'The program is not a browser'], ['Antivirus and mail filters that check files by DNS', 'CDN and cloud names, which are long but well known'], ['Block the domain on the DNS server', 'Isolate the computer', 'Find the program and save it'])
  ];
  /* put the names in. Quotes and pipes are taken out of a value, so it cannot change the search. */
  CF.fillGuide = (spl, vars, src) => spl.replace(/\{(\w+)\}/g, (m, k) => CF.GUIDE_SOURCES[k] ? (src && src[k] && src[k].trim()) || CF.GUIDE_SOURCES[k][1] : k in CF.GUIDE_VARS ? (vars && vars[k] && vars[k].trim().replace(/["|`]/g, '').replace(/\\/g, '\\\\')) || CF.GUIDE_VARS[k][1] : m);
  CF.guideNeeds = (g) => { const t = g.steps.map(s => s[2] || '').join(' ') + (g.linux || ''), u = [...new Set([...t.matchAll(/\{(\w+)\}/g)].map(m => m[1]))]; return { vars: u.filter(k => CF.GUIDE_VARS[k]), src: u.filter(k => CF.GUIDE_SOURCES[k]) }; };
})(globalThis);
