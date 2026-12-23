/* Event IDs: id | log | how much to watch | name | why it matters | fields to read | normal reasons
   Meanings follow the Microsoft documentation (Windows security auditing, Appendix L, and Sysmon). */
(function (root) {
  const CF = root.CF;
  const W = String.raw`
1100|Security|medium|The event logging service has shut down|Logs stop from this moment. Attackers stop logging to hide.|Computer, time|A normal restart of the computer
1102|Security|high|The Security log was cleared|Clearing the log removes evidence. It is rare in normal work.|SubjectUserName, Computer|An admin doing maintenance, which should have a ticket
4608|Security|low|Windows is starting up|Shows when the computer restarted.|Computer, time|Updates and normal restarts
4616|Security|medium|The system time was changed|A changed clock breaks your timeline.|SubjectUserName, PreviousTime, NewTime, ProcessName|The time service (LOCAL SERVICE) does this often
4624|Security|low|A successful sign-in|Shows who got in, how and from where. It answers "did the attack work?"|TargetUserName, LogonType, IpAddress, WorkstationName, AuthenticationPackageName|Happens thousands of times a day. Filter by LogonType
4625|Security|medium|A failed sign-in|Many in a short time mean password guessing.|TargetUserName, IpAddress, LogonType, Status, SubStatus|A changed password saved on a phone, a service or a script
4634|Security|low|A sign-out|With 4624 it shows how long the session was. Match them by the Logon ID.|TargetUserName, TargetLogonId, LogonType|Normal
4647|Security|low|The user started the sign-out|The person signed out on purpose.|TargetUserName, TargetLogonId|Normal
4648|Security|medium|A sign-in with explicit credentials|Someone used another account's password, for example with runas or when moving to another computer.|SubjectUserName, TargetUserName, TargetServerName, ProcessName|Scheduled tasks, runas by admins
4649|Security|high|A replay attack was detected|The same Kerberos message was sent twice.|TargetUserName, WorkstationName|Wrong setup between domain controllers
4657|Security|medium|A registry value was changed|Attackers use the registry to start programs again after a restart.|ObjectName, ObjectValueName, NewValue, ProcessName|Software installs
4662|Security|medium|An operation was done on a directory object|With replication rights it can be DCSync, which steals all password hashes.|SubjectUserName, Properties, ObjectType|Domain controllers doing replication
4663|Security|low|Someone tried to access an object|Shows who opened a file, when auditing is set on it.|SubjectUserName, ObjectName, AccessMask, ProcessName|Backup and antivirus read many files
4670|Security|medium|Permissions on an object were changed|Can open a protected file or key to an attacker.|SubjectUserName, ObjectName, NewSd|Installs and admin work
4672|Security|low|Special privileges given to a new sign-in|Shows that an administrator-level session began.|SubjectUserName, PrivilegeList|Every admin and service account. Look for accounts that should not be admin
4688|Security|medium|A new process was created|Shows what ran. The command line is only there if your company turned it on.|NewProcessName, CommandLine, ParentProcessName, SubjectUserName|Normal. Look for strange parents and folders
4689|Security|low|A process ended|Shows how long a program ran.|ProcessName, SubjectUserName|Normal
4697|Security|high|A service was installed|Attackers use services to run as SYSTEM and to stay after a restart.|ServiceName, ServiceFileName, SubjectUserName|Software installs and updates
4698|Security|high|A scheduled task was created|A common way to stay on a computer.|TaskName, TaskContent, SubjectUserName|Software updaters
4699|Security|medium|A scheduled task was deleted|Attackers delete a task after it ran, to hide it.|TaskName, SubjectUserName|Uninstalls
4700|Security|low|A scheduled task was enabled|An old task was turned on.|TaskName, SubjectUserName|Admin work
4701|Security|medium|A scheduled task was disabled|Can stop a security or backup task.|TaskName, SubjectUserName|Admin work
4702|Security|medium|A scheduled task was updated|An attacker can change a normal task to run something else.|TaskName, TaskContentNew, SubjectUserName|Windows updates its own tasks often
4706|Security|medium|A new trust was created to a domain|A trust can give another domain access to yours.|SubjectUserName, DomainName|Planned domain work
4713|Security|medium|The Kerberos policy was changed|Longer ticket life helps an attacker.|SubjectUserName, KerberosPolicyChange|Planned change
4719|Security|high|The system audit policy was changed|Can turn off the events you need.|SubjectUserName, SubcategoryGuid, AuditPolicyChanges|Group Policy updates
4720|Security|high|A user account was created|Attackers make accounts to come back later.|TargetUserName, SubjectUserName|New staff. Check with the help desk
4722|Security|medium|A user account was enabled|An old, forgotten account can be used again.|TargetUserName, SubjectUserName|New staff, or return from leave
4723|Security|low|Someone tried to change their own password|A failure can mean a guess at the old password.|TargetUserName|Normal password change
4724|Security|medium|Someone tried to reset another account's password|An attacker can take over an account this way.|TargetUserName, SubjectUserName|Help desk resets
4725|Security|low|A user account was disabled|Can lock out people during an attack.|TargetUserName, SubjectUserName|Staff leaving
4726|Security|medium|A user account was deleted|Attackers remove the accounts they made.|TargetUserName, SubjectUserName|Staff leaving
4728|Security|high|A member was added to a global security group|High when the group is Domain Admins.|MemberName, TargetUserName (the group), SubjectUserName|Access requests
4729|Security|low|A member was removed from a global security group|With 4728 just before it, someone had admin rights for a short time.|MemberName, TargetUserName, SubjectUserName|Access clean-up
4732|Security|high|A member was added to a local security group|High when the group is Administrators or Remote Desktop Users.|MemberSid, TargetUserName (the group), SubjectUserName, Computer|Computer setup by IT
4733|Security|low|A member was removed from a local security group|With 4732 just before it, someone had local admin rights for a short time.|MemberSid, TargetUserName, SubjectUserName|Access clean-up
4735|Security|medium|A local security group was changed|Shows changes to important groups.|TargetUserName, SubjectUserName|Admin work
4738|Security|medium|A user account was changed|Look for "password never expires" or no Kerberos pre-authentication.|TargetUserName, UserAccountControl, SubjectUserName|HR and help desk changes
4739|Security|medium|The domain policy was changed|Weaker password or lockout rules help guessing attacks.|SubjectUserName, LockoutThreshold, MinPasswordLength|Planned change
4740|Security|medium|A user account was locked out|The end of many wrong passwords. CallerComputerName shows where they came from.|TargetUserName, TargetDomainName (caller computer)|A phone or service with an old password
4756|Security|high|A member was added to a universal security group|High when the group is Enterprise Admins.|MemberName, TargetUserName, SubjectUserName|Access requests
4765|Security|high|SID History was added to an account|Gives an account hidden rights of another one.|TargetUserName, SourceUserName, SubjectUserName|Domain migration projects
4767|Security|low|A user account was unlocked|After an attack it gives the attacker more tries.|TargetUserName, SubjectUserName|Help desk
4768|Security|low|A Kerberos ticket (TGT) was requested|The first step of a domain sign-in. No pre-authentication (type 0) can be AS-REP roasting.|TargetUserName, IpAddress, Status, TicketEncryptionType, PreAuthType|Every domain sign-in
4769|Security|low|A Kerberos service ticket was requested|Many services by one user with encryption 0x17 can be Kerberoasting.|TargetUserName, ServiceName, IpAddress, TicketEncryptionType|Every use of a domain service
4771|Security|medium|Kerberos pre-authentication failed|Status 0x18 means a wrong password. It is the 4625 of the domain controller.|TargetUserName, IpAddress, Status|Mistyped or old password
4776|Security|low|A domain controller checked an NTLM password|Shows password guessing over NTLM. It names the workstation, not the IP.|TargetUserName, Workstation, Status|Older apps
4778|Security|low|A Remote Desktop session was reconnected|Shows the client name and address.|AccountName, ClientName, ClientAddress|Normal for admins
4779|Security|low|A Remote Desktop session was disconnected|The session can still be running.|AccountName, ClientName, ClientAddress|Normal for admins
4781|Security|medium|An account name was changed|A computer account renamed like a domain controller can be an attack (noPac).|OldTargetUserName, NewTargetUserName, SubjectUserName|Name changes after marriage and similar
4794|Security|high|Someone tried to set the restore mode password of a domain controller|That password gives full control of the domain controller.|SubjectUserName, Workstation|Planned recovery work
4798|Security|low|The local groups of a user were listed|Attackers look for admin rights.|TargetUserName, SubjectUserName, CallerProcessName|Windows and management tools
4799|Security|low|The members of a local group were listed|Attackers look for local admins.|TargetUserName, SubjectUserName, CallerProcessName|Windows and management tools
4946|Security|medium|A rule was added to the Windows Firewall|Can open the computer to the attacker.|RuleName, Computer|Software installs
4950|Security|medium|A Windows Firewall setting was changed|Can turn off protection.|SettingType, SettingValue|Group Policy
4964|Security|high|Special groups were given to a new sign-in|A watched group has just signed in.|TargetUserName, SidList|Expected use of that group
5136|Security|medium|A directory object was changed|Shows changes to Group Policy, delegation and permissions.|SubjectUserName, ObjectDN, AttributeLDAPDisplayName, AttributeValue|Admin work
5140|Security|low|A network share was accessed|ADMIN$ or C$ from a workstation can be movement to another computer.|SubjectUserName, IpAddress, ShareName|File servers
5145|Security|low|A shared file was checked for access|Shows the file name. PSEXESVC or many files in a short time are signs.|SubjectUserName, IpAddress, ShareName, RelativeTargetName|File servers
5156|Security|low|The Windows Firewall allowed a connection|Shows which program talked to which address.|Application, DestAddress, DestPort, Direction|Normal and very noisy
7034|System|medium|A service stopped without warning|An exploit can crash a service.|ServiceName|Software bugs
7036|System|low|A service started or stopped|A stopped security service is a sign.|ServiceName, state|Normal
7040|System|medium|The start type of a service was changed|Security services set to disabled are a sign.|ServiceName, SubjectUserName|Updates
7045|System|high|A new service was installed|PsExec and many attack tools leave this. Look at the file path.|ServiceName, ImagePath, AccountName, StartType|Software and driver installs
104|System|high|An event log was cleared|Same as 1102, but for logs other than Security.|Channel, SubjectUserName|Planned maintenance
6005|System|low|The event log service was started|Shows a restart.|Computer, time|Restarts
6006|System|low|The event log service was stopped|Shows a clean shutdown.|Computer, time|Shutdowns
6008|System|medium|The last shutdown was not expected|A crash, a power cut or a forced restart.|Computer, time|Power problems
4103|PowerShell|medium|PowerShell module logging|Shows commands with their values.|Payload, ContextInfo|Admin scripts
4104|PowerShell|medium|PowerShell script block|The real code, after decoding. The best event for PowerShell attacks.|ScriptBlockText, Path, UserID|Admin scripts and management tools
400|Windows PowerShell|low|The PowerShell engine started|HostVersion 2.0 can be an attacker who avoids logging.|HostApplication, EngineVersion|Normal
1116|Defender|high|Defender found malware|Check the action and the path. Found does not always mean removed.|Threat Name, Path, Process Name, User|Test files, admin tools
1117|Defender|medium|Defender took action on malware|See if the action worked.|Threat Name, Action, Path|Normal clean-up
1118|Defender|high|Defender could not finish the action|The malware can still be there.|Threat Name, Error Code|The file was in use
5001|Defender|high|Real-time protection was turned off|Attackers turn it off before they run tools.|Computer, time|Another antivirus was installed
5007|Defender|medium|The Defender settings were changed|Look for a new exclusion.|Old Value, New Value|Group Policy
106|Task Scheduler|medium|A scheduled task was registered|Same as 4698, but on by default more often.|TaskName, UserContext|Software updaters
200|Task Scheduler|low|A task action started|Shows what the task ran.|TaskName, ActionName|Normal
1149|Remote Desktop|medium|A network connection reached Remote Desktop|Shows the user and address before the session. It does not prove that the sign-in worked, so check 4624.|User, Domain, Source Network Address|Admin work
21|Remote Desktop|low|Remote Desktop session sign-in worked|The person reached the desktop.|User, Source Network Address, Session ID|Admin work
25|Remote Desktop|low|Remote Desktop session was reconnected|The person came back to an open session.|User, Source Network Address|Admin work`;
  const S = String.raw`
1|medium|Process created|What ran, with the full command, its parent and its hash. Start here.|Image, CommandLine, ParentImage, User, Hashes|Normal. Look for strange parents and folders
2|medium|A file's creation time was changed|Attackers make a new file look old.|Image, TargetFilename, CreationUtcTime, PreviousCreationUtcTime|Browsers, sync tools and unzip tools
3|medium|Network connection|Which program talked to which address.|Image, DestinationIp, DestinationPort, DestinationHostname, User|Browsers. Look for powershell.exe, rundll32.exe and unknown programs
4|high|The Sysmon service state changed|Attackers stop Sysmon.|State, time|Updates and restarts
5|low|Process ended|Shows how long it ran.|Image, ProcessGuid|Normal
6|medium|Driver loaded|A weak or unsigned driver can turn off security tools.|ImageLoaded, Signed, Signature, Hashes|New hardware
7|low|DLL loaded|An unsigned DLL in a user folder can be DLL side-loading.|Image, ImageLoaded, Signed, Signature|Very noisy
8|high|A process started a thread in another process|A classic way to inject code.|SourceImage, TargetImage, StartModule|Some security and debug tools
9|medium|Raw disk read|Reading the disk directly can steal locked files such as the password database.|Image, Device|Backup and disk tools
10|medium|A process opened another process|High when the target is lsass.exe, because passwords are in its memory.|SourceImage, TargetImage, GrantedAccess, CallTrace|Antivirus and monitoring tools
11|medium|File created|Shows dropped files. Watch Temp, Public, Startup and Downloads.|Image, TargetFilename|Normal and noisy
12|low|Registry key created or deleted|Part of changes to startup and settings.|EventType, Image, TargetObject|Normal
13|medium|Registry value set|Run keys and service paths keep malware on the computer.|Image, TargetObject, Details|Installs
14|low|Registry key or value renamed|Can hide a startup entry.|TargetObject, NewName|Rare
15|medium|Alternate data stream created|Zone.Identifier shows that a file came from the internet, and often from where.|Image, TargetFilename, Contents, Hash|Every browser download
16|high|The Sysmon configuration changed|Can stop the events you need.|Configuration, ConfigurationFileHash|Your own Sysmon update
17|medium|Named pipe created|Attack tools use known pipe names, such as \PSEXESVC or \msagent_.|PipeName, Image|Many normal programs
18|medium|Named pipe connected|The other end of event 17.|PipeName, Image|Many normal programs
19|high|WMI event filter created|Part one of a hidden WMI start method.|Operation, User, Name, Query|Rare. Some management tools
20|high|WMI event consumer created|Part two: what will run.|Operation, User, Name, Destination|Rare. Some management tools
21|high|WMI filter and consumer connected|Part three. From now on it works after each restart.|Consumer, Filter, User|Rare. Some management tools
22|low|DNS query|Which program asked for which name.|Image, QueryName, QueryResults|Normal and noisy
23|medium|File deleted, copy kept|Attackers delete their tools. Sysmon can keep a copy.|Image, TargetFilename, Hashes|Temp files
24|low|Clipboard changed|Shows copied text when it is turned on.|Image, Session|Privacy matters, so many companies keep it off
25|high|Process tampering|The program in memory was replaced (process hollowing).|Image, Type|Some browsers and protected apps
26|medium|File deleted, only logged|Like 23, without the copy.|Image, TargetFilename, Hashes|Temp files
27|medium|A new executable file was blocked|Sysmon stopped a program file from being written.|Image, TargetFilename, Hashes|Depends on your rules
28|medium|File shredding was blocked|A tool tried to overwrite a file so nobody can recover it.|Image, TargetFilename|Privacy tools
29|medium|A new executable file was found|A program file was written to disk.|Image, TargetFilename, Hashes|Installs and updates
255|medium|Sysmon error|Events can be missing.|ID, Description|A very busy computer`;
  const rows = (t) => t.trim().split('\n').map(l => l.split('|'));
  const SRC = { Security: 'source="XmlWinEventLog:Security"', System: 'source="XmlWinEventLog:System"', PowerShell: 'source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational"', 'Windows PowerShell': 'source="XmlWinEventLog:Windows PowerShell"', Defender: 'source="XmlWinEventLog:Microsoft-Windows-Windows Defender/Operational"', 'Task Scheduler': 'source="XmlWinEventLog:Microsoft-Windows-TaskScheduler/Operational"', 'Remote Desktop': 'source="XmlWinEventLog:Microsoft-Windows-TerminalServices*"', Sysmon: 'source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"' };
  CF.EVENTS = [...rows(W).map(r => ({ id: +r[0], log: r[1], watch: r[2], name: r[3], why: r[4], fields: r[5], normal: r[6] })), ...rows(S).map(r => ({ id: +r[0], log: 'Sysmon', watch: r[1], name: r[2], why: r[3], fields: r[4], normal: r[5] }))];
  CF.EVENTS.forEach(e => { const f = ['Security', 'Sysmon'].includes(e.log) ? e.fields.replace(/\([^)]*\)/g, '').split(',').map(x => x.trim()).filter(x => /^[A-Z]\w+$/.test(x) && x !== 'Computer') : []; e.spl = `index=* ${SRC[e.log]} EventCode=${e.id}\n| table _time, Computer${f.length ? ', ' + f.join(', ') : ', _raw'}`; });
  CF.LOGON_TYPES = [['2', 'Interactive', 'At the keyboard of the computer.'], ['3', 'Network', 'Over the network, such as a file share. Most password attacks from other computers show this.'], ['4', 'Batch', 'A scheduled task.'], ['5', 'Service', 'A Windows service started.'], ['7', 'Unlock', 'The screen was unlocked.'], ['8', 'NetworkCleartext', 'Over the network, with the password sent to the server as plain text. Common with IIS basic login.'], ['9', 'NewCredentials', 'runas /netonly. Also seen with pass-the-hash tools.'], ['10', 'RemoteInteractive', 'Remote Desktop.'], ['11', 'CachedInteractive', 'With a saved password, because no domain controller could be reached. Normal for laptops away from the office.']];
  CF.FAIL_CODES = [['0xC0000064', 'The user name does not exist.', 'Many different names mean someone is guessing user names.'], ['0xC000006A', 'The user name is right, but the password is wrong.', 'Many mean password guessing on a real account.'], ['0xC000006D', 'Wrong user name or password.', 'The general code. Read SubStatus for the real reason.'], ['0xC000006E', 'The account has a restriction.', 'The password can be right.'], ['0xC000006F', 'Sign-in outside allowed hours.', 'The password was right, so check with the person.'], ['0xC0000070', 'Sign-in from a computer that is not allowed.', 'The password was right, so check with the person.'], ['0xC0000071', 'The password has expired.', 'Usually normal.'], ['0xC0000072', 'The account is disabled.', 'Someone is using an old account. Ask why.'], ['0xC000015B', 'This kind of sign-in is not allowed on this computer.', 'The password was right.'], ['0xC0000193', 'The account has expired.', 'Someone is using an old account.'], ['0xC0000224', 'The password must be changed at the next sign-in.', 'Usually normal.'], ['0xC0000234', 'The account is locked.', 'Look for the wrong passwords just before this.'], ['0xC000005E', 'No sign-in server was available.', 'Usually a network problem, not an attack.'], ['0xC0000133', 'The clocks are too far apart.', 'Usually a time problem.'], ['0x6', 'Kerberos: the user name does not exist.', 'In 4768. Many names mean guessing.'], ['0x12', 'Kerberos: the account is disabled, expired or locked.', 'In 4768 and 4771.'], ['0x17', 'Kerberos: the password has expired. As an encryption type, it means RC4.', 'As TicketEncryptionType in 4769, it is a sign of Kerberoasting.'], ['0x18', 'Kerberos: wrong password.', 'In 4771. Count them like 4625.'], ['0x25', 'Kerberos: the clocks are too far apart.', 'Usually a time problem.']];
  /* search by number, name or meaning */
  CF.findEvents = (q, log) => { const L = CF.EVENTS.filter(e => !log || e.log === log); q = q.trim().toLowerCase().replace(/^(?:event\s*(?:id|code)?|sysmon|eid)[\s:=]*(?=\d)/, ''); if (!q) return L; if (/^\d+$/.test(q)) return L.filter(e => String(e.id) === q).concat(L.filter(e => String(e.id) !== q && String(e.id).startsWith(q) && q.length > 1)); const w = q.split(/\s+/); return L.map(e => { const n = e.name.toLowerCase(), t = [n, e.why, e.fields, e.log, e.normal].join(' ').toLowerCase(); return { e, s: w.every(x => n.includes(x)) ? 2 : w.every(x => t.includes(x)) ? 1 : 0 }; }).filter(x => x.s).sort((a, b) => b.s - a.s).map(x => x.e); };
})(globalThis);
