(function (root) {
  const CF = root.CF, R = String.raw;
  /* same task, side by side: [task, SPL, KQL, EQL, Sigma] */
  CF.CHEAT_QUERY = [
    ['Start a query', R`index=win EventCode=4625`, R`SecurityEvent
| where EventID == 4625`, R`any where event.code == "4625"`, R`logsource:
    product: windows
    service: security`],
    ['Exact value, any case', R`User="bob"`, R`AccountName =~ "bob"`, R`user.name : "bob"`, R`User: 'bob'`],
    ['Exact value, case matters', R`| where User="bob"`, R`AccountName == "bob"`, R`user.name == "bob"`, R`User|cased: 'bob'`],
    ['Contains', R`CommandLine="*http*"`, R`ProcessCommandLine contains "http"`, R`process.command_line : "*http*"`, R`CommandLine|contains: 'http'`],
    ['Starts with', R`User="svc_*"`, R`AccountName startswith "svc_"`, R`user.name : "svc_*"`, R`User|startswith: 'svc_'`],
    ['Ends with', R`Image="*\\cmd.exe"`, R`FolderPath endswith @"\cmd.exe"`, R`process.executable : "*\\cmd.exe"`, R`Image|endswith: '\cmd.exe'`],
    ['Any of a list', R`User IN ("bob", "eve")`, R`AccountName in~ ("bob", "eve")`, R`user.name in~ ("bob", "eve")`, R`User:
    - 'bob'
    - 'eve'`],
    ['Not', R`NOT User="bob"`, R`AccountName !~ "bob"`, R`not user.name : "bob"`, R`condition: selection and not filter`],
    ['Regex', R`| regex CommandLine="\d{3}"`, R`ProcessCommandLine matches regex @"\d{3}"`, R`process.command_line regex ".*[0-9]{3}.*"`, R`CommandLine|re: '\d{3}'`],
    ['IP range', R`SourceIp="10.0.0.0/8"`, R`ipv4_is_in_range(LocalIP, "10.0.0.0/8")`, R`cidrMatch(source.ip, "10.0.0.0/8")`, R`SourceIp|cidr: '10.0.0.0/8'`],
    ['Field is empty', R`NOT User=*`, R`isempty(AccountName)`, R`?user.name == null`, R`User: null`],
    ['Count by field', R`| stats count by User`, R`| summarize count() by AccountName`, 'Not in EQL. Use ES|QL or a threshold rule.', 'Correlation rule: type event_count'],
    ['Count different values', R`| stats dc(User) by SourceIp`, R`| summarize dcount(AccountName) by RemoteIP`, 'Not in EQL. Use ES|QL or a threshold rule.', 'Correlation rule: type value_count'],
    ['Only above a limit', R`| where count > 10`, R`| where count_ > 10`, R`[ ... ] with runs=11`, R`condition:
    gt: 10`],
    ['Time blocks', R`| bin _time span=5m`, R`bin(TimeGenerated, 5m)`, R`with maxspan=5m`, R`timespan: 5m`],
    ['Last 24 hours', R`earliest=-24h`, R`| where TimeGenerated > ago(24h)`, 'Set in the time picker or the request', 'Set in the SIEM'],
    ['Choose columns', R`| table _time, User`, R`| project TimeGenerated, AccountName`, 'Not needed. It returns whole events.', R`fields:
    - User`],
    ['New field', R`| eval risk=if(count>10,"high","low")`, R`| extend risk = iff(count_ > 10, "high", "low")`, 'Not in EQL', 'Not in Sigma'],
    ['Pull text out', R`| rex field=_raw "from (?<ip>\S+)"`, R`| extend ip = extract(@"from (\S+)", 1, SyslogMessage)`, 'Not in EQL', 'Not in Sigma'],
    ['Sort, biggest first', R`| sort - count`, R`| sort by count_ desc`, 'Not in EQL', 'Not in Sigma'],
    ['First A, then B', R`| transaction host startswith="A" endswith="B"`, 'join, or the scan operator', R`sequence by host.id
  [process where ...]
  [network where ...]`, 'Correlation rule: type temporal_ordered']
  ];
  /* [task, PowerShell, Python, Bash] */
  CF.CHEAT_SCRIPT = [
    ['Variable', R`$name = "bob"`, R`name = "bob"`, R`name="bob"`],
    ['Print', R`Write-Host "Hi $name"`, R`print(f"Hi {name}")`, R`echo "Hi $name"`],
    ['If', R`if ($n -gt 5) { "big" }`, R`if n > 5:
    print("big")`, R`if [ "$n" -gt 5 ]; then echo big; fi`],
    ['Loop over a list', R`foreach ($x in $list) { $x }`, R`for x in items:
    print(x)`, R`for x in a b c; do echo "$x"; done`],
    ['Read a file by line', R`Get-Content app.log | ForEach-Object { $_ }`, R`for line in open("app.log"):
    print(line.strip())`, R`while IFS= read -r line; do echo "$line"; done < app.log`],
    ['Search text', R`Select-String -Path app.log -Pattern 'error'`, R`re.search(r"error", line, re.I)`, R`grep -i 'error' app.log`],
    ['Find files', R`Get-ChildItem -Recurse -Filter *.log`, R`Path(".").rglob("*.log")`, R`find . -name '*.log'`],
    ['File hash', R`Get-FileHash app.exe`, R`hashlib.sha256(open("app.exe", "rb").read()).hexdigest()`, R`sha256sum app.exe`],
    ['List processes', R`Get-Process`, R`psutil.process_iter()  # extra library`, R`ps aux`],
    ['Open connections', R`Get-NetTCPConnection`, R`psutil.net_connections()  # extra library`, R`ss -tunap`],
    ['Services', R`Get-Service`, 'Windows: psutil.win_service_iter()', R`systemctl list-units --type=service`],
    ['Local users', R`Get-LocalUser`, R`import pwd; pwd.getpwall()  # Linux`, R`cut -d: -f1 /etc/passwd`],
    ['Scheduled jobs', R`Get-ScheduledTask`, 'Run the system tool with subprocess', R`crontab -l; systemctl list-timers`],
    ['Web request', R`Invoke-RestMethod https://api.example.com`, R`urllib.request.urlopen("https://api.example.com").read()`, R`curl -s https://api.example.com`],
    ['Read JSON', R`Get-Content a.json -Raw | ConvertFrom-Json`, R`json.load(open("a.json"))`, R`jq . a.json`],
    ['Count values', R`$list | Group-Object | Sort-Object Count -Descending`, R`Counter(items).most_common()`, R`sort list.txt | uniq -c | sort -rn`],
    ['Decode Base64', R`[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String($s))`, R`base64.b64decode(s).decode()`, R`echo "$s" | base64 -d`],
    ['Handle an error', R`try { Get-Item x -ErrorAction Stop } catch { "failed" }`, R`try:
    open("x")
except FileNotFoundError:
    print("failed")`, R`cat x || echo failed`]
  ];
})(globalThis);
