/* Script reader: explains lines and flags risky parts. It reads text only and never runs anything. */
(function (root) {
  const CF = root.CF;
  const dict = (s) => Object.fromEntries(s.trim().split('\n').map(l => { const i = l.indexOf('|'); return [l.slice(0, i).trim().toLowerCase(), l.slice(i + 1).trim()]; }));

  const KB = {
    powershell: dict(`
      get-winevent|reads Windows event logs. -FilterHashtable is the fast way to filter.
      get-eventlog|reads classic event logs (older command, Windows PowerShell only).
      get-process|lists running programs.
      stop-process|ends a program.
      start-process|starts a program.
      get-service|lists Windows services.
      new-service|creates a Windows service.
      set-service|changes a service.
      get-ciminstance|asks Windows (WMI) for system details, such as processes with their command lines.
      get-wmiobject|older form of Get-CimInstance.
      invoke-wmimethod|runs a WMI action, which can start programs on other computers.
      invoke-cimmethod|runs a WMI action, which can start programs on other computers.
      get-nettcpconnection|lists network connections and listening ports.
      get-childitem|lists files and folders (like ls or dir).
      get-content|reads a text file.
      set-content|writes a file, replacing what was there.
      add-content|adds text to the end of a file.
      out-file|writes output to a file.
      get-filehash|calculates a file's hash. SHA-256 by default.
      get-itemproperty|reads values, often from the registry.
      set-itemproperty|changes a value, often in the registry.
      new-itemproperty|creates a new registry value.
      remove-item|deletes files or registry keys.
      copy-item|copies files.
      move-item|moves files.
      test-path|checks whether a file or key exists.
      select-string|searches text with a regex (like grep).
      where-object|keeps only the items that match a test.
      foreach-object|does something with each item.
      select-object|chooses which columns or how many rows to keep.
      sort-object|sorts the results.
      group-object|groups equal values and counts them.
      measure-object|counts or adds up.
      format-table|shows the result as a table.
      format-list|shows the result as a list.
      export-csv|saves the result as a CSV file.
      import-csv|reads a CSV file.
      convertfrom-json|turns JSON text into objects.
      convertto-json|turns objects into JSON text.
      invoke-webrequest|requests a web address or downloads a file.
      invoke-restmethod|calls a web API and reads the reply.
      invoke-expression|runs text as code.
      invoke-command|runs commands, often on another computer.
      enter-pssession|opens a remote session.
      new-object|creates a .NET object.
      add-type|loads or compiles .NET code.
      add-mppreference|changes Microsoft Defender settings, such as exclusions.
      set-mppreference|changes Microsoft Defender settings.
      get-mpcomputerstatus|shows whether Microsoft Defender is on.
      get-localuser|lists local accounts.
      new-localuser|creates a local account.
      get-localgroupmember|lists who is in a local group.
      add-localgroupmember|adds an account to a local group.
      get-aduser|looks up Active Directory users.
      get-adcomputer|looks up Active Directory computers.
      get-adgroupmember|lists who is in an Active Directory group.
      get-scheduledtask|lists scheduled tasks.
      register-scheduledtask|creates a scheduled task.
      new-scheduledtaskaction|sets what a scheduled task will run.
      new-scheduledtasktrigger|sets when a scheduled task will run.
      set-executionpolicy|changes which scripts may run.
      get-date|gets the current date and time.
      get-credential|asks for a user name and password.
      write-host|prints to the screen.
      write-output|sends a value to the output.
      write-warning|prints a warning.
      start-sleep|waits.
      import-module|loads a module of extra commands.
      test-connection|pings a computer.
      resolve-dnsname|looks up a domain name.
      clear-eventlog|clears an event log.
      wevtutil|the event log tool. "cl" clears a log.
      schtasks|creates or lists scheduled tasks.
      reg|reads or changes the registry.
      net|manages users, groups and shares.
      sc.exe|manages services.
      param|the inputs the script accepts.
      iex|short for Invoke-Expression: runs text as code.
      iwr|short for Invoke-WebRequest: requests a web address.
      irm|short for Invoke-RestMethod: calls a web address.
      gci|short for Get-ChildItem: lists files.
      gc|short for Get-Content: reads a file.
      sls|short for Select-String: searches text.
      powershell|starts PowerShell.
      powershell.exe|starts PowerShell.`),
    bash: dict(`
      grep|finds lines that match a pattern.
      egrep|grep with extended patterns.
      zgrep|grep inside compressed files.
      awk|works on columns of text. $1 is the first column.
      sed|edits text as it passes through, such as find and replace.
      cut|keeps chosen columns or characters.
      sort|sorts lines. -n is by number, -r is reversed.
      uniq|joins repeated neighbouring lines. -c counts them, so sort first.
      head|shows the first lines.
      tail|shows the last lines. -f keeps watching.
      wc|counts lines, words or characters.
      cat|prints files.
      tac|prints a file from the last line up.
      less|shows text page by page.
      echo|prints text.
      printf|prints formatted text.
      find|finds files by name, age, size or permissions.
      xargs|passes the input to another command as arguments.
      ls|lists files.
      cd|changes folder.
      pwd|prints the current folder.
      cp|copies files.
      mv|moves or renames files.
      rm|deletes files.
      mkdir|makes a folder.
      touch|creates an empty file or changes its time.
      chmod|changes file permissions. +x makes a file runnable.
      chown|changes the owner of a file.
      chattr|changes special file flags. +i stops anyone changing the file.
      ps|lists running programs.
      kill|ends a program by its number.
      pkill|ends programs by name.
      top|shows programs by CPU use.
      ss|lists network connections and listening ports.
      netstat|older tool that lists network connections.
      lsof|lists open files and which program holds them.
      ip|shows or changes network settings.
      ping|checks whether a host answers.
      dig|looks up DNS records.
      nslookup|looks up DNS records.
      nc|netcat: opens raw network connections.
      ncat|netcat: opens raw network connections.
      nmap|scans for open ports.
      curl|requests a web address.
      wget|downloads files.
      ssh|connects to another computer.
      scp|copies files over SSH.
      journalctl|reads the systemd log. -u chooses a service.
      last|shows recent sign-ins.
      lastb|shows failed sign-ins (needs root).
      who|shows who is signed in now.
      w|shows who is signed in and what they are doing.
      whoami|prints the current user.
      id|shows the user's number and groups.
      sudo|runs a command as root.
      su|switches user.
      useradd|creates a user.
      usermod|changes a user, such as their groups.
      passwd|changes a password.
      crontab|lists or edits scheduled jobs.
      systemctl|starts, stops or lists services.
      sha256sum|calculates SHA-256 hashes.
      sha1sum|calculates SHA-1 hashes.
      md5sum|calculates MD5 hashes.
      base64|encodes or decodes Base64. -d decodes.
      xxd|shows or reads hex.
      strings|prints readable text inside a binary file.
      file|says what type a file is.
      tar|packs or unpacks archives.
      gzip|compresses files.
      gunzip|unpacks gzip files.
      jq|reads and filters JSON.
      tcpdump|captures network traffic.
      iptables|manages firewall rules.
      date|prints or calculates dates.
      sleep|waits.
      read|reads a line of input into a variable.
      export|makes a variable available to other programs.
      set|changes how the shell behaves. -euo pipefail stops the script on errors.
      test|checks a condition.
      eval|runs text as code.
      exec|replaces the shell with another program, or redirects its input and output.
      source|runs another file in this shell.
      nohup|keeps a program running after sign-out.
      bash|starts a Bash shell, or runs the script given to it.
      sh|starts a shell, or runs the script given to it.
      python3|runs Python.
      python|runs Python.
      history|shows or clears past commands.
      unset|removes a variable.
      tee|writes to a file and the screen at once.
      tr|replaces or deletes characters.
      diff|shows the differences between files.
      uname|shows the system's name and version.
      hostname|shows the computer's name.
      df|shows disk space.
      du|shows how much space folders use.
      exit|ends the script. 0 means success.
      return|ends a function.
      local|makes a variable that exists only inside the function.
      stat|shows a file's details, including its times.
      command|runs or checks for a command.
      mktemp|makes a temporary file with a safe name.
      dd|copies raw data. It can overwrite whole disks.`),
    batch: dict(`
      echo|prints text. "echo off" hides the commands.
      @echo|"@echo off" hides the commands as they run.
      set|sets a variable. set /p asks the user.
      if|does something only when a test is true.
      for|repeats for each item. for /f reads lines from a file or command.
      goto|jumps to a :label.
      call|runs another batch file or label, then comes back.
      rem|a comment.
      dir|lists files.
      cd|changes folder.
      copy|copies files.
      xcopy|copies folders.
      robocopy|copies folders reliably.
      move|moves files.
      del|deletes files.
      erase|deletes files.
      rd|deletes a folder.
      rmdir|deletes a folder.
      md|makes a folder.
      mkdir|makes a folder.
      type|prints a file.
      find|finds text in a file.
      findstr|finds text with simple patterns (like grep).
      tasklist|lists running programs.
      taskkill|ends a program.
      netstat|lists network connections.
      ipconfig|shows network settings.
      net|manages users, groups, shares and services.
      sc|manages services.
      reg|reads or changes the registry.
      schtasks|creates or lists scheduled tasks.
      wmic|asks Windows for system details (being removed from new Windows versions).
      wevtutil|the event log tool. "cl" clears a log.
      powershell|starts PowerShell.
      powershell.exe|starts PowerShell.
      certutil|a certificate tool that can also download and decode files.
      bitsadmin|a download tool.
      start|opens a program in a new window.
      timeout|waits.
      ping|checks a host. Also used as a simple delay.
      attrib|changes file flags. +h hides a file.
      icacls|changes file permissions.
      vssadmin|manages shadow copies (Windows backups).
      whoami|prints the current user.
      systeminfo|shows system details.
      exit|ends the script.
      pause|waits for a key.
      setlocal|keeps variable changes inside this script.
      endlocal|ends setlocal.
      cls|clears the screen.`),
    python: dict(`
      import os|gives access to files, folders and environment variables.
      import sys|gives access to the script's arguments and exit.
      import re|loads regular expressions.
      import json|loads JSON reading and writing.
      import csv|loads CSV reading and writing.
      import hashlib|loads hashing (MD5, SHA-256 and others).
      import base64|loads Base64 encoding and decoding.
      import socket|loads raw network connections.
      import subprocess|lets the script run other programs.
      import requests|loads the popular library for web requests.
      import urllib|loads the built-in web request tools.
      import ctypes|lets the script call Windows or C functions directly.
      import pickle|loads object storage. Loading an untrusted pickle can run code.
      import time|loads clocks and waiting.
      import datetime|loads dates and times.
      import argparse|reads command-line options.
      import pathlib|works with file paths.
      import collections|loads Counter, defaultdict and other containers.
      import ipaddress|checks and compares IP addresses.
      import logging|writes log messages.
      import psutil|reads processes and connections (extra library).
      import zlib|compresses and unpacks data.
      import paramiko|connects over SSH (extra library).
      import winreg|reads and changes the Windows registry.
      open(|opens a file. "with" closes it automatically.
      print(|prints to the screen.
      re.findall(|returns every match of a regex.
      re.search(|finds the first match of a regex.
      re.compile(|prepares a regex for repeated use.
      counter(|counts how often each value appears.
      .most_common(|gives the most frequent values first.
      json.load|turns JSON into Python data.
      json.dump|turns Python data into JSON.
      requests.get(|asks a web address for data.
      requests.post(|sends data to a web address.
      urlopen(|requests a web address.
      hashlib.|calculates a hash.
      .hexdigest(|gives the hash as hex text.
      b64decode(|decodes Base64.
      subprocess.|runs another program.
      os.system(|runs a command in the shell.
      os.dup2(|points input or output somewhere else, such as a network connection.
      os.walk(|goes through every folder and file.
      os.environ|reads environment variables, a good place for API keys.
      os.getenv|reads environment variables, a good place for API keys.
      socket.socket(|creates a network connection.
      .connect(|connects to an address and port.
      .split(|cuts text into pieces.
      .strip(|removes spaces and line breaks at the ends.
      .append(|adds an item to a list.
      .rglob(|finds files in all subfolders.
      .glob(|finds files by name pattern.
      sys.argv|the words typed after the script name.
      argparse.|sets up command-line options.
      exec(|runs text as code.
      eval(|works out text as code.
      time.sleep(|waits.
      sys.exit(|ends the script.`),
    perl: dict(`
      use strict|makes Perl refuse sloppy code, such as undeclared variables.
      use warnings|prints warnings about likely mistakes.
      use |loads a module.
      open|opens a file. "<" reads, ">" overwrites, ">>" adds.
      close|closes a file.
      while (<|reads the input line by line.
      while (my|reads line by line into a variable.
      chomp|removes the line break at the end.
      split|cuts text into pieces.
      join|joins pieces into text.
      print|prints text.
      printf|prints formatted text.
      push|adds an item to a list.
      sort|sorts a list.
      keys|lists the names in a hash (a name-to-value table).
      =~|tests text against a regex. $1 is the first captured group.
      system(|runs another program.
      exec(|replaces the script with another program.
      eval|runs text as code, or catches errors.
      die|stops with an error message.
      @argv|the words typed after the script name.
      foreach|repeats for each item.
      io::socket|opens a network connection.`)
  };

  // [languages, regex, severity, title, why, technique]
  const R = [
    ['*', /-e(?:nc|ncodedcommand|c|n)?\s+["']?[A-Za-z0-9+/=]{16,}/i, 'high', 'Encoded command', 'The real command is hidden in Base64. Decode it before you decide anything.', 'T1027.010'],
    ['powershell,batch', /\b(iex|invoke-expression)\b/i, 'high', 'Runs text as code', 'Whatever text arrives here will run. With a download, this runs code that never touches the disk.', 'T1059.001'],
    ['powershell,batch', /downloadstring|downloadfile|downloaddata|\b(iwr|irm|invoke-webrequest|invoke-restmethod|start-bitstransfer)\b/i, 'medium', 'Gets something from the network', 'Normal in admin scripts, but check the address.', 'T1105'],
    ['powershell,batch', /-w(?:indowstyle)?\s+(?:h|hidden|1)\b/i, 'medium', 'Hidden window', 'The user will not see it running.', 'T1564.003'],
    ['powershell,batch', /-(?:ep|exec\w*)\s+(?:bypass|unrestricted)|set-executionpolicy\s+(?:-\w+\s+)*(?:bypass|unrestricted)/i, 'medium', 'Skips the script policy', 'Common in admin scripts and in attacks.', 'T1059.001'],
    ['powershell,batch', /-nop(?:rofile)?\b/i, 'low', 'Skips the PowerShell profile', 'Harmless alone. Together with -enc or -w hidden it is a typical attack pattern.', 'T1059.001'],
    ['powershell', /frombase64string/i, 'medium', 'Decodes Base64', 'It may be unpacking hidden code. Try the text in the Decoder.', 'T1140'],
    ['powershell', /amsiutils|amsiinitfailed|amsiscanbuffer/i, 'high', 'Tries to switch off AMSI', 'AMSI lets antivirus see scripts. Normal scripts never touch it.', 'T1562.001'],
    ['powershell,batch', /(set|add)-mppreference[^\n]*(disable\w*|exclusion\w*)/i, 'high', 'Weakens Microsoft Defender', 'It turns off protection or adds an exclusion.', 'T1562.001'],
    ['powershell', /virtualalloc|createthread|writeprocessmemory|getdelegateforfunctionpointer/i, 'high', 'Works with raw memory', 'These calls are typical for running injected code.', 'T1055'],
    ['*', /mimikatz|sekurlsa|lsass|comsvcs\.dll/i, 'high', 'Password theft', 'It touches LSASS, where Windows keeps sign-in secrets, or names a tool that does.', 'T1003.001'],
    ['powershell,batch', /currentversion\\run(?:once)?/i, 'high', 'Starts with Windows', 'Run keys start a program at every sign-in. Reading them is normal, writing them needs a reason.', 'T1547.001'],
    ['powershell,batch', /register-scheduledtask|schtasks[^\n]*\/create/i, 'medium', 'Creates a scheduled task', 'This makes something run again later. Check what it starts.', 'T1053.005'],
    ['powershell,batch', /new-service|\bsc(?:\.exe)?\s+create/i, 'medium', 'Creates a service', 'Services run in the background with high rights.', 'T1543.003'],
    ['powershell,batch', /clear-eventlog|wevtutil(?:\.exe)?\s+cl\b/i, 'high', 'Clears event logs', 'Attackers do this to hide their work.', 'T1070.001'],
    ['powershell,batch', /vssadmin[^\n]*delete|shadowcopy[^\n]*delete|wbadmin[^\n]*delete|recoveryenabled\s+no/i, 'high', 'Deletes backups', 'Ransomware does this so files cannot be restored.', 'T1490'],
    ['powershell,batch', /certutil[^\n]*(?:-|\/)(?:urlcache|decode)/i, 'high', 'Misuses certutil', 'A trusted Windows tool used to download or decode a file.', 'T1140'],
    ['powershell,batch', /\bbitsadmin\b[^\n]*\/transfer/i, 'medium', 'Downloads with bitsadmin', 'An old tool that is rarely needed today.', 'T1197'],
    ['powershell,batch', /new-localuser|net\s+user\s+\S+\s+\S+[^\n]*\/add/i, 'medium', 'Creates a user account', 'Check that someone asked for it.', 'T1136.001'],
    ['powershell,batch', /add-localgroupmember[^\n]*admin|net\s+localgroup\s+administrators[^\n]*\/add/i, 'high', 'Gives admin rights', 'It adds an account to the Administrators group.', 'T1098'],
    ['bash', /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\b/i, 'high', 'Downloads and runs in one step', 'You never see the code before it runs.', 'T1059.004'],
    ['bash', /\/dev\/tcp\//i, 'high', 'Reverse shell', 'Bash can open a network connection through /dev/tcp. It is almost only used to hand control to an attacker.', 'T1059.004'],
    ['bash', /\bn(?:c|cat)\b[^\n]*\s-\w*e\b/i, 'high', 'Netcat runs a program', 'With -e, netcat gives a shell to whoever connects.', 'T1059.004'],
    ['bash', /base64\s+(?:-d|--decode|-D)/i, 'medium', 'Decodes Base64', 'It may be unpacking hidden code. If the result goes into bash, treat it as hostile.', 'T1140'],
    ['bash', /\|\s*(?:sudo\s+)?(?:ba|z|da)?sh\s*$/im, 'medium', 'Pipes text into a shell', 'Whatever comes through the pipe will run.', 'T1059.004'],
    ['bash', /\brm\s+-\w*r\w*f?\w*\s+(?:--no-preserve-root\s+)?["']?(?:\/|~|\$\w+\/?)["']?(?:[\s;&]|$)/im, 'high', 'Deletes a whole folder tree', 'If the variable is empty or the path is wrong, this can wipe the system.', 'T1485'],
    ['bash', /chmod\s+(?:-R\s+)?(?:0?777|a\+rwx)/i, 'medium', 'Lets everyone change a file', '777 is rarely the right answer.', 'T1222.002'],
    ['bash', /chmod\s+(?:u\+s|[24]7\d\d|\+s)/i, 'high', 'Sets the SUID bit', 'The program will run with its owner\'s rights, often root.', 'T1548.001'],
    ['bash', /crontab\s+-(?!l)|>>?\s*\/etc\/cron|\/var\/spool\/cron/i, 'medium', 'Changes scheduled jobs', 'This makes something run again later.', 'T1053.003'],
    ['bash', />>?\s*\S*(?:authorized_keys|\.bashrc|\.profile|\/etc\/passwd|\/etc\/sudoers)/i, 'high', 'Changes sign-in files', 'It can add a key, a user or a command that runs at each sign-in.', 'T1098.004'],
    ['bash', /history\s+-c|unset\s+HISTFILE|HISTSIZE=0|>\s*\/var\/log\/|rm\s+[^\n]*\/var\/log\//i, 'high', 'Hides its tracks', 'It clears command history or logs.', 'T1070.003'],
    ['bash,perl', /\beval\s+["'$(`]/i, 'medium', 'Runs text as code', 'Check where the text comes from.', 'T1059.004'],
    ['python', /\b(?:exec|eval)\s*\(/, 'high', 'Runs text as code', 'Check where the text comes from. With Base64 or a download it is a strong warning sign.', 'T1059.006'],
    ['python', /shell\s*=\s*True|os\.system\s*\(|os\.popen\s*\(/, 'medium', 'Runs shell commands', 'If any part of the command comes from a user or a file, they can add their own commands.', 'T1059.006'],
    ['python', /b64decode/, 'medium', 'Decodes Base64', 'It may be unpacking hidden code. Try the text in the Decoder.', 'T1140'],
    ['python', /pickle\.loads?|yaml\.load\s*\((?![^)]*SafeLoader)/, 'medium', 'Unsafe loading', 'Loading untrusted data this way can run code. Use json or yaml.safe_load.', 'T1059.006'],
    ['python', /os\.dup2|pty\.spawn/, 'high', 'Reverse shell', 'It connects a shell to a network socket.', 'T1059.006'],
    ['python', /ctypes[^\n]*(?:windll|virtualalloc)|VirtualAlloc|CreateThread/i, 'high', 'Works with raw memory', 'Typical for running injected code.', 'T1055'],
    ['python', /verify\s*=\s*False/, 'medium', 'Turns off certificate checks', 'Someone on the network could change the data.', 'T1557'],
    ['python', /\.extractall\s*\(/, 'low', 'Unpacks an archive', 'A bad archive can write outside the folder. Check the names first.', 'T1105'],
    ['perl', /\bsystem\s*\(|\bexec\s*\(|`[^`\n]+`/, 'medium', 'Runs other programs', 'Check that no outside text ends up in the command.', 'T1059'],
    ['perl', /IO::Socket[\s\S]*(?:STDIN|exec)/, 'high', 'Reverse shell', 'It connects a shell to a network socket.', 'T1059'],
    ['*', /(?:password|passwd|pwd|api_?key|secret|token)\s*[=:]\s*["'][^"'$\s{}]{6,}["']/i, 'medium', 'Secret inside the script', 'Anyone who can read the file has the password or key. Use an environment variable or a vault.', 'T1552.001'],
    ['*', /https?:\/\/\d+\.\d+\.\d+\.\d+/i, 'medium', 'Uses a bare IP address', 'Normal services use names. Look the address up.', 'T1105'],
    ['*', /(?:pastebin\.com|raw\.githubusercontent\.com|transfer\.sh|ngrok|\.onion)\b/i, 'medium', 'Uses a public sharing site', 'Easy for attackers to host files on. Check exactly what it fetches.', 'T1105']
  ];
  const ORDER = { high: 0, medium: 1, low: 2 };

  CF.SCRIPT_LANGS = { powershell: 'PowerShell', python: 'Python', bash: 'Bash', perl: 'Perl', batch: 'Batch (.bat)' };
  CF.detectScript = (t) => {
    const first = t.trimStart().split('\n')[0];
    if (/^#!.*python/.test(first)) return 'python'; if (/^#!.*perl/.test(first)) return 'perl'; if (/^#!.*sh\b/.test(first)) return 'bash';
    const s = {
      powershell: (t.match(/\b(?:Get|Set|New|Invoke|Where|ForEach|Select|Out|Write|Start|Stop|Add|Remove|Import|Export|Sort|Group|Test|ConvertFrom|ConvertTo)-[A-Z]\w+/gi) || []).length * 2 + (t.match(/\$\w+\s*=|\s-(?:eq|ne|like|match|gt|lt)\s|\[\w+(?:\.\w+)*\]::|\$_\b|\bIEX\b/g) || []).length + (/^powershell(\.exe)?\s/im.test(t) ? 2 : 0),
      python: (t.match(/^\s*(?:import \w|from \w[\w.]* import|def \w+\(.*\).*:|class \w+.*:|elif .*:|except.*:|for .+ in .+:|if .+:|with .+ as .+:)|\bprint\(/gm) || []).length * 2,
      perl: (t.match(/^\s*(?:use (?:strict|warnings)|my\s+[$@%(])|=~\s*[ms]?\/|\bchomp\b/gm) || []).length * 2,
      batch: (t.match(/^\s*(?:@echo off|rem\s|set \w+=|goto \w|if (?:not )?exist |:\w+\s*$)|%\w+%|^\s*(?:reg add|schtasks|net user|copy|del|certutil|vssadmin)\b/gim) || []).length * 2,
      bash: (t.match(/^\s*(?:for \w+ in .*; ?do|do|done|fi|if \[|then|while .*; ?do|export \w+=|\w+=\$\()|\b(?:grep|awk|sed|sudo|chmod|curl|wget|tail|journalctl|echo|cat|sort|uniq)\b|\$\(/gm) || []).length
    };
    const best = Object.entries(s).sort((a, b) => b[1] - a[1])[0];
    return best[1] ? best[0] : null;
  };

  const COMMENT = { powershell: /^\s*#/, python: /^\s*#/, bash: /^\s*#/, perl: /^\s*#/, batch: /^\s*(?:rem\b|::)/i };
  function splitPipe(l) { const out = []; let cur = '', q = null, d = 0; for (let i = 0; i < l.length; i++) { const c = l[i]; if (q) { if (c === q) q = null; } else if (c === '"' || c === "'") q = c; else if ('({'.includes(c)) d++; else if (')}'.includes(c)) d--; else if ((c === '|' || c === ';') && d <= 0) { if (l[i + 1] === '|') { cur += '||'; i++; continue; } out.push(cur); cur = ''; continue; } cur += c; } out.push(cur); return out.map(x => x.trim()).filter(Boolean); }

  function sayLine(lang, l) {
    const s = l.trim(), kb = KB[lang], out = []; let m;
    if (/^#!/.test(s)) return ['Tells the system which program runs this script.'];
    if (COMMENT[lang].test(l)) return ['A comment. It does nothing when the script runs.'];
    if (/^[\])}]+[;,]?$/.test(s)) return ['Closes the block above.'];
    if (lang === 'python') {
      if ((m = /^from\s+([\w.]+)\s+import\s+(.+)$/.exec(s))) return [kb['import ' + m[1].split('.')[0]] ? `Takes ${m[2]} from ${m[1]}, which ${kb['import ' + m[1].split('.')[0]]}` : `Takes ${m[2]} from the module ${m[1]}.`];
      if (/^import\s/.test(s)) return s.slice(7).split(',').map(x => x.trim().split(/[.\s]/)[0]).map(x => kb['import ' + x] ? `${x}: ${kb['import ' + x]}` : `Loads the module ${x}.`);
      if ((m = /^def\s+(\w+)/.exec(s))) return [`Defines a function called ${m[1]}. The indented lines below belong to it.`];
      if ((m = /^for\s+(.+?)\s+in\s+(.+):/.exec(s))) out.push(`Repeats the indented lines for each ${m[1]} in ${m[2]}.`);
      else if ((m = /^(if|elif|while)\s+(.+):/.exec(s))) out.push(/__name__/.test(s) ? 'Runs the part below only when this file is started directly.' : `${m[1] === 'while' ? 'Repeats while' : m[1] === 'elif' ? 'Otherwise, runs if' : 'Runs the indented lines only if'} this is true: ${m[2]}.`);
      else if (/^else\s*:/.test(s)) return ['Runs when the test above was not true.'];
      else if (/^try\s*:/.test(s)) return ['Tries the lines below, and jumps to "except" if something fails.'];
      else if (/^except/.test(s)) return ['Runs when something went wrong above.'];
      else if ((m = /^return\b\s*(.*)/.exec(s))) out.push('Gives a result back to whoever called the function.');
      else if ((m = /^(\w+)\s*=\s*(?!=)/.exec(s))) out.push(`Saves a value in ${m[1]}.`);
    } else if (lang === 'batch') { if (/^:\w/.test(s)) return ['A label. goto and call can jump here.']; if (/^if\b/i.test(s)) out.push('if: does the rest of the line only when the test is true.'); }
    else {
      if ((m = /^function\s+([\w-]+)/i.exec(s) || /^([\w-]+)\s*\(\)\s*\{/.exec(s) || (lang === 'perl' && /^sub\s+(\w+)/.exec(s)))) return [`Defines a function called ${m[1]}.`];
      if (lang === 'bash') {
        if ((m = /^for\s+(\w+)\s+in\s+(.+?)(?:;|$)/.exec(s))) out.push(`Repeats for each item in ${m[2]}, using the name $${m[1]}.`);
        if (/^while\b/.test(s)) out.push('Repeats while the test is true.');
        if (/^(if|elif)\b/.test(s)) out.push('Checks a condition. [[ ]] and [ ] are tests: -f means the file exists, -z means empty, -gt means more than.');
        if (/^(then|do)$/.test(s)) return ['The lines to run start here.'];
        if (/^(fi|done|esac)\b/.test(s)) out.push(s.startsWith('fi') ? 'Ends the if block.' : s.startsWith('done') ? 'Ends the loop.' : 'Ends the case block.');
        if (/^else$/.test(s)) return ['Runs when the test was not true.'];
        if ((m = /^(?:export\s+|local\s+|readonly\s+)?(\w+)=(.*)$/.exec(s))) out.push(/^\$\(|^"\$\(/.test(m[2]) ? `Runs a command and saves its output in ${m[1]}.` : `Saves a value in ${m[1]}. Bash allows no spaces around the =.`);
        if (/2>\s*\/dev\/null/.test(s)) out.push('2>/dev/null hides error messages.');
        if (/&&/.test(s)) out.push('&& runs the next command only if the first one worked.');
        if (/\|\|/.test(s)) out.push('|| runs the next command only if the first one failed.');
        if (/&\s*$/.test(s) && !/&&\s*$/.test(s)) out.push('& runs it in the background.');
      } else {
        if (/^foreach\b/i.test(s) && !/^foreach-object/i.test(s)) out.push('Repeats the block for each item.');
        if (/^(?:\}\s*)?(?:if|elseif|elsif|unless)\b/i.test(s)) out.push(lang === 'powershell' ? 'Runs the block only if the test is true. -eq means equal, -gt more than, -like uses *, -match uses regex.' : 'Runs the block only if the test is true.');
        if (/^(?:\}\s*)?else\b/i.test(s)) out.push('Runs when the test was not true.');
        if (/^(?:\}\s*)?(try|catch)\b/i.test(s)) out.push('try runs the block, and catch handles any error.');
        if ((m = /^(?:my\s+)?([$@%][\w:]+)\s*=\s*(?![=~])/.exec(s))) out.push(`Saves a value in ${m[1]}.`);
      }
    }
    if (lang === 'python' || lang === 'perl') {
      const low = s.toLowerCase();
      Object.entries(kb).forEach(([k, v]) => {
        if (k.startsWith('import ') || (k === 'use' && !/^use (?!strict|warnings)/.test(low))) return;
        if (new RegExp((/^\w/.test(k) ? '(^|[^\\w])' : '') + CF.model.reEsc(k) + (/\w$/.test(k) ? 's?(?!\\w)' : '')).test(low)) out.push(`${k.replace(/\($/, '()').replace(/^@argv$/, '@ARGV').replace(/^counter/, 'Counter').replace(/\.$/, '')}: ${v}`);
      });
      if (!out.length && /^(?:my|our)\s+[$@%(]/.test(s)) out.push('Creates a variable that belongs to this block.');
      if (!out.length && /\+=|\+\+/.test(s)) out.push('Adds to a value, usually to keep a count.');
    } else {
      const seen = new Set();
      const words = lang === 'powershell' ? (s.match(/[A-Za-z][\w.]*(?:-[A-Za-z]+)?/g) || []).filter(w => w.includes('-') || /^(iex|iwr|irm|gci|sls|wevtutil|schtasks|powershell(\.exe)?|param)$/i.test(w) || new RegExp('^(?:[$]\\w+\\s*=\\s*)?' + CF.model.reEsc(w) + '\\s', 'i').test(s))
        : splitPipe(s.replace(/\$\(|`/g, ' ; ').replace(/&&|\|\||\b(?:then|do|else|if|while|!)\b(?=\s)/g, ' ; ')).map(p => p.replace(/^[({\s"']+/, '').replace(/^(?:\w+=\S*\s+)+/, '').replace(/^[@(]+(?!echo)/, '')).flatMap(p => { const w = p.split(/\s+/); return /^(sudo|xargs|nohup|exec)$/.test(w[0]) ? [w[0], w.slice(1).find(x => !x.startsWith('-')) || ''] : [w[0]]; });
      words.forEach(w => { const k = w.toLowerCase().replace(/^.*\//, '').replace(/[)"';]+$/, ''); if (Object.prototype.hasOwnProperty.call(kb, k) && !seen.has(k)) { seen.add(k); out.push(`${w.replace(/[)"';]+$/, '')}: ${kb[k]}`); } });
      if (lang === 'powershell') {
        if (/\[convert\]::frombase64string/i.test(s)) out.push('[Convert]::FromBase64String decodes Base64.');
        if (/\$_/.test(s)) out.push('$_ means the current item.');
        if (/@\{/.test(s)) out.push('@{ } is a table of names and values.');
      }
      if (lang !== 'batch' && />>\s*\S/.test(s)) out.push('>> adds the output to the end of a file.');
    }
    return out;
  }

  /* join lines that continue onto the next one */
  function logical(lang, text) {
    const raw = text.replace(/\r\n/g, '\n').split('\n'), out = []; const cont = { powershell: /(`|\|)\s*$/, bash: /(\\|\||&&)\s*$/, python: /\\\s*$/, batch: /\^\s*$/, perl: /$^/ }[lang];
    for (let i = 0; i < raw.length; i++) { let l = raw[i]; const n = i + 1; while (cont.test(l) && !COMMENT[lang].test(l) && i + 1 < raw.length && raw[i + 1].trim()) l += '\n' + raw[++i]; out.push({ n, code: l }); }
    return out.filter(x => x.code.trim());
  }
  CF.explainScript = (lang, text) => {
    const risks = [], lines = logical(lang, text).map(({ n, code }) => {
      const isC = COMMENT[lang].test(code), hits = isC ? [] : R.filter(r => (r[0] === '*' || r[0].split(',').includes(lang)) && r[1].test(code)).map(r => ({ line: n, sev: r[2], title: r[3], why: r[4], id: r[5] }));
      risks.push(...hits);
      const flat = code.replace(/(`|\\|\^)\s*\n\s*/g, ' ').replace(/\n\s*/g, ' ');
      return { n, code, text: sayLine(lang, flat), sev: hits.map(h => h.sev).sort((a, b) => ORDER[a] - ORDER[b])[0] || null };
    });
    risks.sort((a, b) => ORDER[a.sev] - ORDER[b.sev] || a.line - b.line);
    return { lines, risks };
  };
})(globalThis);
