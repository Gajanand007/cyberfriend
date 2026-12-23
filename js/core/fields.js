/* Which field is called what in each tool, per kind of log.
   Row: Sigma name | Splunk | KQL | Elastic ECS */
(function (root) {
  const CF = root.CF = root.CF || {};
  const rows = (s) => s.trim().split('\n').map(l => l.split('|').map(x => x.trim()));

  const CATS = {
    process_creation: {
      label: 'Process creation', sysmon: [1], kql: 'DeviceProcessEvents', eql: 'process',
      rows: rows(`
        Image|Image|FolderPath|process.executable
        OriginalFileName|OriginalFileName|ProcessVersionInfoOriginalFileName|process.pe.original_file_name
        CommandLine|CommandLine|ProcessCommandLine|process.command_line
        ParentImage|ParentImage|InitiatingProcessFolderPath|process.parent.executable
        ParentCommandLine|ParentCommandLine|InitiatingProcessCommandLine|process.parent.command_line
        User|User|AccountName|user.name
        Computer|Computer|DeviceName|host.name
        ProcessId|ProcessId|ProcessId|process.pid
        ParentProcessId|ParentProcessId|InitiatingProcessId|process.parent.pid
        CurrentDirectory|CurrentDirectory||process.working_directory
        IntegrityLevel|IntegrityLevel|ProcessIntegrityLevel|process.Ext.token.integrity_level_name
        Company|Company|ProcessVersionInfoCompanyName|process.pe.company
        Product|Product|ProcessVersionInfoProductName|process.pe.product
        Description|Description|ProcessVersionInfoFileDescription|process.pe.description
        md5|MD5|MD5|process.hash.md5
        sha1|SHA1|SHA1|process.hash.sha1
        sha256|SHA256|SHA256|process.hash.sha256`)
    },
    network_connection: {
      label: 'Network connection', sysmon: [3], kql: 'DeviceNetworkEvents', eql: 'network',
      rows: rows(`
        Image|Image|InitiatingProcessFolderPath|process.executable
        CommandLine|CommandLine|InitiatingProcessCommandLine|process.command_line
        User|User|InitiatingProcessAccountName|user.name
        Computer|Computer|DeviceName|host.name
        DestinationIp|DestinationIp|RemoteIP|destination.ip
        DestinationPort|DestinationPort|RemotePort|destination.port
        DestinationHostname|DestinationHostname|RemoteUrl|destination.domain
        SourceIp|SourceIp|LocalIP|source.ip
        SourcePort|SourcePort|LocalPort|source.port
        Protocol|Protocol|Protocol|network.transport
        Initiated|Initiated||`)
    },
    file_event: {
      label: 'File created', sysmon: [11], kql: 'DeviceFileEvents', eql: 'file',
      rows: rows(`
        TargetFilename|TargetFilename|FolderPath|file.path
        Image|Image|InitiatingProcessFolderPath|process.executable
        CommandLine|CommandLine|InitiatingProcessCommandLine|process.command_line
        User|User|InitiatingProcessAccountName|user.name
        Computer|Computer|DeviceName|host.name`)
    },
    registry_set: {
      label: 'Registry value set', sysmon: [13, 12, 14], kql: 'DeviceRegistryEvents', eql: 'registry',
      rows: rows(`
        TargetObject|TargetObject|RegistryKey|registry.path
        Details|Details|RegistryValueData|registry.data.strings
        Image|Image|InitiatingProcessFolderPath|process.executable
        CommandLine|CommandLine|InitiatingProcessCommandLine|process.command_line
        User|User|InitiatingProcessAccountName|user.name
        Computer|Computer|DeviceName|host.name`)
    },
    image_load: {
      label: 'DLL loaded', sysmon: [7], kql: 'DeviceImageLoadEvents', eql: 'library',
      rows: rows(`
        ImageLoaded|ImageLoaded|FolderPath|dll.path
        Image|Image|InitiatingProcessFolderPath|process.executable
        User|User|InitiatingProcessAccountName|user.name
        Computer|Computer|DeviceName|host.name`)
    },
    dns_query: {
      label: 'DNS query', sysmon: [22], kql: 'DnsEvents', eql: 'network',
      rows: rows(`
        QueryName|QueryName|Name|dns.question.name
        QueryResults|QueryResults|IPAddresses|dns.resolved_ip
        Image|Image||process.executable
        Computer|Computer|Computer|host.name`)
    },
    security: {
      label: 'Windows Security log', splunk: 'source="XmlWinEventLog:Security"', kql: 'SecurityEvent', eql: 'any',
      rows: rows(`
        EventID|EventCode|EventID|event.code
        TargetUserName|TargetUserName|TargetUserName|winlog.event_data.TargetUserName
        SubjectUserName|SubjectUserName|SubjectUserName|winlog.event_data.SubjectUserName
        TargetDomainName|TargetDomainName|TargetDomainName|winlog.event_data.TargetDomainName
        IpAddress|IpAddress|IpAddress|source.ip
        LogonType|LogonType|LogonType|winlog.event_data.LogonType
        WorkstationName|WorkstationName|WorkstationName|winlog.event_data.WorkstationName
        Status|Status|Status|winlog.event_data.Status
        SubStatus|SubStatus|SubStatus|winlog.event_data.SubStatus
        ServiceName|ServiceName|ServiceName|winlog.event_data.ServiceName
        TicketEncryptionType|TicketEncryptionType|TicketEncryptionType|winlog.event_data.TicketEncryptionType
        Computer|Computer|Computer|host.name`)
    },
    system: {
      label: 'Windows System log', splunk: 'source="XmlWinEventLog:System"', kql: 'Event', eql: 'any',
      rows: rows(`
        EventID|EventCode|EventID|event.code
        Provider_Name|Name|Source|winlog.provider_name
        ServiceName|ServiceName||winlog.event_data.ServiceName
        ImagePath|ImagePath||winlog.event_data.ImagePath
        Computer|Computer|Computer|host.name`)
    },
    ps_script: {
      label: 'PowerShell script block (4104)', splunk: 'source="XmlWinEventLog:Microsoft-Windows-PowerShell/Operational" EventCode=4104', kql: 'Event', eql: 'any',
      rows: rows(`
        ScriptBlockText|ScriptBlockText|RenderedDescription|powershell.file.script_block_text
        EventID|EventCode|EventID|event.code
        Computer|Computer|Computer|host.name`)
    },
    linux_auth: {
      label: 'Linux sign-in log', splunk: 'sourcetype=linux_secure', kql: 'Syslog', eql: 'any',
      rows: rows(`
        ProcessName|process|ProcessName|process.name
        Message|_raw|SyslogMessage|message
        SourceIp|src_ip||source.ip
        User|user||user.name
        Computer|host|Computer|host.name`)
    },
    webserver: {
      label: 'Web server log', splunk: 'sourcetype=access_combined', kql: 'W3CIISLog', eql: 'any',
      rows: rows(`
        cs-uri-stem|uri_path|csUriStem|url.path
        cs-uri-query|uri_query|csUriQuery|url.query
        c-uri|uri||url.original
        cs-method|method|csMethod|http.request.method
        sc-status|status|scStatus|http.response.status_code
        c-ip|clientip|cIP|source.ip
        cs-user-agent|useragent|csUserAgent|user_agent.original
        cs-referer|referer|csReferer|http.request.referrer`)
    }
  };
  const COL = { sigma: 0, spl: 1, kql: 2, eql: 3 };
  const NUMERIC = new Set(['EventID', 'DestinationPort', 'SourcePort', 'ProcessId', 'ParentProcessId', 'LogonType', 'sc-status']);
  // short-name fields: they hold only the file name, while the model stores the full path
  const SHORT = {
    kql: { FileName: 'Image', InitiatingProcessFileName: 'ParentImage' },
    eql: { 'process.name': 'Image', 'process.parent.name': 'ParentImage', 'file.name': 'TargetFilename', 'dll.name': 'ImageLoaded' },
    spl: { process_name: 'Image', parent_process_name: 'ParentImage' }
  };
  const ALIAS = {
    kql: { DeviceName: 'Computer', Computer: 'Computer', Account: 'TargetUserName', TargetAccount: 'TargetUserName', EventID: 'EventID', ClientIP: 'SourceIp' },
    eql: { 'user.name': 'User', 'host.name': 'Computer', 'host.hostname': 'Computer', 'event.code': 'EventID', 'process.args': 'CommandLine', 'winlog.logon.type': 'LogonType', 'related.ip': 'IpAddress' },
    spl: { EventCode: 'EventID', EventID: 'EventID', host: 'Computer', ComputerName: 'Computer', dest: 'Computer', user: 'User', src_ip: 'SourceIp', dest_ip: 'DestinationIp', dest_port: 'DestinationPort', process: 'CommandLine', parent_process: 'ParentCommandLine', Account_Name: 'TargetUserName', Source_Network_Address: 'IpAddress', Logon_Type: 'LogonType' }
  };

  function toLang(lang, cat, field) {
    const c = CATS[cat];
    const r = c && c.rows.find(x => x[0] === field);
    if (r) return { name: r[COL[lang]] || field, ok: !!r[COL[lang]] };
    if (cat === 'security' || cat === 'system') return { name: lang === 'eql' ? 'winlog.event_data.' + field : field, ok: cat === 'security' || lang !== 'kql' };
    return { name: field, ok: lang === 'sigma' };
  }
  function fromLang(lang, cat, field) {
    const c = CATS[cat], col = COL[lang];
    if (c) {
      const r = c.rows.find(x => x[col] && x[col].toLowerCase() === field.toLowerCase());
      if (r) return { f: r[0], ok: true };
    }
    if (SHORT[lang] && SHORT[lang][field]) {
      let f = SHORT[lang][field];
      if (lang === 'kql' && field === 'InitiatingProcessFileName' && cat && cat !== 'process_creation') f = 'Image';
      if (lang === 'kql' && field === 'FileName' && cat === 'file_event') f = 'TargetFilename';
      if (lang === 'kql' && field === 'FileName' && cat === 'image_load') f = 'ImageLoaded';
      return { f, ok: true, short: true };
    }
    if (lang === 'eql' && field.startsWith('winlog.event_data.')) return { f: field.slice(18), ok: true };
    if (ALIAS[lang] && ALIAS[lang][field]) {
      let f = ALIAS[lang][field];
      if (cat === 'security' && f === 'User') f = 'TargetUserName';
      if (cat === 'security' && f === 'SourceIp') f = 'IpAddress';
      return { f, ok: true };
    }
    return { f: field, ok: c ? c.rows.some(x => x[0] === field) || cat === 'security' : false };
  }
  /* guess the kind of log from the fields used */
  function guess(lang, names) {
    let best = null, score = 0;
    for (const [k, c] of Object.entries(CATS)) {
      const s = names.filter(n => c.rows.some(r => r[COL[lang]] === n)).length;
      if (s > score) { best = k; score = s; }
    }
    if (!best && names.some(n => SHORT[lang] && SHORT[lang][n])) best = 'process_creation';
    return best;
  }
  CF.fields = { CATS, NUMERIC, toLang, fromLang, guess, SHORT };
})(globalThis);
