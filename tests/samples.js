const T = {ssh:`Dec 20 09:14:02 web01 sshd[2211]: Failed password for root from 203.0.113.45 port 52144 ssh2
Dec 20 09:14:05 web01 sshd[2211]: Failed password for invalid user admin from 203.0.113.45 port 52150 ssh2
Dec 20 09:15:30 web01 sshd[2290]: Accepted password for analyst1 from 10.0.0.12 port 40022 ssh2`,
kv:`2026-12-20T09:14:02Z devname="FW1" srcip=10.0.0.5 dstip=8.8.8.8 action="deny" msg="Blocked by rule" user="a b"
2026-12-20T09:15:02Z devname="FW1" srcip=10.0.0.6 dstip=1.1.1.1 action="accept" msg="ok"`,
json:`{"time":"2026-12-20T09:14:02Z","user":{"name":"a"},"ip":"1.2.3.4","tags":["x","y"]}
{"time":"2026-12-20T09:15:02Z","user":{"name":"b"},"ip":"1.2.3.5"}`,
apache:`203.0.113.45 - - [20/Dec/2026:09:20:11 +0530] "GET /index.php?id=1%27 HTTP/1.1" 500 1024 "-" "sqlmap/1.7"`,
pan:`1,2026/12/20 09:14:02,0011,TRAFFIC,end,2304,2026/12/20 09:14:02,10.0.0.5,8.8.8.8,1.2.3.4,8.8.8.8,Allow-Out,corp\\analyst1,,dns,vsys1,trust,untrust,ae1,ae2,fwd,2026/12/20 09:14:02,33,1,51515,53,51515,53,0x19,udp,allow,300,100,200,4,2026/12/20 09:13:02,0,any`,
cef:`Dec 20 09:14:02 fw CEF:0|Acme|WAF|1.0|100|SQL injection blocked|9|src=203.0.113.45 dst=10.0.0.8 act=blocked request=/login?id=1 msg=Bad thing happened here`,
win:`12/20/2026 09:14:02 AM
LogName=Security
EventCode=4625
ComputerName=DC01
Message=An account failed to log on.

Subject:
	Security ID:		S-1-0-0
	Account Name:		-

Account For Which Logon Failed:
	Security ID:		S-1-0-0
	Account Name:		admin
	Account Domain:		CORP

Failure Information:
	Status:			0xC000006D

12/20/2026 09:15:02 AM
LogName=Security
EventCode=4625
ComputerName=DC01
Message=An account failed to log on.

Account For Which Logon Failed:
	Account Name:		bob`,
app:`2026-12-20 09:14:02,123 ERROR [auth-service] Login failed: customer 8841 (asha@example.com) at 198.51.100.7 reason 'bad pin' took 32ms
2026-12-20 09:14:09,001 ERROR [auth-service] Login failed: customer 17 (ravi@example.com) at 198.51.100.9 reason 'locked' took 8ms`,
asa:`Dec 20 2026 09:14:02 fw01 : %ASA-4-106023: Deny tcp src outside:203.0.113.45/4431 dst inside:10.0.0.8/22 by access-group "x" [0x0, 0x0]`,
iis:`#Fields: date time s-ip cs-method cs-uri-stem c-ip sc-status
2026-12-20 09:14:02 10.0.0.8 GET /a 203.0.113.4 200`,
csv:`Name,IP,Result
asha,10.0.0.1,"ok, fine"
ravi,10.0.0.2,fail`,
xml:`<Event xmlns='x'><System><Provider Name='Microsoft-Windows-Security-Auditing'/><EventID>4625</EventID><TimeCreated SystemTime='2026-12-20T09:14:02.1Z'/><Computer>DC1</Computer></System><EventData><Data Name='TargetUserName'>admin</Data><Data Name='IpAddress'>1.2.3.4</Data></EventData></Event>`};
const bad=`Return-Path: <bounce@mail.evil.example>
Received: from mx.corp.example (10.0.0.5) by inbox.corp.example with ESMTPS; Sun, 20 Dec 2026 09:14:10 +0530
Received: from smtp7.evil.example (smtp7.evil.example [203.0.113.45])
 by mx.corp.example (Postfix) with ESMTPS id ABC
 for <analyst1@corp.example>; Sun, 20 Dec 2026 09:14:02 +0530 (IST)
Received: from laptop (unknown [192.168.1.4]) by smtp7.evil.example; Sun, 20 Dec 2026 03:43:55 +0000
Authentication-Results: mx.corp.example; spf=fail smtp.mailfrom=mail.evil.example;
 dkim=none; dmarc=fail (p=REJECT) header.from=microsoft.com
From: =?UTF-8?B?TWljcm9zb2Z0IFN1cHBvcnQ=?= <security@microsoft.com>
Reply-To: help@account-fix.example
To: analyst1@corp.example
Subject: =?utf-8?Q?Action_required:_your_password_expires?=
Date: Sun, 20 Dec 2026 09:13:50 +0530
Message-ID: <123@smtp7.evil.example>
Content-Type: text/html

<p>Go to <a href="https://micros0ft-login.example.top/?e=amFudUBjb3JwLmV4YW1wbGU=">https://login.microsoftonline.com</a></p>`;
const good=`Return-Path: <news@github.com>
Received: from out-1.smtp.github.com (out-1.smtp.github.com [192.30.252.192]) by mx.google.com with ESMTPS id x; Sun, 20 Dec 2026 01:14:02 -0800 (PST)
Authentication-Results: mx.google.com; dkim=pass header.i=@github.com header.s=pf; spf=pass (google.com: domain of news@github.com) smtp.mailfrom=news@github.com; dmarc=pass (p=REJECT) header.from=github.com
From: GitHub <news@github.com>
To: me@gmail.com
Subject: New release
Date: Sun, 20 Dec 2026 01:14:00 -0800
Message-ID: <a@github.com>`;
const W = {"ssh": ["SSH", {"user": "root", "src_ip": "203.0.113.45", "src_port": "52144"}], "kv": ["Labelled", {"user": "a b", "action": "deny"}], "json": ["JSON", {"user.name": "a"}], "apache": ["Web server", {"status": "500", "useragent": "sqlmap/1.7"}], "pan": ["Palo Alto", {"src_ip": "10.0.0.5", "dest_port": "53", "action": "allow"}], "cef": ["CEF", {"src": "203.0.113.45", "msg": "Bad thing happened here"}], "win": ["Windows event as text", {"Target_Account_Name": "admin", "Status": "0xC000006D"}], "app": ["Plain", {"email": "asha@example.com"}], "asa": ["Cisco", {"src_ip": "203.0.113.45", "dest_port": "22"}], "iis": ["IIS", {"c_ip": "203.0.113.4"}], "csv": ["Comma", {"Name": "asha", "Result": "ok, fine"}], "xml": ["XML", {"IpAddress": "1.2.3.4"}]};
Object.entries(W).forEach(([k, [is, want]]) => { exports[k] = { text: T[k], is, want }; });
Object.defineProperty(exports, 'mail', { value: { bad, good } });
