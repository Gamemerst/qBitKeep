"""Local HTTP integration tests. Python 3.9+ and PowerShell. No real credentials."""
import json
import os
import shutil
import subprocess
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from urllib.parse import parse_qs

BASE = Path(__file__).resolve().parents[1]
SHELL = os.getenv("PWSH") or shutil.which("pwsh") or shutil.which("powershell")
assert SHELL, "Install PowerShell or set PWSH to its executable path."
CREDENTIAL = {"username": ["test+user"], "password": ["test &+=!%"]}
SUITE = {
    "repair": (1, True), "repair_ignored": (1, False), "repair_disabled": (0, False),
    "shutdown": (0, True), "shutdown204": (0, True), "shutdown_disabled": (0, False),
    "shutdown_custom": (0, False), "shutdown_lost": (0, False), "shutdown_denied": (0, False),
    "auto_grant_subnet": (0, False), "auto_grant_local": (0, False),
    "auto_grant_host": (0, False), "auto_grant_both": (0, False), "auto_grant_unknown": (0, False),
    "auto_grant_malformed": (0, False), "auto_permit_subnet": (1, True), "auto_edit_list": (1, False),
    "auto_local": (1, True), "auto_requires_login": (1, True),
    "local_mismatch": (0, False), "local_bad_cookie": (0, False), "shared_scope": (1, True),
    "shared_guest": (1, True), "shared_range": (0, False), "shared_local": (0, False), "shared_anon": (0, False),
    "auto_peer": (1, True), "auto_peer_404": (1, True), "auto_peer_unknown": (1, True),
    "auto_403": (1, True), "auto_429": (1, True), "shared_star": (1, True), "shared_ipv4": (1, True), "shared_bypass": (0, False),
    "unexpected_wildcard": (0, False), "shared_mismatch": (0, False),
    "cookie_before_login": (0, False), "non_http_only": (0, False), "custom_cookie": (1, True),
    "wrong_cookie_path": (0, False), "auto_changed": (2, True), "auto_unsafe": (1, False),
    "auto_bad_cookie": (0, False), "login204": (1, True), "no_cookie204": (0, False), "denied204": (0, False),
    "missing_prefs204": (0, False), "login401": (0, False), "ignored204": (1, False),
    "auto_204": (1, True), "sync": (1, True), "preview": (0, True), "matching": (0, True),
    "bad_login": (0, False), "redirect": (0, False), "bypass": (0, False),
    "denied": (0, False), "invalid_json": (0, False), "wrong_adapter": (0, False),
    "missing_key": (0, False), "ignored": (1, False), "no_cookie": (0, False),
    "auto_restart": (1, True), "auto_expired": (1, True), "auto_bad": (0, False),
    "oversize": (0, False), "lost_tunnel": (0, False), "after_loss": (1, False), "last_moment_loss": (0, False)
}
RUN = r"""
$ErrorActionPreference = 'Stop'
. ./qBitKeep.ps1
function Assert-Listener { $script:checks++ }
function Read-Host {
    param($Prompt, [switch]$AsSecureString)
    if ($AsSecureString) {
        $value = [Security.SecureString]::new()
        foreach ($c in 'test &+=!%'.ToCharArray()) { $value.AppendChar($c) }
        return $value
    }
    return 'test+user'
}
function Get-VerifiedMapping {
    if ($env:SCENARIO -in 'lost_tunnel','shutdown_lost') { return }
    if ($env:SCENARIO -eq 'last_moment_loss' -and $script:queries -eq 1) { return }
    if ($env:SCENARIO -eq 'after_loss' -and $script:queries -eq 2) { return }
    $script:queries++
    return $script:fixture
}
$script:queries = $script:checks = 0
$script:fixture = [pscustomobject]@{
    Name='ProtonVPN'; Key='fixture'; IP='10.2.0.2'; Port=63368; Expires=[datetimeoffset]::UtcNow.AddMinutes(1)
}
if ($env:SCENARIO -like 'auto_*') {
    function Read-Host { throw 'Unexpected interactive prompt' }
    function Read-Login { @{Port=[int]$env:LOCAL_TEST_PORT; Options=(New-WatcherOptions $env:LOCAL_TEST_PORT); Form=[Text.Encoding]::ASCII.GetBytes('username=test%2Buser&password=test+%26%2B%3D%21%25')} }
    function Get-ClientIdentity { $script:identity }
    $script:identity = 'fixture1'
    $w = New-WatchState
    if ($env:SCENARIO -in 'auto_local','auto_requires_login') { $w.Options.Skip=256 }
    if ($env:SCENARIO -eq 'auto_local') { function Read-Login { throw 'Unexpected credential read' } }
    if ($env:SCENARIO -like 'auto_grant_*' -or $env:SCENARIO -eq 'auto_permit_subnet') {
        $w.Options.Skip=if ($env:SCENARIO -eq 'auto_permit_subnet') { 304 } else { 48 }
        function Read-Login { throw 'Unexpected read of saved credentials' }
    }
    if ($env:SCENARIO -eq 'auto_edit_list') { $w.Options.Skip=48 }
    $port = [int]$env:LOCAL_TEST_PORT
    $first = Invoke-WatchCycle $w @{} $port
    if ($env:SCENARIO -like 'auto_grant_*') {
        $snapshot=New-TraySnapshot $w $first $port
        if ($w.Blocked -or $w.Session -or !$snapshot.AccessIssue -or $snapshot.Verified) { throw 'Wrong grant handling' }
        Write-Host $snapshot.Summary $snapshot.Status $snapshot.AccessIssue.Alert
        Write-Host "Checks=$script:checks"
        exit 3
    }
    if ($env:SCENARIO -eq 'auto_edit_list') {
        if ($first -ne 'Port verified.') { throw 'Missing initial verification' }
        $w.VerifiedAt=[datetimeoffset]::UtcNow.AddSeconds(-16)
    }
    if ($env:SCENARIO -in 'auto_403','auto_429') {
        if ($w.Blocked -or $w.Session -or $first -notlike '*temporarily limited*') { throw 'Expected login cooldown' }
        $count=$script:checks
        $null=Invoke-WatchCycle $w @{} $port
        if ($count -ne $script:checks) { throw 'Premature login attempt' }
        $w.RetryLoginAfter=[datetimeoffset]::UtcNow.AddSeconds(-1)
    }
    if ($env:SCENARIO -eq 'auto_restart') {
        if ($first -ne 'Port verified.') { throw $first }
        $script:identity = 'fixture2'
    }
    if ($env:SCENARIO -eq 'auto_expired' -and ($w.Session -or $w.Blocked)) { throw 'Expected expired cookie' }
    if ($env:SCENARIO -in @('auto_changed','auto_unsafe')) {
        if ($first -ne 'Port verified.') { throw 'Expected a verified first sync' }
        $w.VerifiedAt=[datetimeoffset]::UtcNow.AddSeconds(-16)
    }
    if ($env:SCENARIO -like 'auto_peer*') {
        if ($first -ne 'Port verified.') { throw 'Expected a verified sync' }
        $sample=Get-PeerSample $w.Session $w.Listening
        $expected=if ($env:SCENARIO -eq 'auto_peer') { 'Firewalled' } else { 'Unavailable' }
        if ($sample.Label -ne $expected -or $sample.Port -ne 63368) { throw 'Unexpected peer sample' }
    }
    $next = Invoke-WatchCycle $w @{} $port
    Reset-WatchSession $w
    Write-Host "Checks=$script:checks"
    if ($env:SCENARIO -eq 'auto_edit_list') {
        if ($w.Blocked -or $next -notmatch 'whitelist range' -or !$w.AccessIssue) { throw 'Updated list was ignored' }
        exit 3
    }
    if ($w.Blocked) { exit 3 }
    if ($env:SCENARIO -eq 'auto_unsafe') {
        if ($next -notlike '*Bind qBittorrent*') { throw 'Expected a binding refusal' }
        exit 3
    }
    if ($next -ne 'Port verified.') { throw $next }
    exit 0
}
$binding=if ($env:SCENARIO -like 'shared_*') { '*' } else { '127.0.0.1' }
$session = New-LocalSession ([int]$env:LOCAL_TEST_PORT) $binding
$rc = 0
try {
    if ($env:SCENARIO -in 'shared_guest','shared_range','shared_local','shared_anon') { $session.Skip=16 }
    if ($env:SCENARIO -eq 'shared_scope') { $session.Skip=48 }
    if ($env:SCENARIO -like 'local_*') { $session.Skip=256 }
    Connect-LocalApi $session
    if ($env:SCENARIO -like 'repair*') {
        $session.Rebind=$env:SCENARIO -ne 'repair_disabled'
        $state=@{Options=@{Rebind=$session.Rebind;Source='Fixed'}}
        Sync-Mapping $session $state $script:fixture $false
    } elseif ($env:SCENARIO -like 'shutdown*') {
        $state=@{Options=@{Restart=$env:SCENARIO -ne 'shutdown_disabled';Source='Fixed';ClientPath=$env:SCENARIO -eq 'shutdown_custom'}}
        Invoke-LocalApi $session 'app/shutdown' '' -State $state -Mapping $script:fixture
    } else { Sync-Mapping $session @{} $script:fixture ($env:SCENARIO -eq 'preview') }
} catch {
    if ($_.Exception.Data['PortSync']) { Write-Host $_.Exception.Message }
    $rc = 3
} finally { Close-LocalSession $session }
Write-Host "Checks=$script:checks"
exit $rc
"""

class SimulatedAPI(BaseHTTPRequestHandler):
    def log_message(self, *_):
        pass

    def do_GET(self):
        self.process("GET")

    def do_POST(self):
        self.process("POST")

    def process(self, method):
        s = self.server
        scenario = s.scenario
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode()
        s.requests.append((method, self.path, self.headers, body))
        route = self.path.removeprefix("/api/v2/")
        status, data, extra = 200, "", {}
        cookie = "CustomName=local-test" if scenario == "custom_cookie" else "SID=local-test"
        if route == "auth/login":
            if scenario in {"auto_403","auto_429"} and sum(q[1].endswith("/login") for q in s.requests) == 1:
                status, data = int(scenario[-3:]), "private-server-detail"
            elif scenario == "redirect":
                status, extra = 307, {"Location": "/redirect-destination"}
            elif scenario == "login401":
                status, data = 401, "private-server-detail"
            elif scenario in {"bad_login", "auto_bad"}:
                data = "Fails."
            else:
                data = "Ok."
                if scenario.endswith("204"):
                    status, data = 204, ""
                if scenario not in {"no_cookie", "no_cookie204"}:
                    extra["Set-Cookie"] = cookie + "; HttpOnly; Path=/; SameSite=Strict"
                    if scenario in {"non_http_only", "auto_bad_cookie"}:
                        extra["Set-Cookie"] = cookie + "; Path=/"
                    if scenario == "wrong_cookie_path":
                        extra["Set-Cookie"] = cookie + "; HttpOnly; Path=/api/v2/app"
        elif self.headers.get("Cookie") != cookie:
            status = 200 if scenario in {"bypass", "shared_anon"} else 403
            if scenario in {"auto_local", "local_mismatch", "local_bad_cookie"}:
                status, data = 200, "{}"
                if scenario != "local_bad_cookie":
                    extra["Set-Cookie"] = cookie + "; HttpOnly; Path=/"
            if scenario.startswith("auto_grant_") or scenario == "auto_permit_subnet":
                status = 200
                extra["Set-Cookie"] = cookie + "; HttpOnly; Path=/"
                data = json.dumps(dict(bypass_local_auth=scenario in {"auto_grant_local", "auto_grant_both"},
                    bypass_auth_subnet_whitelist_enabled=True, ignored="private-server-detail",
                    bypass_auth_subnet_whitelist={"auto_grant_local": "192.168.56.7/24",
                        "auto_grant_host": "127.0.0.1/32", "auto_grant_unknown": "invalid"}.get(scenario,"127.0.0.0/24")))
                if scenario == "auto_grant_malformed":
                    data = "{"
            if scenario == "cookie_before_login":
                extra["Set-Cookie"] = cookie + "; HttpOnly; Path=/"
        elif route == "auth/logout":
            if scenario.endswith("204"):
                status = 204
        elif scenario in {"denied", "denied204"} or (scenario == "auto_expired" and sum(q[1].endswith("/login") for q in s.requests) == 1):
            status = 403
        elif route == "transfer/info":
            if scenario == "auto_peer_404":
                status, data = 404, "private-server-detail"
            else:
                data = json.dumps({"connection_status": "firewalled" if scenario == "auto_peer" else "private-server-detail"})
        elif route == "app/networkInterfaceList":
            data = json.dumps([{"name": "ProtonVPN", "value": "tunnel_1"},
                               {"name": "Ethernet", "value": "lan_2"}])
        elif route == "app/preferences":
            p = dict(web_ui_address="127.0.0.1", web_ui_port=s.server_port,
                     bypass_local_auth=False, bypass_auth_subnet_whitelist_enabled=False,
                     web_ui_upnp=False, web_ui_reverse_proxy_enabled=False, upnp=False,
                     web_ui_csrf_protection_enabled=True, web_ui_host_header_validation_enabled=True,
                     web_ui_clickjacking_protection_enabled=True, current_interface_address=s.bound,
                     current_network_interface="lan_2" if scenario == "wrong_adapter" else "tunnel_1",
                     current_interface_name="ProtonVPN", listen_port=s.port)
            if scenario in {"auto_changed", "auto_unsafe"} and sum(q[1].endswith("/preferences") for q in s.requests) == 4:
                p["listen_port"] = s.port = 50019
                if scenario == "auto_unsafe":
                    p["current_network_interface"] = "lan_2"
            if scenario == "auto_permit_subnet" or (scenario == "auto_edit_list" and
                    sum(q[1].endswith("/preferences") for q in s.requests) >= 4):
                p.update(bypass_auth_subnet_whitelist_enabled=True, bypass_auth_subnet_whitelist="127.0.0.0/24")
            if scenario == "auto_local":
                p["bypass_local_auth"] = True
            if scenario in {"shared_guest", "shared_range", "shared_local", "shared_scope"}:
                p.update(web_ui_address="*", bypass_auth_subnet_whitelist_enabled=True,
                         bypass_auth_subnet_whitelist="192.168.56.7/24" if scenario in {"shared_range", "shared_scope"} else "192.168.56.7/32",
                         bypass_local_auth=scenario == "shared_local")
            if scenario in {"shared_star", "unexpected_wildcard", "shared_bypass"}:
                p["web_ui_address"] = "*"
            if scenario == "shared_ipv4":
                p["web_ui_address"] = "0.0.0.0"
            if scenario == "shared_bypass":
                p["bypass_auth_subnet_whitelist_enabled"] = True
            if scenario == "missing_key":
                del p["bypass_local_auth"]
            data = json.dumps(p)
            if scenario == "missing_prefs204":
                status, data = 204, ""
            if scenario == "invalid_json":
                data = "{"
            if scenario == "oversize":
                data = " " * 1050000 + data
        elif route == "app/shutdown":
            status = {"shutdown204": 204, "shutdown_denied": 403}.get(scenario, 200)
        elif route == "app/setPreferences":
            if scenario.endswith("204"):
                status = 204
            if scenario == "repair":
                s.bound = "10.2.0.2"
            elif scenario not in {"ignored", "ignored204", "repair_ignored"}:
                s.port = 63368
        else:
            status = 404
        self.send_response(status)
        # The HTTP/1.0 fixture closes each socket. Announce that before the
        # next request so a pooled client never races the server's close.
        self.send_header("Connection", "close")
        if status != 204:
            self.send_header("Content-Length", str(len(data.encode())))
        for k, v in extra.items():
            self.send_header(k, v)
        self.end_headers()
        try:
            self.wfile.write(data.encode())
        except (ConnectionError, BrokenPipeError):
            pass

def run(server, case, expected, ok):
    server.scenario = case
    server.port = 63368 if case == "matching" or case.startswith("repair") else 50100
    server.bound = "10.2.0.9" if case.startswith("repair") else ""
    server.requests = []
    env = dict(os.environ, SCENARIO=case, LOCAL_TEST_PORT=str(server.server_port))
    r = subprocess.run([SHELL, "-NoProfile", "-NonInteractive", "-Command", RUN],
                       env=env, cwd=BASE, capture_output=True, text=True, timeout=25)
    assert r.returncode == (0 if ok else 3), (case, r.stdout, r.stderr)
    assert CREDENTIAL["password"][0] not in r.stdout + r.stderr
    assert "private-server-detail" not in r.stdout + r.stderr
    assert "SID=local-test" not in r.stdout + r.stderr
    assert "192.168.56.7" not in r.stdout + r.stderr
    for name, route, status in [("denied204","app/networkInterfaceList",403),
                                ("no_cookie204","auth/login",204),
                                ("missing_prefs204","app/preferences",204),
                                ("login401","auth/login",401)]:
        if case == name:
            assert route in r.stdout and f"HTTP {status}" in r.stdout, (case, r.stdout)
    # A last-moment disconnect cancels the POST after checking its listener.
    checks = len(server.requests) + int(case in {"last_moment_loss", "shutdown_disabled", "shutdown_custom", "shutdown_lost"})
    assert f"Checks={checks}" in r.stdout, (case, r.stdout)
    assert server.requests[0][:2] == ("GET", "/api/v2/app/preferences")
    routes = [q[1] for q in server.requests]
    assert routes.count("/api/v2/app/shutdown") == int(case in {"shutdown", "shutdown204", "shutdown_denied"}), case
    assert routes.count("/api/v2/app/setPreferences") == expected, case
    assert routes.count("/api/v2/transfer/info") == int(case.startswith("auto_peer")), case
    logins = 2 if case in {"auto_restart", "auto_expired", "auto_403", "auto_429"} else int(case not in {"bypass", "shared_anon", "cookie_before_login"})
    if case.startswith("auto_grant_"):
        expected_label = {"auto_grant_subnet": "Subnet includes this PC", "auto_grant_host": "This PC is whitelisted",
                          "auto_grant_local": "Localhost bypass is on", "auto_grant_both": "Two login exceptions"}.get(case, "Login was skipped")
        assert expected_label in r.stdout and "127.0.0." not in r.stdout, (case, r.stdout)
        assert routes == ["/api/v2/app/preferences"], case
        print("PASS", case)
        return
    if case in {"auto_permit_subnet", "auto_local", "local_mismatch", "local_bad_cookie"}:
        logins = 0
    assert routes.count("/api/v2/auth/login") == logins, case
    if case not in {"local_bad_cookie", "shared_anon", "cookie_before_login", "auto_bad_cookie", "non_http_only", "wrong_cookie_path", "bypass", "redirect", "bad_login", "auto_bad", "no_cookie", "no_cookie204", "login401"}:
        assert routes[-1] == "/api/v2/auth/logout", case
    for method, path, headers, body in server.requests:
        assert headers["Host"] == f"127.0.0.1:{server.server_port}"
        assert headers["Referer"] == f"http://127.0.0.1:{server.server_port}/"
        assert not headers.get("Authorization")
        assert path in {"/api/v2/" + route for route in ("auth/login", "auth/logout",
                        "app/preferences", "app/networkInterfaceList", "app/setPreferences", "app/shutdown", "transfer/info")}
        if path.endswith("/transfer/info"):
            assert method == "GET" and headers["Cookie"] == "SID=local-test"
        if path.endswith("/login"):
            assert method == "POST" and parse_qs(body) == CREDENTIAL
        elif path.endswith("/shutdown"):
            assert method == "POST" and not body and headers["Cookie"] == "SID=local-test"
        elif path.endswith("/setPreferences"):
            value = '{"current_interface_address":"10.2.0.2"}' if case.startswith("repair") else '{"listen_port":63368}'
            assert method == "POST" and parse_qs(body) == {"json": [value]}
            assert headers["Cookie"] == ("CustomName=local-test" if case == "custom_cookie" else "SID=local-test")
        else:
            assert not body
    print("PASS", case)

if __name__ == "__main__":
    with HTTPServer(("127.0.0.1", 0), SimulatedAPI) as local:
        thread = threading.Thread(target=local.serve_forever, daemon=True)
        thread.start()
        try:
            for scenario, (count, outcome) in SUITE.items():
                run(local, scenario, count, outcome)
        finally:
            local.shutdown()
            thread.join()
    print(f"PASS: {len(SUITE)} HTTP scenarios.")
