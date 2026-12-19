$Login = Read-Host "SSH username (for example ubuntu)"
$Server = Read-Host "Server IP or domain"
$Port = Read-Host "SSH port (press Enter for 22)"
if (!$Port) { $Port = '22' }
if ($Login -notmatch '^[a-zA-Z0-9_][a-zA-Z0-9_-]*$' -or $Server -notmatch '^[a-zA-Z0-9][a-zA-Z0-9.-]*$' -or $Port -notmatch '^[0-9]{1,5}$') { throw 'Invalid SSH address' }
Write-Host 'After SSH connects, open http://127.0.0.1:8787 in a browser. Keep this window open.'
ssh.exe -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=30 -p $Port -L 127.0.0.1:8787:127.0.0.1:8787 "$Login@$Server"
