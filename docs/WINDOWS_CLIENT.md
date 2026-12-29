# Klien Windows

## Otomatis
Salin `windows/Setup-NexusSSH.ps1` ke laptop (USB/flashdisk atau unduh dari server lewat jalur aman), lalu di
PowerShell biasa (bukan Administrator):
```powershell
powershell -ExecutionPolicy Bypass -File .\Setup-NexusSSH.ps1 `
  -ServerTailscaleIP "100.x.y.z" -ServerUser "<USER_SERVER>" `
  -ServerHostKey "ssh-ed25519 <HOST_KEY_SERVER>" -ExpectedFingerprint "SHA256:<FINGERPRINT_SERVER>"
```
Skrip memeriksa OpenSSH Client, ssh-agent, Tailscale; membuat key Ed25519 **dengan passphrase** (menolak key tanpa
passphrase); membatasi izin file private key; mem-pin host key server; menulis `Host nexus-server`; menampilkan
**public key** dan IP Tailscale laptop untuk dikirim ke admin.

## Manual (setara)
```powershell
Get-WindowsCapability -Online -Name OpenSSH.Client*          # State: Installed
ssh-keygen -t ed25519 -a 100 -C "$env:USERNAME@$env:COMPUTERNAME-nexus"   # isi passphrase!
# opsional, PowerShell Administrator:
Set-Service ssh-agent -StartupType Automatic; Start-Service ssh-agent; ssh-add $env:USERPROFILE\.ssh\id_ed25519
Add-Content $env:USERPROFILE\.ssh\known_hosts "100.x.y.z ssh-ed25519 <HOST_KEY_SERVER>"
```
`C:\Users\<USERNAME>\.ssh\config`:
```
Host nexus-server
    HostName 100.x.y.z
    User <USER_SERVER>
    IdentityFile ~/.ssh/id_ed25519
    IdentitiesOnly yes
    ServerAliveInterval 30
    ServerAliveCountMax 3
    StrictHostKeyChecking yes
    HostKeyAlgorithms ssh-ed25519
    ForwardAgent no
    ForwardX11 no
```

## Host key server (verifikasi)
```
ED25519  SHA256:<FINGERPRINT_SERVER>
```
Bila ssh pernah menampilkan `REMOTE HOST IDENTIFICATION HAS CHANGED` — **jangan** hapus baris known_hosts begitu
saja; cek ke server lewat console fisik (`ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`).

## Login
```powershell
ssh nexus-server
ssh <USER_SERVER>@100.x.y.z
```

## Yang TIDAK boleh
- Mengirim `id_ed25519` (tanpa `.pub`) ke siapa pun, menyimpannya di Git/cloud/chat.
- `StrictHostKeyChecking no` atau `UserKnownHostsFile /dev/null`.
- Key tanpa passphrase.

## Uji dari Windows (lalu catat hasilnya di server)
| Test | Perintah Windows | Hasil yang diharapkan | Catat di server |
|---|---|---|---|
| T1/T2 | `ssh nexus-server` | masuk shell | otomatis (journal) |
| T3 | `ssh -o PubkeyAuthentication=no -o PreferredAuthentications=password nexus-server` | `Permission denied (publickey)` | otomatis |
| T4 | `ssh root@100.x.y.z` | `Permission denied` | otomatis |
| T5 | dari HP Android (Termux/JuiceSSH) ke `100.x.y.z:22` | timeout | `sudo .../record_test.sh T5 PASS "HP timeout"` |
| T10 | matikan Wi-Fi rumah, pakai hotspot HP, `ssh nexus-server` | masuk | `sudo .../record_test.sh T10 PASS "hotspot ..."` |
| T11 | ubah 1 karakter key di known_hosts lalu `ssh nexus-server` | ditolak `HOST IDENTIFICATION HAS CHANGED`; kembalikan barisnya | `sudo .../record_test.sh T11 PASS "..."` |
