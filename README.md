# NEXUS Security: SSH Aman lewat Tailscale

Kumpulan skrip untuk mengamankan akses SSH dari **Windows** ke **Ubuntu Server** tanpa membuka port SSH ke internet
dan tanpa password. Dilengkapi firewall, Fail2ban, monitoring, alert Telegram, dan rollback otomatis.

![Diagram arsitektur: laptop Windows masuk ke sshd lewat Tailscale, sedangkan akses langsung ditolak UFW](docs/images/arsitektur.svg)

> [!NOTE]
> Semua nilai seperti `<USER_SERVER>` dan `100.x.y.z` adalah placeholder. Ganti dengan milik Anda sendiri.

## Daftar isi
- [Fitur](#fitur)
- [Teknologi](#teknologi)
- [Persyaratan](#persyaratan)
- [Tutorial instalasi](#tutorial-instalasi)
- [Pemakaian sehari-hari](#pemakaian-sehari-hari)
- [Rollback dan keadaan darurat](#rollback-dan-keadaan-darurat)
- [Pemecahan masalah](#pemecahan-masalah)
- [Struktur folder](#struktur-folder)
- [Batasan](#batasan)
- [Lisensi](#lisensi)

## Fitur
- **Hanya public key Ed25519.** Login password dan root ditolak pada profil `final`.
- **Port 22 tertutup** di semua antarmuka jaringan. SSH hanya masuk lewat Tailscale.
- **Rollback otomatis** 10 menit untuk setiap perubahan SSH atau firewall yang tidak dikonfirmasi.
- **Monitoring tiap menit:** login, brute-force, perubahan konfigurasi, perangkat baru di tailnet.
- **Alert Telegram** dengan antrean kirim ulang hingga 24 jam bila internet terputus.
- **Backup dan audit harian**, dengan 12 pengujian keamanan.

## Teknologi
- **Bash:** instalasi, penerapan konfigurasi, backup, dan rollback.
- **Python 3.12+** (hanya pustaka standar): monitoring SSH, audit keamanan, dan alert.
- **PowerShell:** setup klien Windows, termasuk `ssh-agent` dan izin file key lewat `icacls`.
- **OpenSSH:** login hanya dengan key Ed25519, dengan pertukaran kunci hibrida post-quantum (ML-KEM dan sntrup761).
- **Tailscale** (mode userspace) dengan ACL: jalur akses pribadi tanpa membuka port ke internet.
- **UFW:** firewall server.
- **Fail2ban:** pemblokiran percobaan brute-force.
- **systemd:** service dan timer untuk monitoring, health check, audit harian, dan rollback otomatis.
- **journald:** sumber log SSH untuk monitoring dan audit.
- **Telegram Bot API:** pengiriman alert.
- **unattended-upgrades:** pembaruan keamanan otomatis di Ubuntu.

## Persyaratan

| Komponen | Kebutuhan |
|---|---|
| Server | Ubuntu dengan systemd, UFW, OpenSSH 9.9+, Python 3.12+, akses `sudo` |
| Klien | Windows 10/11 dengan OpenSSH Client dan Tailscale |
| Akun | Tailscale; bot Telegram (opsional) |
| Akses darurat | **Console fisik atau KVM ke server** |

> [!WARNING]
> Kesalahan konfigurasi SSH atau firewall dapat mengunci Anda dari server. Siapkan akses console sebelum mulai,
> dan jangan tutup sesi yang sedang terbuka sampai login baru terbukti berhasil.

## Tutorial instalasi

![Delapan langkah instalasi dari preflight sampai verifikasi](docs/images/alur-instalasi.svg)

### 0. Siapkan proyek dan Tailscale

```bash
git clone https://github.com/<USERNAME>/<REPOSITORY>.git
cd <REPOSITORY>
```

Proyek ini memakai Tailscale mode **userspace** dalam service bernama `nexus-tailscaled`. Mode ini meneruskan koneksi ke
`127.0.0.1:22`, dan itulah sebabnya sshd cukup menerima login dari loopback. Bila service itu belum ada, pasang
[Tailscale](https://tailscale.com/download/linux), lalu buat `/etc/systemd/system/nexus-tailscaled.service`:

```ini
[Unit]
Description=Tailscale userspace untuk NEXUS Security
After=network-online.target
Wants=network-online.target

[Service]
StateDirectory=nexus-tailscale
RuntimeDirectory=nexus-tailscale
ExecStart=/usr/sbin/tailscaled --tun=userspace-networking --statedir=/var/lib/nexus-tailscale --socket=/run/nexus-tailscale/tailscaled.sock
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

Tambahkan `tag:nexus` ke `tagOwners` di admin console Tailscale (contoh: `config/tailscale-acl.hujson`), lalu hubungkan server:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now nexus-tailscaled
sudo tailscale --socket=/run/nexus-tailscale/tailscaled.sock up --advertise-tags=tag:nexus
sudo tailscale --socket=/run/nexus-tailscale/tailscaled.sock ip -4
```

### 1. Isi konfigurasi dan jalankan preflight

Edit `config/nexus-security.conf`:

| Variabel | Isi |
|---|---|
| `SSH_USER` | User Linux yang boleh login, `<USER_SERVER>` |
| `LAN_CIDR` | Jaringan lokal, misalnya `192.168.1.0/24` |
| `NEXUS_TS_SOCKET` | Lokasi socket, misalnya `/run/nexus-tailscale/tailscaled.sock` |
| `NEXUS_TS_IP` | IP Tailscale server, `100.x.y.z` |
| `WINDOWS_TS_IP` | IP Tailscale laptop (boleh dikosongkan sampai langkah 5) |
| `UFW_SERVICE_ALLOW` | Layanan lain yang harus tetap bisa diakses, format `PORT/PROTO@SUMBER:LABEL` |

> [!IMPORTANT]
> Isi `UFW_SERVICE_ALLOW` dengan teliti. Firewall akan menolak semua koneksi masuk yang tidak terdaftar.

Lalu periksa kondisi server. Perintah ini tidak mengubah apa pun:

```bash
sudo ./install.sh preflight
```

### 2. Pasang komponen dasar

```bash
sudo ./install.sh base
```

Perintah ini memasang file ke `/opt/nexus-security`, Fail2ban, monitor, dan timer. Aturan SSH dan UFW belum disentuh.
Setelah ini, konfigurasi yang dipakai adalah `/opt/nexus-security/config/nexus-security.conf`.

### 3. SSH profil transition

Hardening diterapkan, tetapi password masih diterima sebagai cadangan.

```bash
sudo /opt/nexus-security/scripts/apply_ssh.sh transition
```

Buka terminal **baru** dan uji login. Jika berhasil:

```bash
sudo /opt/nexus-security/scripts/confirm.sh
```

### 4. Firewall profil transition

UFW harus sudah aktif. Jika belum, izinkan SSH dan layanan lain yang Anda pakai terlebih dahulu, baru aktifkan:

```bash
sudo ufw allow from 192.168.1.0/24 to any port 22 proto tcp
sudo ufw enable
```

Terapkan profil, uji login baru dari LAN, lalu konfirmasi:

```bash
sudo /opt/nexus-security/scripts/apply_firewall.sh transition
sudo /opt/nexus-security/scripts/confirm.sh
```

Jika kebijakan bawaan UFW belum `deny`, skrip berhenti dan menampilkan layanan yang akan terdampak. Lengkapi
`UFW_SERVICE_ALLOW`, lalu ulangi dengan `--allow-default-deny`.

### 5. Siapkan Windows dan pasang key

**Di server**, ambil host key dan fingerprint-nya:

```bash
cut -d' ' -f1,2 /etc/ssh/ssh_host_ed25519_key.pub
ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub
```

**Di Windows**, login ke Tailscale, lalu jalankan di PowerShell biasa dari folder proyek:

```powershell
powershell -ExecutionPolicy Bypass -File .\windows\Setup-NexusSSH.ps1 `
  -ServerTailscaleIP "100.x.y.z" `
  -ServerUser "<USER_SERVER>" `
  -ServerHostKey "ssh-ed25519 <HOST_KEY_SERVER>" `
  -ExpectedFingerprint "SHA256:<FINGERPRINT_SERVER>"
```

Buat passphrase yang kuat saat diminta. Skrip akan menampilkan **public key** dan IP Tailscale laptop.

**Di admin console Tailscale**, gabungkan `config/tailscale-acl.hujson` ke policy Anda dan ganti IP di dalamnya. Pastikan
tidak ada aturan lain yang membuka port 22 untuk semua perangkat.

**Di server**, pasang public key dan isi `WINDOWS_TS_IP`:

```bash
/opt/nexus-security/scripts/add_authorized_key.sh 'ssh-ed25519 <PUBLIC_KEY_LAPTOP> laptop'
sudoedit /opt/nexus-security/config/nexus-security.conf
```

**Di Windows**, uji login:

```powershell
ssh nexus-server
```

> [!CAUTION]
> Jangan pernah mengirim atau mengunggah `id_ed25519` (tanpa `.pub`) maupun file `.ppk`. Itu adalah private key.

### 6. SSH profil final

Lanjutkan hanya jika `ssh nexus-server` sudah berhasil. Skrip juga menolak berjalan bila belum menemukan login key yang sukses.

```bash
sudo /opt/nexus-security/scripts/apply_ssh.sh final
```

Uji login baru dari Windows, lalu:

```bash
sudo /opt/nexus-security/scripts/confirm.sh
```

### 7. Firewall profil final

```bash
sudo /opt/nexus-security/scripts/apply_firewall.sh final
```

Uji login baru dari Windows sekali lagi, lalu:

```bash
sudo /opt/nexus-security/scripts/confirm.sh
```

Hapus aturan sementara yang Anda buat sendiri di langkah 4, jika masih ada:

```bash
sudo ufw delete allow from 192.168.1.0/24 to any port 22 proto tcp
```

### 8. Alert Telegram dan verifikasi

Buat bot lewat [@BotFather](https://t.me/BotFather), lalu isi `TELEGRAM_BOT_TOKEN` dan `TELEGRAM_CHAT_ID`:

```bash
sudoedit /opt/nexus-security/config/alerts.env
sudo /opt/nexus-security/alerts/telegram_alert.py --test
```

Terakhir, periksa hasilnya:

```bash
sudo /opt/nexus-security/scripts/health_check.sh
sudo /opt/nexus-security/scripts/security_audit.py
```

![Contoh keluaran health check dengan semua pemeriksaan PASS](docs/images/health-check.svg)

## Pemakaian sehari-hari

| Kebutuhan | Perintah (awali dengan `sudo /opt/nexus-security/`) |
|---|---|
| Cek kesehatan | `scripts/health_check.sh` |
| Audit lengkap | `scripts/security_audit.py` |
| Backup manual | `scripts/backup_config.sh` |
| Lihat daftar backup | `scripts/rollback.sh --list` |
| Terima perubahan yang disengaja sebagai baseline | `scripts/confirm.sh` |
| Catat hasil uji manual | `scripts/record_test.sh T10 PASS "keterangan"` |

Tugas yang berjalan sendiri:

| Timer | Jadwal | Tugas |
|---|---|---|
| `nexus-ssh-monitor` | tiap 1 menit | Pantau login dan perubahan konfigurasi |
| `nexus-security-health` | tiap 15 menit | Health check, alert bila `FAIL` |
| `nexus-security-daily` | sekitar 03:30 | Backup dan audit |

Log ada di `/opt/nexus-security/logs/`, laporan di `/opt/nexus-security/reports/`. Keduanya dapat memuat username dan
alamat IP, jadi jangan diunggah.

## Rollback dan keadaan darurat

![Alur rollback otomatis: perubahan disimpan bila dikonfirmasi, dipulihkan bila tidak](docs/images/auto-rollback.svg)

Jika terkunci setelah perubahan yang belum dikonfirmasi, cukup **tunggu 10 menit**. Selain itu, gunakan console fisik:

```bash
sudo /opt/nexus-security/scripts/rollback.sh --list
sudo /opt/nexus-security/scripts/rollback.sh /opt/nexus-security/backups/<FOLDER_BACKUP> all
```

> [!WARNING]
> Selain `--list`, `rollback.sh` **langsung mengubah** SSH dan UFW tanpa bertanya. Backup lama bisa mengaktifkan kembali
> login password dan menghapus aturan firewall yang lebih baru. Gunakan hanya saat benar-benar perlu.

## Pemecahan masalah

| Gejala | Yang perlu diperiksa |
|---|---|
| `Connection timed out` | Tailscale aktif di kedua sisi; ACL mengizinkan IP laptop ke `tcp:22` |
| `Permission denied (publickey)` | Public key sudah terpasang; `SSH_USER` benar; key yang dipakai klien benar |
| `REMOTE HOST IDENTIFICATION HAS CHANGED` | Jangan langsung hapus `known_hosts`. Cocokkan fingerprint lewat console server |
| `apply_ssh.sh final` menolak berjalan | Login dulu dengan `ssh nexus-server` memakai key Ed25519 |
| `UFW is not active` | Aktifkan UFW seperti pada langkah 4 |
| `a non-NEXUS UFW rule allows SSH` | Ada aturan port 22 di luar proyek ini. Cek dengan `sudo ufw status numbered` |
| Telegram tidak terkirim | Jalankan `telegram_alert.py --test`; pastikan `alerts.env` milik root dengan izin `0600` |

## Struktur folder

```text
.
├── install.sh       # preflight dan base
├── alerts/          # pengirim alert Telegram
├── config/          # konfigurasi, template sshd, Fail2ban, systemd, contoh ACL
├── docs/            # panduan tambahan dan gambar
├── monitoring/      # security monitor
├── scripts/         # apply, confirm, rollback, health check, audit
└── windows/         # setup klien Windows
```

Panduan tambahan: [Tailscale](docs/TAILSCALE_PAIRING.md) · [Klien Windows](docs/WINDOWS_CLIENT.md) · [Enkripsi](docs/ENCRYPTION.md)

## Batasan
- Bila `nexus-tailscaled` mati, SSH jarak jauh tidak tersedia. Yang tersisa hanya console.
- Fail2ban tidak memblokir jalur Tailscale karena sumbernya loopback. Jalur itu dilindungi ACL dan public key.
- Port-forward di router tidak bisa diperiksa dari server. Pastikan port 22 tidak diteruskan.
- `scripts/verify_access.sh` hanya memeriksa service proyek ini. Tambahkan service lain lewat `VERIFY_EXTRA_SERVICES`.

## Lisensi
Dirilis dengan [lisensi MIT](LICENSE). Perangkat lunak ini disediakan tanpa jaminan apa pun.
