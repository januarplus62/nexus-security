# Pairing Windows ↔ Ubuntu lewat Tailscale NEXUS

## Instance Tailscale khusus
Proyek ini memakai instance Tailscale tersendiri (`nexus-tailscaled`, `tag:nexus`) dalam mode userspace, tanpa antarmuka
jaringan. Bila server juga menjalankan `tailscaled` sistem untuk tailnet lain, instance itu tidak dipakai dan tidak
disentuh; port 22 tetap ditolak UFW di semua antarmuka, termasuk `tailscale0`.

Mode userspace meneruskan koneksi tailnet ke `127.0.0.1:<port>`. Jadi sshd melihat login dari Windows
sebagai **127.0.0.1**. Karena itu sshd dibatasi `AllowUsers <USER_SERVER>@127.0.0.1` (profil final), dan
**ACL tailnet** yang menentukan perangkat mana yang boleh menjangkau port 22.

Konsekuensi yang perlu diketahui:
- Fail2ban tidak memblokir 127.0.0.1 (itu akan mengunci jalur admin). Untuk jalur tailnet, perlindungan
  brute-force = ACL (hanya laptop Windows), key-only, `MaxAuthTries 3`, `MaxStartups`, dan alert monitor.
- Proses lokal di server juga bisa terhubung ke 127.0.0.1:22. Mereka tetap butuh private key.

## Langkah pairing
1. **Windows**: pasang Tailscale (https://tailscale.com/download/windows), login dengan akun **tailnet NEXUS**
   (akun yang sama dengan server), bukan akun lain.
2. **Admin console → Machines**: perangkat Windows muncul.
   - Bila *Device approval* aktif (disarankan: Settings → Device management → *Require approval*), klik **Approve**.
   - **Biarkan key expiry aktif** untuk laptop (default 180 hari). Laptop yang hilang otomatis kehilangan
     akses setelah kedaluwarsa; perpanjang dengan login ulang. Jangan pilih *Disable key expiry* untuk laptop.
   - Catat IP Tailscale laptop (100.x.y.z).
3. **Admin console → Access controls**: gabungkan `config/tailscale-acl.hujson` ke policy yang ada, ganti
   `100.x.y.z` dengan IP laptop. Blok `tests` membuat console menolak policy bila HP Android masih bisa ke port 22
   atau laptop tidak bisa. Simpan.
4. **Server**: isi `WINDOWS_TS_IP=` di `/opt/nexus-security/config/nexus-security.conf`.
5. Verifikasi dari server (read-only):
   ```bash
   sudo ./install.sh preflight | sed -n '/packet filter/,/System Tailscale/p'
   ```
   Harus ada aturan `src [100.x.y.z ...] -> dst (..., 22-22)` hanya dengan IP laptop.

## Mencabut akses laptop (hilang/dicuri)
1. Admin console → Machines → laptop → **Remove** (akses tailnet putus seketika).
2. Server: hapus baris key laptop dari `~/.ssh/authorized_keys` (monitor akan mengirim alert perubahan — itu normal),
   lalu `sudo /opt/nexus-security/scripts/confirm.sh` untuk memperbarui baseline.

## Perangkat baru di tailnet
`ssh_monitor.py` mengirim alert `tailscale_new_device` untuk setiap perangkat baru di tailnet NEXUS. Perangkat baru
**tidak** otomatis bisa SSH: ACL hanya mengizinkan IP laptop yang terdaftar.
