# Enkripsi & perlindungan data

## Lapisan enkripsi koneksi
1. **Tailscale (WireGuard)**: Curve25519 + ChaCha20-Poly1305 antar perangkat; hanya perangkat yang diotorisasi di
   tailnet NEXUS yang bisa membuat tunnel.
2. **SSH** (lapisan independen di dalam tunnel), dikunci di `00-nexus-hardening.conf`:
   - KEX: `mlkem768x25519-sha256` (hybrid post-quantum), `sntrup761x25519-sha512`, `curve25519-sha256`
   - Cipher: `chacha20-poly1305`, `aes256-gcm`, `aes128-gcm` (tanpa CBC/3DES/arcfour)
   - MAC: hanya `*-etm` SHA-2 (tanpa SHA-1/MD5)
   - Host key & user key: hanya Ed25519 (RSA/ECDSA/DSA dinonaktifkan)
   Windows OpenSSH 8.1+ mendukung `curve25519-sha256` + `chacha20-poly1305`, jadi kompatibel.
3. **Host key verification**: host key Ed25519 server di-pin di Windows; `StrictHostKeyChecking yes`.

## Kredensial
| Rahasia | Lokasi | Proteksi |
|---|---|---|
| Private key SSH | hanya laptop Windows `%USERPROFILE%\.ssh\id_ed25519` | passphrase (bcrypt KDF, `-a 100`), ACL NTFS user saja |
| Host private key | `/etc/ssh/ssh_host_*_key` | root 0600 (bawaan) |
| Token bot Telegram | `/opt/nexus-security/config/alerts.env` | root 0600; ditolak dibaca bila izin lebih longgar; tidak di kode |
| State monitor | `/opt/nexus-security/monitoring/` | root 0700 |

## Evaluasi enkripsi disk (TIDAK diaktifkan otomatis)
**Ubuntu — LUKS**
- LUKS pada disk sistem yang sudah berjalan praktis **memerlukan instal ulang**
  (atau migrasi offline berisiko). Setelah aktif, setiap reboot butuh passphrase di console/initramfs
  (atau Clevis+TPM2 / Tang) — tanpa itu server **tidak menyala kembali sendiri** setelah listrik padam, dan
  remote SSH tidak tersedia sampai seseorang membuka kunci di lokasi.
- Rekomendasi: (a) jangan enkripsi disk sistem sekarang; (b) bila ada data sensitif (misalnya database),
  pertimbangkan volume data terpisah ber-LUKS dengan unlock TPM2 (`systemd-cryptenroll --tpm2-device=auto`), saat
  jadwal pemeliharaan, dengan backup terlebih dahulu; (c) risiko pencurian fisik adalah alasan utama
  mengenkripsi.
**Windows — BitLocker**
- **Sangat disarankan** di laptop: private key SSH ada di laptop. Windows 11 Pro/Enterprise: *Manage BitLocker* →
  aktifkan pada drive C:, simpan recovery key di tempat aman (bukan di laptop yang sama). Windows Home: *Device
  encryption* bila tersedia. Cek: `manage-bde -status C:` (PowerShell Administrator).
