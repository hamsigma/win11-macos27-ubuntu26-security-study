# Analisis Komparatif Arsitektur Keamanan dan Profil Kerentanan Sistem Operasi Modern: Studi pada Windows 11 Pro 26H2, macOS 27, dan Ubuntu 26.04 LTS

**Comparative Analysis of Security Architectures and Vulnerability Profiles in Modern Operating Systems: A Study on Windows 11 Pro 26H2, macOS 27, and Ubuntu 26.04 LTS**

**Penulis:**
1. Ilham Ramadhani — *Penulis Korespondensi*
2. Surya Fajar
3. Rohmi Ihsan
4. M. Bintang Novariansah Putra
5. Fatwa Ikhwan Maulaya
6. Alil Akbar

**Afiliasi:** Program Studi Teknik Informatika, Universitas Muhammadiyah Kalimantan Timur, Samarinda, Indonesia  
**Email Korespondensi:** `2411102441066@umkt.ac.id`  
**Email Penulis:**
1. `2411102441066@umkt.ac.id`
2. -
3. `2411102441245@umkt.ac.id`
4. `2411102441245@umkt.ac.id`
5. `2411102441063@umkt.ac.id`
6. `2411102441067@umkt.ac.id`

---

## Abstrak

Evolusi ancaman siber pada tahun 2026 menuntut evaluasi sistem operasi modern tidak hanya pada desain konseptual, tetapi juga pada profil kerentanan empirisnya. Penelitian ini membandingkan arsitektur keamanan dan profil kerentanan tiga sistem operasi desktop dan workstation modern: Windows 11 Pro 26H2, macOS 27 (*Golden Gate*), dan Ubuntu 26.04 LTS (*Resolute Raccoon*). Pendekatan *mixed-methods comparative study* diterapkan dengan memadukan evaluasi kualitatif atas lima dimensi arsitektur dan analisis kuantitatif terhadap data kerentanan periode 1 Desember 2025 hingga 6 Desember 2026 dari NVD API v2.0 (119.756 CVE dipindai), katalog CISA KEV (1.814 entri), Microsoft MSRC CVRF, *Apple Security Releases*, dan *Ubuntu Security Notices*. Setelah penyaringan komponen inti OS secara *apple-to-apple*, tercatat 3.424 CVE pada Windows 11 (1.664 khusus 26H2), 1.087 CVE pada macOS (551 pada macOS 27), dan 6.980 CVE pada Ubuntu 26.04 LTS (6.322 *kernel* dan 658 *userland* inti). Hasil menunjukkan macOS mencatat skor CVSS rata-rata terendah (6,58; median 6,50) dibandingkan Windows 11 (7,27; median 7,50) dan Ubuntu 26.04 LTS (7,41; median 7,80). Kelemahan *memory safety* mendominasi Windows 11 (77,04%) dan Ubuntu (65,72%), sedangkan macOS lebih seimbang antara kelemahan memori (45,97%) dan kontrol akses (23,78%). Pada katalog CISA KEV, Windows 11 mencatat 13 kerentanan tereksploitasi aktif (tiga berskor *Medium* 4,3–6,2), macOS mencatat 6 kerentanan, dan Ubuntu mencatat 5 kerentanan. Penelitian ini menyimpulkan bahwa bahasa aman-memori dan isolasi berbasis perangkat keras krusial untuk menekan risiko eksploitasi nyata.

**Kata Kunci:** *keamanan sistem operasi*, *arsitektur keamanan*, *analisis CVE*, *Windows 11 Pro 26H2*, *macOS 27*, *Ubuntu 26.04 LTS*

---

## Abstract

The evolution of cyber threats in 2026 requires evaluating modern operating systems not only through conceptual designs, but also through empirical vulnerability profiles. This study compares the security architectures and vulnerability profiles of three modern desktop and workstation operating systems: Windows 11 Pro 26H2, macOS 27 (*Golden Gate*), and Ubuntu 26.04 LTS (*Resolute Raccoon*). A mixed-methods comparative approach combined qualitative assessment across five architectural dimensions with quantitative analysis of vulnerability records from 1 December 2025 to 6 December 2026 sourced from NVD API v2.0 (119,756 CVEs scanned), the CISA KEV catalog (1,814 entries), Microsoft MSRC CVRF, Apple Security Releases, and Ubuntu Security Notices. After apple-to-apple filtering of core OS components, 3,424 CVEs were identified for Windows 11 (1,664 in 26H2), 1,087 for macOS (551 in macOS 27), and 6,980 for Ubuntu 26.04 LTS (6,322 kernel and 658 core userland). Results indicate that macOS achieved the lowest mean CVSS score (6.58; median 6.50) compared to Windows 11 (7.27; median 7.50) and Ubuntu 26.04 LTS (7.41; median 7.80). Memory safety weaknesses dominated Windows 11 (77.04%) and Ubuntu (65.72%), whereas macOS showed a more balanced distribution between memory safety (45.97%) and access control (23.78%). Within CISA KEV, Windows 11 recorded 13 actively exploited vulnerabilities (including three Medium-scored entries at 4.3–6.2), macOS recorded 6, and Ubuntu recorded 5. The findings confirm that memory-safe languages and hardware-backed isolation are essential to reducing real-world exploitation risk.

**Keywords:** *operating system security*, *security architecture*, *CVE analysis*, *Windows 11 Pro 26H2*, *macOS 27*, *Ubuntu 26.04 LTS*

---

## 1. Pendahuluan

Sistem operasi merupakan fondasi paling kritis dalam arsitektur komputasi modern karena mengendalikan abstraksi perangkat keras, isolasi proses, alokasi memori, dan penegakan hak akses aplikasi [1]. Pada lanskap ancaman siber tahun 2026, permukaan serangan (*attack surface*) titik akhir (*endpoint*) semakin meluas akibat integrasi layanan awan, pemrosesan kecerdasan buatan lokal, serta percepatan eksploitasi *zero-day* [2], [3]. Kompromi pada ruang *kernel* atau mekanisme eskalasi hak istimewa (*privilege escalation*) memungkinkan penyerang melumpuhkan kontrol keamanan aplikasi di atasnya dan mengambil alih perangkat secara menyeluruh [1]. Oleh karena itu, kajian empiris terhadap desain pertahanan berlapis (*defense-in-depth*) dan rekam jejak kerentanan sistem operasi mutakhir menjadi krusial bagi praktisi keamanan maupun pengelola infrastruktur *enterprise*.

Sejumlah penelitian terdahulu telah membandingkan mekanisme keamanan dan profil kerentanan sistem operasi. Ali dkk. [1] meninjau mekanisme keamanan tingkat *kernel* melalui metode PRISMA dan menyimpulkan bahwa korupsi memori (*memory corruption*), *privilege escalation*, dan *race condition* merupakan vektor serangan *kernel* paling persisten. Kapera dan Niemiec [2] merancang evaluasi keamanan kuantitatif berbasis pemetaan mitigasi MITRE ATT&CK pada Qubes OS dan Windows 11, sementara Bhurtel dan Rawat [3] menganalisis lanskap historis *Common Vulnerabilities and Exposures* (CVE), *Common Vulnerability Scoring System* (CVSS), dan *Common Weakness Enumeration* (CWE) lintas OS hingga 2022. Dalam literatur Indonesia, Amalia dan Siregar [4] membandingkan Windows dan Linux melalui *Systematic Literature Review* (SLR) dan menyoroti kontras antara fleksibilitas konfigurasi Linux dengan otomatisasi keamanan Windows. Desta dkk. [5] menguji *benchmark* performa Windows 11, Ubuntu 24.04 LTS, dan macOS Sonoma, sedangkan Zidan dkk. [6] mengkaji aspek kinerja, keamanan, dan biaya antara Windows 11 dan Ubuntu Linux.

Studi kerentanan tahun 2026 juga menegaskan pentingnya mengaitkan data teoretis dengan ancaman nyata. Bonhomme dan Dulaunoy [7] menelusuri linimasa kerentanan yang dieksploitasi sebelum perbaikan dirilis, sementara Salehpour [8] membuktikan melalui katalog *Known Exploited Vulnerabilities* (KEV) dari *Cybersecurity and Infrastructure Security Agency* (CISA) bahwa skor CVSS semata tidak mencerminkan prioritas eksploitasi aktual. Selain itu, Hsieh dkk. [9] serta Simon dkk. [10] memajukan pemantauan CVE dan otomasi remediasi berbasis inteligensi ancaman. Pada level arsitektur spesifik platform, Sankalagere Ramesh dkk. [11] meneliti ketahanan enkripsi BitLocker berbasis *Trusted Platform Module* (TPM) 2.0 di Windows 11; Montaruli dkk. [12], Chauhan dkk. [13], dan Prasakis [14] mengkaji *Code Signing*, *Gatekeeper*, *App Sandbox*, kebocoran privasi aplikasi, dan isolasi *microVM* pada macOS; sedangkan Jain dkk. [15], Kostopoulos dkk. [16], serta Yasrab [17] membahas kebijakan *Mandatory Access Control* (MAC) serta pengamanan berbasis *extended Berkeley Packet Filter* (eBPF) pada Linux.

Meskipun demikian, masih terdapat *research gap* yang jelas. Pertama, studi komparatif sebelumnya masih menganalisis versi sistem operasi terdahulu (seperti Windows 11 pra-26H2, macOS Sonoma, dan Ubuntu 24.04 LTS) sehingga belum menangkap inovasi keamanan tahun 2026, meliputi *Administrator Protection* dan pembaruan *Virtualization-Based Security* (VBS) pada **Windows 11 Pro 26H2**, penguatan arsitektur *Apple Silicon* pada **macOS 27 (*Golden Gate*)**, serta adopsi *Linux Kernel 7.0*, utilitas inti Rust (`sudo-rs` dan `uutils`), dan *TPM-backed Full-Disk Encryption* (FDE) pada **Ubuntu 26.04 LTS (*Resolute Raccoon*)**. Kedua, belum banyak studi yang menggabungkan perbandingan arsitektural lima dimensi secara bersamaan dengan audit empiris CVE/CVSS/CWE/KEV yang memisahkan komponen inti OS dari aplikasi pihak ketiga secara *apple-to-apple*.

Penelitian ini bertujuan untuk: (1) membandingkan arsitektur keamanan Windows 11 Pro 26H2, macOS 27, dan Ubuntu 26.04 LTS pada lima dimensi evaluasi; (2) menganalisis profil kerentanan empiris (total CVE, distribusi CVSS, Top 5 CWE, serta irisan CISA KEV) pada periode 1 Desember 2025 hingga 6 Desember 2026; dan (3) merumuskan sintesis *trade-off* serta rekomendasi skenario penggunaan berbasis data. Kontribusi utama studi ini adalah penyediaan korpus data kerentanan lintas-sumber yang bersih dan dapat direproduksi, bukti empiris pergeseran CWE akibat adopsi Rust di Ubuntu 26.04 LTS, serta kerangka keputusan keamanan untuk pengguna umum, pengembang, dan lingkungan *enterprise*.

---

## 2. Metode Penelitian

Penelitian ini menggunakan pendekatan *Mixed-Methods Comparative Study* yang memadukan evaluasi kualitatif arsitektur sistem operasi dengan analisis statistik deskriptif terhadap data kerentanan publik resmi. Desain campuran memastikan interpretasi statistik kerentanan selalu berakar pada mekanisme pertahanan teknis masing-masing platform. Alur metode penelitian diilustrasikan pada Gambar 1.

![Gambar 1. Alur metode penelitian komparatif (Mixed-Methods)](figures/fig1_methodology_flow.png)

Sebagaimana dirangkum pada Gambar 1, seluruh tahapan akuisisi, pembersihan, analisis, dan visualisasi dijalankan melalui skrip Python yang dapat direproduksi (`scripts/fetch_data.py`, `scripts/analyze_data.py`, dan `scripts/generate_figures.py`).

### 2.1 Sumber Data dan Rentang Pengamatan

Data kerentanan diakses pada **6 Desember 2026** dengan jendela pengamatan seragam selama **1 Desember 2025 hingga 6 Desember 2026** (`2025-12-01` s.d. `2026-12-06`). Lima sumber data resmi digunakan:

1. **National Vulnerability Database (NVD) API v2.0** [18]: Menjadi rujukan utama untuk tanggal publikasi CVE, *Base Score* CVSS (memprioritaskan CVSS v3.1/v3.0 serta CVSS v4.0 apabila v3.x belum tersedia), dan pengenal CWE. Seluruh **119.756** CVE yang terbit selama periode pengamatan dipindai melalui empat jendela waktu (masing-masing di bawah batas 120 hari API NVD) dengan pengendalian *rate-limit*.
2. **CISA Known Exploited Vulnerabilities (KEV) Catalog** [19]: Diunduh dalam format JSON dan CSV (versi `2026.12.04`, berisi **1.814** entri eksploitasi aktif) untuk mengukur risiko eksploitasi nyata.
3. **Microsoft Security Update Guide (MSRC) CVRF API v3.0** [20]: Diunduh untuk 13 siklus bulanan `2025-Dec` hingga `2026-Dec` (**20.279** CVE mentah) untuk memetakan cabang layanan Windows 11 (`24H2/25H2/26H2`) dan edisi **Windows 11 Version 26H2** (rilis mulai Oktober 2026).
4. **Apple Security Releases** [21], [22]: Halaman indeks resmi (`100100`) dan 30 advisori terkait macOS pada periode studi diunduh untuk memetakan lini **macOS Tahoe 26** (`26.2`–`26.7.3`) serta **macOS 27 (*Golden Gate*)** (`27`, `27.2`, `27.2.1` mulai September 2026).
5. **Ubuntu Security Notices (USN) dan Ubuntu Archive Sources Index** [23], [24]: Seluruh **700** notifikasi keamanan resmi **Ubuntu 26.04 LTS (*Resolute Raccoon*)** (27 April–4 Desember 2026) ditarik bersama daftar paket sumber `main` (2.406 paket), `restricted` (21 paket), dan `universe` (37.330 paket).

Pencocokan silang antara advisori vendor dan catatan NVD sangat penting karena pengamatan awal menunjukkan ribuan CVE Microsoft terbaru di NVD masih berstatus *Awaiting Analysis* tanpa CPE, sedangkan pencarian CPE `apple:macos` di NVD ikut menyertakan 1.595 CVE aplikasi pihak ketiga. Dengan memetakan daftar CVE terverifikasi dari vendor ke basis data NVD periode `2025-12-01` s.d. `2026-12-06`, ketiga OS dievaluasi pada jendela publikasi yang identik.

### 2.2 Aturan Penyaringan (*Filtering*) *Apple-to-Apple*

Untuk memisahkan komponen inti sistem operasi dan *kernel* dari aplikasi pihak ketiga, diterapkan tiga aturan *filtering* baku (hasil audit dirangkum pada Tabel 1):

1. **Deduplikasi `CVE-ID`:** Setiap `CVE-ID` hanya dihitung satu kali per kohort OS meskipun memengaruhi beberapa arsitektur (`x64`/`ARM64`) atau varian *kernel* Ubuntu (`linux`, `linux-aws`, `linux-oem-7.0`).
2. **Pemisahan Komponen Inti OS/Kernel dari Aplikasi Pihak Ketiga:**
   - **Windows 11:** Hanya CVE pada produk `Windows 11 Version ... for x64/ARM64-based Systems` yang dipertahankan. Produk lain (Office, Edge, server Azure) serta ekstensi Store opsional (`Raw Image Extension`, `HEIF`, `HEVC`, `Web Media Extensions`, dan `.NET` terpisah) dikeluarkan, sedangkan pustaka kompresi bawaan yang ditambal langsung dalam paket pembaruan `Windows 11 26H2` (`Brotli`) dipertahankan agar setara dengan `brotli` di macOS dan Ubuntu.
   - **macOS:** Hanya advisori inti OS (`macOS Tahoe 26.x`, `macOS Golden Gate 27.x`, dan *Background Security Improvements*) yang disertakan; entri aplikasi pihak ketiga (`cpe:2.3:a:...`) maupun advisori aplikasi mandiri Apple (`Safari`, `Xcode`, `Keynote`, `Pages`) dikeluarkan.
   - **Ubuntu 26.04 LTS:** Seluruh CVE khusus repositori komunitas `universe` dikeluarkan. Dari repositori `main`/`restricted`, paket *kernel* (`linux*`, `zfs-linux`) dan *userland* inti (`systemd`, `glibc`, `openssl`, `openssh`, `sudo`, `rust-sudo-rs`, `rust-coreutils`, `pam`, `apparmor`, `dbus`, `gnome-shell`, `pipewire`, `network-manager`, `apt`, `snapd`, dan pustaka dasar OS) dipertahankan, sementara aplikasi server, basis data, *runtime* bahasa pemrograman, dan aplikasi pengguna (seperti `mysql-8.4`, `postgresql-18`, `apache2`, `nginx`, `openjdk-25`, `dotnet10`, `php8.5`, `libreoffice`, dan `vim`) dikecualikan.
3. **Batas Jendela Publikasi NVD:** CVE historis yang terbit sebelum `2025-12-01` tetapi ditambal ulang pada rilis 2026 dikeluarkan dari statistik 12 bulan.

**Tabel 1.** Ringkasan Proses *Filtering* Dataset Komponen Inti Sistem Operasi

| Sistem Operasi       |      Data Mentah Awal (CVE Unik)      |           Pengecualian Aplikasi Non-Inti            | Pengecualian di Luar Rentang NVD | Dataset Bersih Inti (12 Bulan) | Sub-kohort Rilis 2026 / Komponen              |
| :------------------- | :-----------------------------------: | :-------------------------------------------------: | :------------------------------: | :----------------------------: | :-------------------------------------------- |
| **Windows 11 Pro**   |          20.279 (MSRC total)          |   16.795 (non-Win 11) + 58 (ekstensi Store/.NET)    |                2                 |           **3.424**            | 1.664 (khusus **26H2**, Okt–Nov 2026)         |
| **macOS**            | 2.658 (CPE NVD) / 1.099 (Advisori OS) |     1.595 (pihak ketiga) + 12 (aplikasi Apple)      |                12                |           **1.087**            | 551 (khusus **Golden Gate 27**, Sep–Nov 2026) |
| **Ubuntu 26.04 LTS** |      9.035 (700 USN `resolute`)       | 892 (`universe`) + 1.115 (aplikasi non-inti `main`) |               127                |           **6.980**            | 6.322 (*Kernel*) + 658 (*Userland* inti)      |

Sebagaimana ditunjukkan pada Tabel 1, penyaringan tersebut menghilangkan distorsi lintas platform yang besar. Karena **Windows 11 26H2** dan **macOS 27** baru tersedia pada paruh akhir 2026, analisis utama membandingkan lini aktif 12 bulan dengan disertai rincian sub-kohort rilis 2026.

### 2.3 Lima Dimensi Evaluasi Arsitektur Keamanan

Evaluasi kualitatif arsitektur dilakukan pada lima dimensi: (1) **Proteksi *Kernel* dan *Memory Safety*** (isolasi memori *kernel* dan adopsi bahasa aman-memori) [1]; (2) ***Access Control* dan Mitigasi *Privilege Escalation*** (*least privilege* dan penegakan MAC) [15], [17]; (3) ***Full-Disk Encryption* dan *Hardware Root of Trust*** (enkripsi cakram terikat TPM 2.0/*Secure Enclave*) [11]; (4) ***Application Sandboxing* dan Integritas Aplikasi** (*code signing*, notarisasi, dan *sandboxing*) [12]–[14]; serta (5) **Manajemen *Patch* dan Profil Kerentanan** (ritme pembaruan dan paparan eksploitasi aktif) [7]–[9].

---

## 3. Hasil dan Pembahasan

### 3.1 Perbandingan Arsitektur Keamanan Sistem Operasi

Berdasarkan dokumentasi resmi vendor [20]–[24] dan literatur teknis terkait [1], [11]–[17], ketiga sistem operasi 2026 mengandalkan fondasi keamanan berbasis perangkat keras dengan strategi arsitektural yang berbeda, sebagaimana dirangkum pada Tabel 2.

**Tabel 2.** Perbandingan Arsitektur Keamanan pada Lima Dimensi Evaluasi

| Dimensi Evaluasi                                          | Windows 11 Pro 26H2                                                                                                                                                                                                                            | macOS 27 (*Golden Gate*)                                                                                                                                                                                                                                                                | Ubuntu 26.04 LTS (*Resolute Raccoon*)                                                                                                                                                                                                                    |
| :-------------------------------------------------------- | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :-------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | :------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **1. Proteksi *Kernel* & *Memory Safety***                | *Virtualization-Based Security* (VBS) mengisolasi memori aman via *hypervisor*; HVCI memverifikasi integritas kode *driver* sebelum dimuat; daftar blokir *driver* rentan aktif bawaan; adopsi awal Rust pada komponen *kernel* terpilih [20]. | Eksklusif pada *Apple Silicon*; *Kernel Integrity Protection* (KIP) mengunci memori fisik kode *kernel* dan *kext* via pengontrol memori pasca-*boot*; SIP + *Signed System Volume* (SSV) membatasi modifikasi sistem bahkan bagi `root`; pergeseran ke *System Extensions* [21], [22]. | **Linux Kernel 7.0** dengan perluasan *driver* Rust; migrasi utilitas kritis *userland* ke Rust secara bawaan (`sudo-rs` dan `uutils coreutils`); dukungan *Livepatch* hingga server Arm64 tanpa *reboot*; pemantauan keamanan berbasis eBPF [16], [23]. |
| **2. *Access Control* & Mitigasi *Privilege Escalation*** | *User Account Control* (UAC) diperkuat **Administrator Protection** yang mengganti hak admin persisten dengan elevasi *just-in-time* terautentikasi Windows Hello [20].                                                                        | Model otorisasi berlapis *Transparency, Consent, and Control* (TCC), SIP, serta *entitlements* ketat yang membatasi akses proses *root* terhadap data sensitif [12], [13], [22].                                                                                                        | *Mandatory Access Control* melalui **AppArmor** aktif bawaan; *application permissions prompting* yang ditingkatkan; integrasi `authd` untuk identitas awan; transisi penuh ke **Wayland** menutup celah isolasi X.org [15], [23].                       |
| **3. *Full-Disk Encryption* & *Hardware Root of Trust***  | **TPM 2.0** dan *UEFI Secure Boot* bersifat wajib; **BitLocker** mengikat kunci XTS-AES ke TPM 2.0 dengan pengamanan tambahan saat peralihan ke akun lokal [11].                                                                               | *Apple Silicon Secure Enclave* menjadi *hardware root of trust*; **FileVault** mengenkripsi volume penuh dengan pengikatan kunci ke *Secure Enclave* [21], [22].                                                                                                                        | Ketersediaan penuh **TPM-backed Full-Disk Encryption** langsung dari penginstal standar; kesiapan kriptografi pasca-kuantum bawaan pada OpenSSH (`mlkem768x25519-sha256`) [23].                                                                          |
| **4. *Application Sandboxing* & Integritas Aplikasi**     | *Smart App Control* dan *Microsoft Defender* terintegrasi *cloud*; *AppContainer* mengisolasi aplikasi UWP, namun dukungan luas binari Win32 *legacy* memperluas permukaan eksekusi.                                                           | **Gatekeeper** mewajibkan *Code Signing* dan **Notarization** Apple; **App Sandbox** wajib bagi App Store; **XProtect** memindai dan meremediasi *malware* di latar belakang [12], [21].                                                                                                | **Snap confinement** memanfaatkan AppArmor, *seccomp-bpf*, dan *cgroups* untuk isolasi aplikasi; verifikasi paket APT via tanda tangan GPG; paket `.deb` tradisional berjalan tanpa *sandbox* penuh [17].                                                |
| **5. Manajemen *Patch* & Profil Kerentanan**              | Siklus *Patch Tuesday* bulanan terpusat (MSRC), *enablement package* lintas `24H2/25H2/26H2`, serta integrasi *built-in Sysmon* untuk pemburuan ancaman [20].                                                                                  | Pembaruan terpadu melalui *Apple Software Update* ditambah *Background Security Improvements* untuk perbaikan cepat tanpa menunggu rilis minor [21].                                                                                                                                    | Dukungan LTS 5 tahun (hingga April 2031) via *Ubuntu Security Notices* (USN), *unattended-upgrades*, dan *Canonical Livepatch* untuk *kernel* [23], [24].                                                                                                |

Tabel 2 menyoroti perbedaan filosofi pertahanan ketiga vendor. Windows 11 Pro 26H2 memanfaatkan virtualisasi *hypervisor* (VBS/HVCI) dan elevasi *just-in-time* melalui *Administrator Protection* untuk melindungi ekosistem perangkat keras x64/ARM64 yang heterogen serta mempertahankan kompatibilitas aplikasi Win32. Sebaliknya, macOS 27 mengandalkan kontrol vertikal penuh atas perangkat keras *Apple Silicon*, di mana KIP dan SSV menutup jalur modifikasi sistem bahkan dari akun `root` dan menghilangkan warisan binari Intel. Di sisi lain, Ubuntu 26.04 LTS memprioritaskan pencegahan cacat memori pada lapis bahasa pemrograman (`sudo-rs` dan `uutils`) dan menghilangkan protokol tampilan X.org melalui adopsi penuh Wayland, sambil tetap menyediakan fleksibilitas konfigurasi *open-source* sebagaimana dicatat oleh Amalia dan Siregar [4].

### 3.2 Profil Kerentanan CVE dan Distribusi Tingkat Keparahan (CVSS)

Ringkasan kuantitatif volume CVE dan distribusi tingkat keparahan CVSS selama periode 1 Desember 2025 hingga 6 Desember 2026 disajikan pada Tabel 3 dan divisualisasikan pada Gambar 2.

**Tabel 3.** Ringkasan Statistik Kerentanan dan Distribusi Tingkat Keparahan CVSS

| Kohort Sistem Operasi                             | Total CVE Inti | Dinilai CVSS | *Unscored* (NVD) | *Low* (0,1–3,9) | *Medium* (4,0–6,9) | *High* (7,0–8,9) | *Critical* (9,0–10,0) | Mean CVSS | Median CVSS |
| :------------------------------------------------ | :------------: | :----------: | :--------------: | :-------------: | :----------------: | :--------------: | :-------------------: | :-------: | :---------: |
| **Windows 11 Core** (`24H2/25H2/26H2`)            |   **3.424**    |    3.424     |        0         |    6 (0,18%)    |    773 (22,58%)    |  2.534 (74,01%)  |      111 (3,24%)      | **7,27**  |  **7,50**   |
| *Sub-kohort: Windows 11 26H2* (Okt–Nov 2026)      |     1.664      |    1.664     |        0         |    1 (0,06%)    |    407 (24,46%)    |  1.195 (71,81%)  |      61 (3,67%)       |   7,23    |    7,50     |
| **macOS Core** (`Tahoe 26` & `Golden Gate 27`)    |   **1.087**    |    1.087     |        0         |   42 (3,86%)    |    580 (53,36%)    |   379 (34,87%)   |      86 (7,91%)       | **6,58**  |  **6,50**   |
| *Sub-kohort: macOS 27 Golden Gate* (Sep–Nov 2026) |      551       |     551      |        0         |   20 (3,63%)    |    301 (54,63%)    |   206 (37,39%)   |      24 (4,36%)       |   6,49    |    6,50     |
| **Ubuntu 26.04 LTS Core** (Kernel + Userland)     |   **6.980**    |    4.370     |  2.610 (37,39%)  |   60 (1,37%*)   |  1.095 (25,06%*)   | 2.700 (61,78%*)  |     515 (11,78%*)     | **7,41**  |  **7,80**   |
| *Sub-kohort: Linux Kernel Saja*                   |     6.322      |    3.712     |  2.610 (41,28%)  |   12 (0,32%*)   |   842 (22,68%*)    | 2.384 (64,22%*)  |     474 (12,77%*)     |   7,53    |    7,80     |
| *Sub-kohort: Core Userland Saja*                  |      658       |     658      |        0         |   48 (7,29%)    |    253 (38,45%)    |   316 (48,02%)   |      41 (6,23%)       |   6,71    |    7,10     |

*\*Catatan: Pada kohort Ubuntu yang memiliki entri Unscored, persentase keparahan Low–Critical dihitung terhadap jumlah CVE yang telah dinilai CVSS oleh NVD.*

![Gambar 2. Perbandingan profil kerentanan dan tingkat keparahan CVSS](figures/fig2_cve_cvss_comparison.png)

Tabel 3 dan Gambar 2 mengungkapkan tiga pola utama:
1. **Dampak Kebijakan *Linux Kernel CNA* terhadap Volume CVE Ubuntu:** Ubuntu 26.04 LTS mencatat total CVE tertinggi (**6.980 CVE**), melampaui Windows 11 (**3.424 CVE**) dan macOS (**1.087 CVE**). Namun, **90,57%** (6.322 CVE) dari angka tersebut berasal dari *Linux Kernel*, sedangkan komponen *userland* intinya hanya mencatat **658 CVE**. Tingginya volume ini dipicu oleh kebijakan *Linux Kernel CNA* (`416baaa9-dc9f-4396-8d5f-8c081fb06d67`) yang menerbitkan nomor CVE untuk hampir setiap perbaikan *bug* keamanan di tingkat *commit*, yang sekaligus menyebabkan **2.610 CVE** *kernel* (41,28%) masih menunggu penilaian skor CVSS di NVD (*Awaiting Analysis*).
2. **Keparahan Tinggi pada Windows 11 dan Ubuntu *Kernel* versus Keparahan Moderat pada macOS:** Pada Windows 11 Core, **74,01%** kerentanan (2.534 CVE) berada pada tingkat *High*, menghasilkan rata-rata CVSS **7,27** dan median **7,50** (hampir identik pada sub-kohort 26H2 dengan rata-rata **7,23**). Entri ternilai Ubuntu Core mencatat rata-rata CVSS tertinggi (**7,41**; median **7,80**) akibat bobot skor *kernel* (**7,53**), meskipun komponen *userland* intinya jauh lebih moderat (rata-rata **6,71**; median **7,10**). Sebaliknya, macOS Core mencatat profil paling ringan dengan mayoritas kerentanan di kategori *Medium* (**53,36%** atau 580 CVE), rata-rata **6,58**, dan median **6,50** (menurun tipis pada sub-kohort **macOS 27 Golden Gate** menjadi rata-rata **6,49**).
3. **Eksposur Rilis Awal 2026:** Baik Windows 11 26H2 maupun macOS 27 tetap mencatat kerentanan *Critical* pada bulan-bulan awal rilisnya (masing-masing 61 dan 24 CVE), menunjukkan bahwa adopsi fitur keamanan baru belum sepenuhnya meniadakan celah berisiko kritis.

### 3.3 Analisis Kategori Kelemahan Dominan (CWE)

Distribusi lima kategori kelemahan CWE teratas pada tiap sistem operasi (dari CVE yang memiliki klasifikasi CWE valid di NVD) dirangkum pada Tabel 4 dan dibandingkan secara visual pada Gambar 3.

**Tabel 4.** Lima Kategori Kelemahan (CWE) Teratas per Sistem Operasi

| Peringkat | Windows 11 Pro Core (N = 3.423)                              | macOS Core 26 & 27 (N = 1.068)                          | Ubuntu 26.04 LTS Core (N = 2.398)                                |
| :-------: | :----------------------------------------------------------- | :------------------------------------------------------ | :--------------------------------------------------------------- |
|   **1**   | **CWE-416**: *Use After Free* — **905** (26,44%)             | **CWE-787**: *Out-of-bounds Write* — **129** (12,08%)   | **CWE-416**: *Use After Free* — **398** (16,60%)                 |
|   **2**   | **CWE-122**: *Heap-based Buffer Overflow* — **856** (25,01%) | **CWE-125**: *Out-of-bounds Read* — **110** (10,30%)    | **CWE-125**: *Out-of-bounds Read* — **296** (12,34%)             |
|   **3**   | **CWE-125**: *Out-of-bounds Read* — **395** (11,54%)         | **CWE-416**: *Use After Free* — **99** (9,27%)          | **CWE-476**: *NULL Pointer Dereference* — **268** (11,18%)       |
|   **4**   | **CWE-362**: *Race Condition* — **262** (7,65%)              | **CWE-119**: *Memory Buffer Bounds* — **93** (8,71%)    | **CWE-787**: *Out-of-bounds Write* — **197** (8,22%)             |
|   **5**   | **CWE-190**: *Integer Overflow* — **124** (3,62%)            | **CWE-284**: *Improper Access Control* — **83** (7,77%) | **CWE-401**: *Memory Leak* (`Missing Release`) — **164** (6,84%) |

![Gambar 3. Distribusi kategori kelemahan dominan (CWE) per sistem operasi](figures/fig3_cwe_distribution.png)

Berdasarkan Tabel 4 dan Gambar 3, terdapat tiga kesimpulan teknis penting:
1. **Dominasi Kelemahan *Memory Safety* pada Windows 11 dan Ubuntu *Kernel*:** Pada Windows 11 Core, kelompok kelemahan *memory safety* menyumbang **77,04%** dari seluruh CVE terklasifikasi CWE (2.637 dari 3.423 CVE, dan **77,94%** pada sub-kohort 26H2), dipimpin oleh `CWE-416` (*Use After Free*, 26,44%) dan `CWE-122` (*Heap-based Buffer Overflow*, 25,01%). Pada Ubuntu 26.04 LTS Core, kategori *memory safety* mencapai **65,72%** secara total dan **71,77%** pada *Linux Kernel* (`CWE-416`, `CWE-476`, `CWE-125`, `CWE-787`, `CWE-401`), konsisten dengan temuan Ali dkk. [1] serta Bhurtel dan Rawat [3] mengenai ketergantungan *kernel* C/C++.
2. **Proporsi Tinggi Kelemahan Kontrol Akses pada macOS:** Pangsa *memory safety* pada macOS Core jauh lebih rendah (**45,97%**; dan **47,91%** pada macOS 27). Sebaliknya, keluarga **kontrol akses dan hak istimewa** mencapai **23,78%** (254 CVE) dan meningkat menjadi **27,50%** pada macOS 27 (*Golden Gate*), ditandai dengan munculnya `CWE-284` (*Improper Access Control*, 7,77%) serta `CWE-862` (*Missing Authorization*, 5,65% pada macOS 27). Hal ini mencerminkan kompleksitas interaksi *entitlements*, TCC, dan *sandboxing* aplikasi macOS sebagaimana disoroti Chauhan dkk. [13].
3. **Bukti Empiris Pergeseran CWE melalui Adopsi Rust pada Ubuntu 26.04 LTS:** Data *Ubuntu Security Notices* menunjukkan bahwa utilitas elevasi hak akses berbasis Rust `rust-sudo-rs` mencatat **0 CVE** sepanjang periode pengamatan (hanya 1 perbaikan non-CVE pada `USN-8708-1`), dibandingkan `sudo` berbasis C warisan yang mencatat 2 CVE berisiko tinggi (`CVE-2026-82474` dan `CVE-2026-96512`, keduanya CVSS 7,8). Meskipun paket `rust-coreutils` (`uutils`) mencatat 19 CVE pada `USN-9041-1` (11 November 2026), audit atas ke-19 CVE tersebut membuktikan **0% kasus korupsi memori**; seluruhnya bergeser ke kesalahan logika, kondisi balapan TOCTOU (`CWE-367`, 8 kasus), serta pelestarian izin (`CWE-281` dan `CWE-732`, 5 kasus). Fakta ini membuktikan bahwa bahasa *memory-safe* secara efektif memutus akar penyebab eksploitasi memori klasik dan memvalidasi strategi adopsi Rust pada Linux Kernel 7.0 [23].

### 3.4 Analisis Kerentanan Tereksploitasi Nyata (CISA KEV)

Irisan dataset inti ketiga OS dengan katalog **CISA KEV** versi `2026.12.04` dirangkum pada Tabel 5 dan divisualisasikan pada Gambar 4.

**Tabel 5.** Daftar Kerentanan Aktif Tereksploitasi pada Komponen Inti OS dalam Katalog CISA KEV

| Sistem Operasi            |        CVE Inti di KEV         | Rasio terhadap Total Inti | Daftar CVE KEV Terdeteksi (Skor & Tingkat CVSS)                                                                                                                                                                                                                                                                                                                                                                                                      |
| :------------------------ | :----------------------------: | :-----------------------: | :--------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Windows 11 Pro Core**   |      **13** *(2 di 26H2)*      |          0,380%           | `CVE-2025-62221` (7,8 *High*), `CVE-2026-20805` (5,5 *Medium*), `CVE-2026-21510` (8,8 *High*), `CVE-2026-21513` (8,8 *High*), `CVE-2026-21519` (7,8 *High*), `CVE-2026-21525` (6,2 *Medium*), `CVE-2026-21533` (7,8 *High*), `CVE-2026-32202` (4,3 *Medium*), `CVE-2026-33824` (9,8 *Critical*), `CVE-2026-68820` (7,0 *High*), `CVE-2026-81963` (7,8 *High*), `CVE-2026-96951` (8,8 *High*, 26H2), `CVE-2026-111497` (9,8 *Critical*, Brotli, 26H2) |
| **macOS Core**            |    **6** *(2 di macOS 27)*     |          0,552%           | `CVE-2025-14174` (8,8 *High*), `CVE-2025-43529` (8,8 *High*), `CVE-2026-20700` (7,8 *High*), `CVE-2026-65400` (9,8 *Critical*, macOS 27), `CVE-2026-86950` (8,8 *High*), `CVE-2026-111497` (9,8 *Critical*, Brotli, macOS 27)                                                                                                                                                                                                                        |
| **Ubuntu 26.04 LTS Core** | **5** *(4 Kernel, 1 Userland)* |          0,072%           | `CVE-2026-31431` (7,8 *High*, Kernel), `CVE-2026-46300` (7,8 *High*, Kernel), `CVE-2026-53266` (8,8 *High*, Kernel), `CVE-2026-53362` (7,8 *High*, Kernel), `CVE-2026-111497` (9,8 *Critical*, Brotli, Userland)                                                                                                                                                                                                                                     |

![Gambar 4. Analisis kerentanan aktif tereksploitasi pada katalog CISA KEV](figures/fig4_cisa_kev_comparison.png)

Tiga implikasi penting muncul dari Tabel 5 dan Gambar 4. Pertama, sejalan dengan studi Salehpour [8] dan Bonhomme dkk. [7], skor CVSS teoretis tidak selalu berkorelasi dengan eksploitasi aktual: pada **Windows 11**, **3 dari 13 entri CISA KEV (23,1%)** justru berstatus CVSS *Medium*, yakni `CVE-2026-20805` (5,5), `CVE-2026-21525` (6,2), dan `CVE-2026-32202` (4,3). Kebijakan remediasi yang hanya memprioritaskan CVSS ≥ 7,0 berisiko melewatkan celah aktif tersebut. Kedua, Windows 11 menanggung volume eksploitasi nyata terbesar (13 KEV inti OS, serta 43 KEV bila mencakup seluruh produk Microsoft pada periode studi), sedangkan macOS mencatat rasio proporsional tertinggi terhadap total CVE intinya (0,552%), terutama pada *WebKit*, autentikasi (`CVE-2026-65400`), dan korupsi memori [12]. Selain itu, `CVE-2026-111497` pada pustaka *Google Brotli* (CVSS 9,8) muncul serentak pada ketiga OS, menegaskan risiko ketergantungan rantai pasok pustaka bersama. Ketiga, pada Ubuntu 26.04 LTS, empat dari lima entri KEV menargetkan *Linux Kernel*, sementara komponen layanan dan autentikasi *userland* inti (`systemd`, `sudo-rs`, `openssh`, `apparmor`) mencatat nol entri KEV.

### 3.5 Diskusi *Trade-off* dan Rekomendasi Skenario Penggunaan

Setiap sistem operasi menawarkan keseimbangan berbeda antara keamanan bawaan, kompatibilitas, dan kontrol administratif. Tabel 6 merangkum rekomendasi pemilihan platform berdasarkan temuan empiris dan arsitektural penelitian ini.

**Tabel 6.** Matriks *Trade-off* dan Rekomendasi Skenario Penggunaan Sistem Operasi

| Profil Pengguna                                   | Rekomendasi Utama                                                                 | Alternatif / Konfigurasi Kunci                                                  | Pertimbangan *Trade-off*                                                                                                                                                                                                                                                                              |
| :------------------------------------------------ | :-------------------------------------------------------------------------------- | :------------------------------------------------------------------------------ | :---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Pengguna Umum & Pekerja Pengetahuan**           | **macOS 27 (*Golden Gate*)**                                                      | **Windows 11 Pro 26H2** (VBS/HVCI, BitLocker, *Administrator Protection* aktif) | macOS 27 mencatat CVE inti terendah (1.087; median CVSS 6,50) dan pertahanan otomatis *out-of-the-box* (KIP, SIP, Gatekeeper, XProtect), tetapi mengunci pengguna pada perangkat keras *Apple Silicon* berbiaya lebih tinggi [6], [12].                                                               |
| **Pengembang (*Developer*), Peneliti & *DevOps*** | **Ubuntu 26.04 LTS (*Resolute Raccoon*)**                                         | **macOS 27** (dengan isolasi *microVM* untuk agen/beban kerja terisolasi [14])  | Ubuntu unggul dalam transparansi *open-source*, *userland* bersih (658 CVE; 0 KEV non-pustaka bersama), kontrol AppArmor/Wayland, dan komponen Rust `sudo-rs`, namun membutuhkan *Canonical Livepatch* untuk meredam paparan *Linux Kernel* [4], [16], [23].                                          |
| **Lingkungan *Enterprise* & Korporasi**           | **Windows 11 Pro 26H2** *(workstation)* / **Ubuntu 26.04 LTS** *(server & cloud)* | **macOS 27** terkelola MDM untuk divisi kreatif atau eksekutif                  | Windows 11 Pro 26H2 unggul dalam tata kelola terpusat (*BitLocker TPM 2.0*, *built-in Sysmon*, *Administrator Protection*) [11], [20], namun memikul beban penambalan tertinggi (3.424 CVE; 13 KEV termasuk skor *Medium*) sehingga wajib menerapkan prioritas *patching* berbasis CISA KEV [8], [9]. |

Secara praktis, administrator *enterprise* pada Windows 11 Pro 26H2 perlu mengaktifkan VBS/HVCI dan *Administrator Protection* serta menyelaraskan prioritas tambalan dengan katalog CISA KEV, sementara pengelola Ubuntu 26.04 LTS disarankan mengaktifkan *TPM-backed FDE* dan *Canonical Livepatch* serta membatasi paket dari repositori *universe* pada node produksi.

---

## 4. Kesimpulan dan Saran

Penelitian ini telah membandingkan arsitektur keamanan dan profil kerentanan Windows 11 Pro 26H2, macOS 27 (*Golden Gate*), dan Ubuntu 26.04 LTS (*Resolute Raccoon*) pada periode 1 Desember 2025 hingga 6 Desember 2026. Secara arsitektural, ketiga OS konvergen pada penguatan *hardware root of trust* dan isolasi *kernel*, namun menempuh strategi berbeda: Windows 11 Pro 26H2 bertumpu pada virtualisasi *hypervisor* (VBS/HVCI) dan elevasi *just-in-time*; macOS 27 mengandalkan kontrol integritas penuh pada perangkat keras *Apple Silicon* (SIP, KIP, Gatekeeper, App Sandbox); sedangkan Ubuntu 26.04 LTS mengombinasikan Linux Kernel 7.0, adopsi bahasa aman-memori Rust (`sudo-rs`, `uutils`), transisi penuh Wayland, dan *TPM-backed FDE*. Secara empiris, macOS menunjukkan jumlah kerentanan inti terendah dan tingkat keparahan paling moderat, sementara kelemahan *memory safety* tetap mendominasi Windows 11 dan *Linux Kernel*. Analisis CISA KEV membuktikan bahwa celah berskor CVSS *Medium* tetap dieksploitasi nyata pada Windows 11, sedangkan migrasi ke Rust di *userland* Ubuntu efektif mengeliminasi kelemahan korupsi memori.

Keterbatasan penelitian ini meliputi penggunaan pendekatan *desk research* tanpa pengujian penetrasi atau *fuzzing* fisik, cakupan rilis spesifik Windows 11 26H2 (Oktober–November 2026) dan macOS 27 (September–November 2026) yang baru terbit pada akhir periode studi, serta antrean analisis NVD atas sejumlah CVE baru *Linux Kernel CNA*. Penelitian lanjutan disarankan untuk menguji efektivitas proteksi *runtime* (VBS/HVCI, KIP, dan AppArmor/eBPF) secara eksperimental di laboratorium virtual, mengintegrasikan skor *Exploit Prediction Scoring System* (EPSS), serta memantau penurunan proporsi kelemahan memori pada *Linux Kernel* seiring ekspansi *driver* Rust pasca-Kernel 7.0.

---

## Daftar Pustaka

[1] Z. Ali, N. Aslam, A. Marotta, W. Tiberti, dan D. Cassioli, "A systematic review of kernel-level security mechanisms, vulnerability detection and mitigation in modern operating systems," *Sensors*, vol. 26, no. 8, Art. no. 2452, Apr. 2026, doi: 10.3390/s26082452. [Online]. Tersedia: https://www.mdpi.com/1424-8220/26/8/2452

[2] A. Kapera dan M. Niemiec, "A methodology for quantitative security evaluation of operating systems: Scenario-based comparison of Qubes OS and Windows 11," *Electronics*, vol. 15, no. 10, Art. no. 2110, May 2026, doi: 10.3390/electronics15102110. [Online]. Tersedia: https://www.mdpi.com/2079-9292/15/10/2110

[3] M. Bhurtel dan D. B. Rawat, "Unveiling the landscape of operating system vulnerabilities," *Future Internet*, vol. 15, no. 7, Art. no. 248, Jul. 2023, doi: 10.3390/fi15070248. [Online]. Tersedia: https://www.mdpi.com/1999-5903/15/7/248

[4] M. Amalia dan H. Siregar, "SLR dengan metode PRISMA: Perbandingan sistem keamanan pada sistem operasi Windows dan Linux (Comparison of security systems in Windows and Linux operating systems)," *Jurnal Informatika dan Rekayasa Komputer (JAKAKOM)*, vol. 6, no. 1, pp. 1853–1862, Apr. 2026, doi: 10.33998/jakakom.2026.6.1.2407. [Online]. Tersedia: https://ejournal.unama.ac.id/index.php/jakakom/en/article/view/2407

[5] M. D. R. Desta, D. Monyca, A. A. F. Yansa, M. Y. P. Pratama, E. S. Guska, A. Wijaya, dan Destiarini, "Analisis perbandingan performa Windows 11, Ubuntu 24.04 LTS, dan macOS Sonoma menggunakan parameter benchmark," *JRIIN: Jurnal Riset Informatika dan Inovasi*, vol. 4, no. 5, pp. 1327–1336, Jul. 2026. [Online]. Tersedia: https://jurnalmahasiswa.com/index.php/jriin/article/download/4151/2909

[6] Zidan, R. Al Fajar, dan A. Lestari, "Analisis perbandingan sistem operasi Windows 11 dan Linux Ubuntu menggunakan metode studi literatur (Studi kasus: Kinerja sistem, keamanan dan biaya)," *Bitwise: Jurnal Teknologi Informasi dan Komputasi*, vol. 1, no. 2, pp. 74–82, May 2025. [Online]. Tersedia: https://jurnal-bitwise.org/index.php/bitwise/article/download/20/14/41

[7] C. Bonhomme dan A. Dulaunoy, "Exploited before it was fixed? Vulnerability timelines from open, machine-readable evidence," *arXiv preprint arXiv:2611.22479v1*, Nov. 2026. [Online]. Tersedia: https://arxiv.org/html/2611.22479v1

[8] A. Salehpour, "Cybersecurity information management for actively exploited vulnerabilities: Empirical evidence from the CISA Known Exploited Vulnerabilities Catalog," *Journal of Cybersecurity and Information Management (JCIM)*, vol. 18, no. 2, 2026, doi: 10.54216/JCIM.180202. [Online]. Tersedia: https://www.americaspg.com/article/4538/pdf/stream

[9] C.-H. Hsieh, C.-Y. Cheng, dan Y.-C. Wang, "A zero-touch vulnerability remediation framework based on OpenVAS, threat intelligence, and RAG-enhanced large language models," *Mathematics*, vol. 14, no. 6, Art. no. 1072, Mar. 2026, doi: 10.3390/math14061072. [Online]. Tersedia: https://www.mdpi.com/2227-7390/14/6/1072

[10] D. Simon, B. Hammi, J. Garcia-Alfaro, dan H. Debar, "Monitoring vulnerabilities in next-generation automotive operating systems," *IEEE Internet of Things Journal*, 2026, doi: 10.1109/JIOT.2026.3711962. [Online]. Tersedia: https://arxiv.org/html/2607.07226v1

[11] V. K. Sankalagere Ramesh, S. V. Mewundi, P. B. Honnavalli, S. T. Kenchaiah, dan V. M. K. Murthy, "The hardware isolation gap: A systematic survey of BitLocker forensics in the TPM 2.0 era," *Electronics*, vol. 15, no. 9, Art. no. 1959, May 2026, doi: 10.3390/electronics15091959. [Online]. Tersedia: https://www.mdpi.com/2079-9292/15/9/1959

[12] B. Montaruli, A. Oliveri, S. Dambra, dan D. Balzarotti, "The role of domain-specific features in malware detection: A macOS case study," *arXiv preprint arXiv:2606.03218v1*, Jun. 2026, doi: 10.1145/3779208.3785392. [Online]. Tersedia: https://arxiv.org/html/2606.03218v1

[13] J. Chauhan, K. Solomos, M. M. Ali, dan J. Polakis, "Exploring privacy leakage and data disclosure violations in the macOS application ecosystem," in *Proc. ACM CCS '26* (*arXiv preprint arXiv:2608.05474v1*), Aug. 2026. [Online]. Tersedia: https://arxiv.org/pdf/2608.05474

[14] D. Prasakis, "SideKernel: A usable microVM sandbox for AI coding agents on macOS," *arXiv preprint arXiv:2610.02456v1*, Oct. 2026. [Online]. Tersedia: https://arxiv.org/abs/2610.02456

[15] K. Jain, J. Sum, P. Kapoor, dan A. Eaman, "Machine learning-based security policy analysis," *arXiv preprint arXiv:2501.00085v2*, Jan. 2025. [Online]. Tersedia: https://arxiv.org/abs/2501.00085

[16] S. Kostopoulos, P. Tsakonas, dan E. K. Markakis, "eBPF-based cybersecurity mechanisms: A systematic literature review," *International Journal of Information Security*, vol. 25, Art. no. 150, 2026, doi: 10.1007/s10207-026-01326-x. [Online]. Tersedia: https://arxiv.org/abs/2608.27511

[17] R. Yasrab, "Mitigating Docker security issues," *arXiv preprint arXiv:1804.05039v3*, Apr. 2018. [Online]. Tersedia: https://arxiv.org/html/1804.05039v3

[18] National Institute of Standards and Technology (NIST), *National Vulnerability Database (NVD)*, NVD API v2.0. [Online]. Tersedia: https://nvd.nist.gov/vuln/search (diakses 6 Desember 2026).

[19] Cybersecurity and Infrastructure Security Agency (CISA), *Known Exploited Vulnerabilities (KEV) Catalog*, Versi 2026.12.04. [Online]. Tersedia: https://www.cisa.gov/known-exploited-vulnerabilities-catalog (diakses 6 Desember 2026).

[20] Microsoft Corporation, *Microsoft Security Update Guide (MSRC)*, CVRF API v3.0 & Dokumentasi Keamanan Windows 11. [Online]. Tersedia: https://msrc.microsoft.com/update-guide/ (diakses 6 Desember 2026).

[21] Apple Inc., *Apple Security Releases*. [Online]. Tersedia: https://support.apple.com/en-us/100100 (diakses 6 Desember 2026).

[22] Apple Inc., *Apple Platform Security: System Integrity Protection*. [Online]. Tersedia: https://support.apple.com/en-md/guide/security-pdf/secb7ea06b49/web (diakses 6 Desember 2026).

[23] Canonical Ltd., *Canonical Releases Ubuntu 26.04 LTS Resolute Raccoon*, Apr. 2026. [Online]. Tersedia: https://canonical.com/blog/canonical-releases-ubuntu-26-04-lts-resolute-raccoon (diakses 6 Desember 2026).

[24] Canonical Ltd., *Ubuntu Security Notices & Ubuntu CVE Database*. [Online]. Tersedia: https://ubuntu.com/security/notices dan https://ubuntu.com/security/cves/about (diakses 6 Desember 2026).
