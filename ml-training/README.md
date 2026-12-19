# Kevbean-backup — Deep Learning Training Pipeline (PyTorch -> ONNX)

Folder ini berisi skrip training **PyTorch** untuk melatih ulang dua model Deep Learning yang digunakan oleh `kevbean-backup`:

1. **`train_autoencoder.py`** -> menghasilkan `telemetry_autoencoder.onnx`
   - Arsitektur: Deep Autoencoder `8 -> 12 -> 4 -> 12 -> 8` (ReLU + Sigmoid)
   - Tugas: Deteksi anomali telemetri sistem multi-variat (*reconstruction MSE*).
2. **`train_malware_mlp.py`** -> menghasilkan `malware_static.onnx`
   - Arsitektur: Deep MLP Classifier `16 -> 24 -> 12 -> 1` (ReLU + Sigmoid)
   - Tugas: Klasifikasi risiko file statis zero-day (entropi, distribusi byte, header PE/ELF, double-extension, indikator skrip berbahaya).

## Cara Melatih Ulang Model (Opsional)

> **Catatan:** `kevbean-backup.exe` sudah membawa model `.onnx` bawaan yang tertanam di dalam binary (*embedded*), sehingga **tidak membutuhkan Python** saat dijalankan. Skrip ini hanya digunakan jika Anda ingin melatih ulang model dengan dataset sendiri (mis. log lokal atau dataset EMBER/benign-malware).

```bash
cd ml-training
pip install -r requirements.txt

# 1. Latih & ekspor Autoencoder Telemetri
python train_autoencoder.py --out ../backup-agent/models/telemetry_autoencoder.onnx

# 2. Latih & ekspor Static Malware MLP
python train_malware_mlp.py --out ../backup-agent/models/malware_static.onnx
```

Setelah file `.onnx` baru dihasilkan, salin ke folder `models/` di sebelah `config.toml` (mis. `C:\ProgramData\KevbeanBackupAgent\models\`) dan restart service (atau klik reload di UI). Agent otomatis memprioritaskan model eksternal di `models/` dibanding model bawaan.
