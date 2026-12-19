"""
Kevbean-backup — Deep Autoencoder Trainer (Telemetry Anomaly Detection)
Input  : 'input'  float32 [1, 8] -> [cpu, ram, swap, disk_r, disk_w, net_rx, net_tx, temp] in [0, 1]
Output : 'output' float32 [1, 8] -> reconstructed vector in [0, 1]
"""
import argparse
import os
import numpy as np
import torch
import torch.nn as nn


class TelemetryAutoencoder(nn.Module):
    def __init__(self):
        super().__init__()
        self.net = nn.Sequential(
            nn.Linear(8, 12),
            nn.ReLU(),
            nn.Linear(12, 4),
            nn.ReLU(),
            nn.Linear(4, 12),
            nn.ReLU(),
            nn.Linear(12, 8),
            nn.Sigmoid(),
        )

    def forward(self, x):
        return self.net(x)


def generate_normal_telemetry(n_samples: int = 8000, seed: int = 42) -> np.ndarray:
    rng = np.random.default_rng(seed)
    regimes = []
    # 1. Idle / Light desktop
    n1 = n_samples // 3
    regimes.append(np.column_stack([
        rng.uniform(0.02, 0.18, n1),  # cpu
        rng.uniform(0.25, 0.55, n1),  # ram
        rng.uniform(0.00, 0.12, n1),  # swap
        rng.uniform(0.05, 0.35, n1),  # disk_r
        rng.uniform(0.05, 0.35, n1),  # disk_w
        rng.uniform(0.05, 0.38, n1),  # net_rx
        rng.uniform(0.04, 0.30, n1),  # net_tx
        rng.uniform(0.22, 0.42, n1),  # temp
    ]))
    # 2. Normal work / browsing / coding
    n2 = n_samples // 3
    regimes.append(np.column_stack([
        rng.uniform(0.15, 0.55, n2),
        rng.uniform(0.40, 0.72, n2),
        rng.uniform(0.02, 0.25, n2),
        rng.uniform(0.20, 0.55, n2),
        rng.uniform(0.18, 0.52, n2),
        rng.uniform(0.20, 0.60, n2),
        rng.uniform(0.15, 0.48, n2),
        rng.uniform(0.32, 0.58, n2),
    ]))
    # 3. Active build / backup
    n3 = n_samples - n1 - n2
    regimes.append(np.column_stack([
        rng.uniform(0.45, 0.78, n3),
        rng.uniform(0.50, 0.78, n3),
        rng.uniform(0.05, 0.35, n3),
        rng.uniform(0.45, 0.75, n3),
        rng.uniform(0.40, 0.72, n3),
        rng.uniform(0.15, 0.55, n3),
        rng.uniform(0.10, 0.45, n3),
        rng.uniform(0.45, 0.68, n3),
    ]))
    data = np.vstack(regimes).astype(np.float32)
    rng.shuffle(data)
    return np.clip(data, 0.0, 1.0)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default="../backup-agent/models/telemetry_autoencoder.onnx")
    parser.add_argument("--epochs", type=int, default=80)
    args = parser.parse_args()

    torch.manual_seed(42)
    x_train = torch.from_numpy(generate_normal_telemetry(9000))
    model = TelemetryAutoencoder()
    optimizer = torch.optim.Adam(model.parameters(), lr=1e-2)
    loss_fn = nn.MSELoss()

    batch_size = 128
    for epoch in range(1, args.epochs + 1):
        perm = torch.randperm(len(x_train))
        total_loss = 0.0
        for i in range(0, len(x_train), batch_size):
            batch = x_train[perm[i : i + batch_size]]
            optimizer.zero_grad()
            recon = model(batch)
            loss = loss_fn(recon, batch)
            loss.backward()
            optimizer.step()
            total_loss += loss.item() * len(batch)
        if epoch % 20 == 0 or epoch == args.epochs:
            print(f"[Autoencoder] Epoch {epoch:3d}/{args.epochs} | MSE={total_loss / len(x_train):.6f}")

    model.eval()
    os.makedirs(os.path.dirname(os.path.abspath(args.out)), exist_ok=True)
    dummy = torch.zeros(1, 8, dtype=torch.float32)
    torch.onnx.export(
        model,
        dummy,
        args.out,
        input_names=["input"],
        output_names=["output"],
        opset_version=13,
    )
    print(f"Exported ONNX Autoencoder -> {args.out}")


if __name__ == "__main__":
    main()
