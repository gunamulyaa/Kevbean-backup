//! Trains the two Kevbean-backup Deep Learning models (Telemetry Autoencoder & Malware Static MLP)
//! and exports them as standard ONNX Opset-13 `.onnx` files verified with `tract-onnx`.
//!
//! Run with:
//!   cargo run --release --example train_onnx_models

use std::fs;
use std::path::Path;
use tract_onnx::prelude::*;

// ============================================================================
// Deterministic PRNG (xorshift64*)
// ============================================================================
struct Rng(u64);
impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        self.0 = x;
        x.wrapping_mul(0x2545F4914F6CDD1D)
    }
    fn f32(&mut self) -> f32 {
        ((self.next_u64() >> 40) as f32) / ((1u32 << 24) as f32)
    }
    fn uniform(&mut self, lo: f32, hi: f32) -> f32 {
        lo + (hi - lo) * self.f32()
    }
    fn bernoulli(&mut self, p: f32) -> f32 {
        if self.f32() < p { 1.0 } else { 0.0 }
    }
}

// ============================================================================
// Pure-Rust Dense Neural Network Layer with Adam Optimizer
// ============================================================================
#[derive(Clone, Copy, PartialEq)]
enum Act {
    Relu,
    Sigmoid,
}

struct DenseLayer {
    in_dim: usize,
    out_dim: usize,
    act: Act,
    // weights stored as [in_dim, out_dim] for direct ONNX MatMul(x, W) + b
    w: Vec<f32>,
    b: Vec<f32>,
    // Adam states
    mw: Vec<f32>,
    vw: Vec<f32>,
    mb: Vec<f32>,
    vb: Vec<f32>,
    // accumulated grads
    gw: Vec<f32>,
    gb: Vec<f32>,
}

impl DenseLayer {
    fn new(in_dim: usize, out_dim: usize, act: Act, rng: &mut Rng) -> Self {
        let scale = (2.0 / (in_dim + out_dim) as f32).sqrt();
        let w = (0..in_dim * out_dim)
            .map(|_| rng.uniform(-scale, scale))
            .collect();
        let b = vec![0.0; out_dim];
        Self {
            in_dim,
            out_dim,
            act,
            w,
            b,
            mw: vec![0.0; in_dim * out_dim],
            vw: vec![0.0; in_dim * out_dim],
            mb: vec![0.0; out_dim],
            vb: vec![0.0; out_dim],
            gw: vec![0.0; in_dim * out_dim],
            gb: vec![0.0; out_dim],
        }
    }

    fn forward(&self, x: &[f32]) -> (Vec<f32>, Vec<f32>) {
        let mut z = vec![0.0; self.out_dim];
        for j in 0..self.out_dim {
            let mut sum = self.b[j];
            for i in 0..self.in_dim {
                sum += x[i] * self.w[i * self.out_dim + j];
            }
            z[j] = sum;
        }
        let a = z
            .iter()
            .map(|&v| match self.act {
                Act::Relu => v.max(0.0),
                Act::Sigmoid => 1.0 / (1.0 + (-v.clamp(-30.0, 30.0)).exp()),
            })
            .collect();
        (z, a)
    }

    fn zero_grad(&mut self) {
        self.gw.fill(0.0);
        self.gb.fill(0.0);
    }

    fn backward(&mut self, x: &[f32], z: &[f32], a: &[f32], d_a: &[f32]) -> Vec<f32> {
        let mut d_z = vec![0.0; self.out_dim];
        for j in 0..self.out_dim {
            let deriv = match self.act {
                Act::Relu => if z[j] > 0.0 { 1.0 } else { 0.0 },
                Act::Sigmoid => a[j] * (1.0 - a[j]),
            };
            d_z[j] = d_a[j] * deriv;
            self.gb[j] += d_z[j];
            for i in 0..self.in_dim {
                self.gw[i * self.out_dim + j] += x[i] * d_z[j];
            }
        }
        let mut d_x = vec![0.0; self.in_dim];
        for i in 0..self.in_dim {
            let mut sum = 0.0;
            for j in 0..self.out_dim {
                sum += d_z[j] * self.w[i * self.out_dim + j];
            }
            d_x[i] = sum;
        }
        d_x
    }

    fn adam_step(&mut self, lr: f32, batch_size: f32, t: f32) {
        let beta1 = 0.9_f32;
        let beta2 = 0.999_f32;
        let eps = 1e-8_f32;
        let b1_corr = 1.0 - beta1.powf(t);
        let b2_corr = 1.0 - beta2.powf(t);

        for k in 0..self.w.len() {
            let g = self.gw[k] / batch_size;
            self.mw[k] = beta1 * self.mw[k] + (1.0 - beta1) * g;
            self.vw[k] = beta2 * self.vw[k] + (1.0 - beta2) * g * g;
            let m_hat = self.mw[k] / b1_corr;
            let v_hat = self.vw[k] / b2_corr;
            self.w[k] -= lr * m_hat / (v_hat.sqrt() + eps);
        }
        for k in 0..self.b.len() {
            let g = self.gb[k] / batch_size;
            self.mb[k] = beta1 * self.mb[k] + (1.0 - beta1) * g;
            self.vb[k] = beta2 * self.vb[k] + (1.0 - beta2) * g * g;
            let m_hat = self.mb[k] / b1_corr;
            let v_hat = self.vb[k] / b2_corr;
            self.b[k] -= lr * m_hat / (v_hat.sqrt() + eps);
        }
    }
}

struct Mlp {
    layers: Vec<DenseLayer>,
}

impl Mlp {
    fn predict(&self, x: &[f32]) -> Vec<f32> {
        let mut cur = x.to_vec();
        for layer in &self.layers {
            let (_, a) = layer.forward(&cur);
            cur = a;
        }
        cur
    }

    fn train_batch_mse(&mut self, xs: &[Vec<f32>], ys: &[Vec<f32>], lr: f32, step: f32) -> f32 {
        for l in &mut self.layers {
            l.zero_grad();
        }
        let mut total_loss = 0.0;
        let n = xs.len();
        for (x, y) in xs.iter().zip(ys.iter()) {
            let mut inputs = Vec::with_capacity(self.layers.len());
            let mut zs = Vec::with_capacity(self.layers.len());
            let mut as_ = Vec::with_capacity(self.layers.len());
            let mut cur = x.clone();
            for l in &self.layers {
                inputs.push(cur.clone());
                let (z, a) = l.forward(&cur);
                zs.push(z);
                as_.push(a.clone());
                cur = a;
            }
            let out_dim = y.len() as f32;
            let mut d_a = vec![0.0; y.len()];
            for i in 0..y.len() {
                let diff = cur[i] - y[i];
                total_loss += diff * diff / out_dim;
                d_a[i] = 2.0 * diff / out_dim;
            }
            for li in (0..self.layers.len()).rev() {
                d_a = self.layers[li].backward(&inputs[li], &zs[li], &as_[li], &d_a);
            }
        }
        for l in &mut self.layers {
            l.adam_step(lr, n as f32, step);
        }
        total_loss / n as f32
    }

    fn train_batch_bce(&mut self, xs: &[Vec<f32>], ys: &[f32], lr: f32, step: f32) -> f32 {
        for l in &mut self.layers {
            l.zero_grad();
        }
        let mut total_loss = 0.0;
        let n = xs.len();
        for (x, &y) in xs.iter().zip(ys.iter()) {
            let mut inputs = Vec::with_capacity(self.layers.len());
            let mut zs = Vec::with_capacity(self.layers.len());
            let mut as_ = Vec::with_capacity(self.layers.len());
            let mut cur = x.clone();
            for l in &self.layers {
                inputs.push(cur.clone());
                let (z, a) = l.forward(&cur);
                zs.push(z);
                as_.push(a.clone());
                cur = a;
            }
            let p = cur[0].clamp(1e-6, 1.0 - 1e-6);
            total_loss += -(y * p.ln() + (1.0 - y) * (1.0 - p).ln());
            // dL/dp for BCE; Sigmoid layer multiplies by p*(1-p) => dL/dz = p - y
            let d_p = (p - y) / (p * (1.0 - p));
            let mut d_a = vec![d_p];
            for li in (0..self.layers.len()).rev() {
                d_a = self.layers[li].backward(&inputs[li], &zs[li], &as_[li], &d_a);
            }
        }
        for l in &mut self.layers {
            l.adam_step(lr, n as f32, step);
        }
        total_loss / n as f32
    }
}

// ============================================================================
// Spec-Compliant ONNX Opset-13 Protobuf Serializer (Zero External Dependencies)
// ============================================================================
fn pb_varint(buf: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut byte = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            byte |= 0x80;
        }
        buf.push(byte);
        if v == 0 {
            break;
        }
    }
}

fn pb_tag(buf: &mut Vec<u8>, field: u32, wire_type: u8) {
    pb_varint(buf, ((field as u64) << 3) | (wire_type as u64));
}

fn pb_bytes(buf: &mut Vec<u8>, field: u32, data: &[u8]) {
    pb_tag(buf, field, 2);
    pb_varint(buf, data.len() as u64);
    buf.extend_from_slice(data);
}

fn pb_str(buf: &mut Vec<u8>, field: u32, s: &str) {
    pb_bytes(buf, field, s.as_bytes());
}

fn pb_int64(buf: &mut Vec<u8>, field: u32, val: i64) {
    pb_tag(buf, field, 0);
    pb_varint(buf, val as u64);
}

fn onnx_value_info(name: &str, dims: &[i64]) -> Vec<u8> {
    // TensorShapeProto (dim repeated field 1 -> Dimension.dim_value field 1 int64)
    let mut shape = Vec::new();
    for &d in dims {
        let mut dim_msg = Vec::new();
        pb_int64(&mut dim_msg, 1, d);
        pb_bytes(&mut shape, 1, &dim_msg);
    }
    // TypeProto.Tensor (elem_type=1 FLOAT field 1, shape field 2)
    let mut tensor_type = Vec::new();
    pb_int64(&mut tensor_type, 1, 1); // FLOAT
    pb_bytes(&mut tensor_type, 2, &shape);

    // TypeProto (tensor_type field 1)
    let mut type_proto = Vec::new();
    pb_bytes(&mut type_proto, 1, &tensor_type);

    // ValueInfoProto (name field 1, type field 2)
    let mut vi = Vec::new();
    pb_str(&mut vi, 1, name);
    pb_bytes(&mut vi, 2, &type_proto);
    vi
}

fn onnx_tensor_f32(name: &str, dims: &[i64], vals: &[f32]) -> Vec<u8> {
    let mut t = Vec::new();
    // dims: repeated int64 = 1 (unpacked is valid proto3)
    for &d in dims {
        pb_int64(&mut t, 1, d);
    }
    // data_type: int32 = 2 (1 = FLOAT)
    pb_int64(&mut t, 2, 1);
    // name: string = 8
    pb_str(&mut t, 8, name);
    // raw_data: bytes = 9 (little-endian f32)
    let mut raw = Vec::with_capacity(vals.len() * 4);
    for &v in vals {
        raw.extend_from_slice(&v.to_le_bytes());
    }
    pb_bytes(&mut t, 9, &raw);
    t
}

fn onnx_node(op_type: &str, name: &str, inputs: &[&str], outputs: &[&str]) -> Vec<u8> {
    let mut n = Vec::new();
    for inp in inputs {
        pb_str(&mut n, 1, inp);
    }
    for out in outputs {
        pb_str(&mut n, 2, out);
    }
    pb_str(&mut n, 3, name);
    pb_str(&mut n, 4, op_type);
    n
}

fn export_mlp_to_onnx(mlp: &Mlp, graph_name: &str, in_dim: usize, out_dim: usize) -> Vec<u8> {
    let mut graph = Vec::new();
    let mut current_tensor = "input".to_string();

    for (idx, layer) in mlp.layers.iter().enumerate() {
        let w_name = format!("w_{idx}");
        let b_name = format!("b_{idx}");
        let mm_out = format!("mm_{idx}");
        let add_out = format!("add_{idx}");
        let is_last = idx + 1 == mlp.layers.len();
        let act_out = if is_last {
            "output".to_string()
        } else {
            format!("act_{idx}")
        };

        let n_mm = onnx_node("MatMul", &format!("MatMul_{idx}"), &[&current_tensor, &w_name], &[&mm_out]);
        let n_add = onnx_node("Add", &format!("Add_{idx}"), &[&mm_out, &b_name], &[&add_out]);
        let op = match layer.act {
            Act::Relu => "Relu",
            Act::Sigmoid => "Sigmoid",
        };
        let n_act = onnx_node(op, &format!("{op}_{idx}"), &[&add_out], &[&act_out]);

        pb_bytes(&mut graph, 1, &n_mm);
        pb_bytes(&mut graph, 1, &n_add);
        pb_bytes(&mut graph, 1, &n_act);

        let w_tensor = onnx_tensor_f32(&w_name, &[layer.in_dim as i64, layer.out_dim as i64], &layer.w);
        let b_tensor = onnx_tensor_f32(&b_name, &[layer.out_dim as i64], &layer.b);
        pb_bytes(&mut graph, 5, &w_tensor);
        pb_bytes(&mut graph, 5, &b_tensor);

        current_tensor = act_out;
    }

    // GraphProto.name = 2
    pb_str(&mut graph, 2, graph_name);
    // GraphProto.input = 11
    let vi_in = onnx_value_info("input", &[1, in_dim as i64]);
    pb_bytes(&mut graph, 11, &vi_in);
    // GraphProto.output = 12
    let vi_out = onnx_value_info("output", &[1, out_dim as i64]);
    pb_bytes(&mut graph, 12, &vi_out);

    // OperatorSetIdProto (domain="" field 1, version=13 field 2)
    let mut opset = Vec::new();
    pb_str(&mut opset, 1, "");
    pb_int64(&mut opset, 2, 13);

    // ModelProto
    let mut model = Vec::new();
    pb_int64(&mut model, 1, 7); // ir_version = 7
    pb_str(&mut model, 2, "kevbean-ml-trainer");
    pb_str(&mut model, 3, "2.0.0");
    pb_str(&mut model, 4, "kevbean.ai");
    pb_int64(&mut model, 5, 1); // model_version
    pb_bytes(&mut model, 7, &graph);
    pb_bytes(&mut model, 8, &opset);
    model
}

// ============================================================================
// Training Routines
// ============================================================================
fn train_telemetry_autoencoder(models_dir: &Path) -> anyhow::Result<()> {
    let mut rng = Rng::new(42);
    let mut data = Vec::with_capacity(4500);
    // Regime 1: Idle / light desktop
    for _ in 0..1500 {
        data.push(vec![
            rng.uniform(0.02, 0.18),
            rng.uniform(0.25, 0.55),
            rng.uniform(0.00, 0.12),
            rng.uniform(0.05, 0.35),
            rng.uniform(0.05, 0.35),
            rng.uniform(0.05, 0.38),
            rng.uniform(0.04, 0.30),
            rng.uniform(0.22, 0.42),
        ]);
    }
    // Regime 2: Normal work / browsing / coding
    for _ in 0..1500 {
        data.push(vec![
            rng.uniform(0.15, 0.55),
            rng.uniform(0.40, 0.72),
            rng.uniform(0.02, 0.25),
            rng.uniform(0.20, 0.55),
            rng.uniform(0.18, 0.52),
            rng.uniform(0.20, 0.60),
            rng.uniform(0.15, 0.48),
            rng.uniform(0.32, 0.58),
        ]);
    }
    // Regime 3: Active compile / backup
    for _ in 0..1500 {
        data.push(vec![
            rng.uniform(0.45, 0.78),
            rng.uniform(0.50, 0.78),
            rng.uniform(0.05, 0.35),
            rng.uniform(0.45, 0.75),
            rng.uniform(0.40, 0.72),
            rng.uniform(0.15, 0.55),
            rng.uniform(0.10, 0.45),
            rng.uniform(0.45, 0.68),
        ]);
    }

    let mut mlp = Mlp {
        layers: vec![
            DenseLayer::new(8, 12, Act::Relu, &mut rng),
            DenseLayer::new(12, 4, Act::Relu, &mut rng),
            DenseLayer::new(4, 12, Act::Relu, &mut rng),
            DenseLayer::new(12, 8, Act::Sigmoid, &mut rng),
        ],
    };

    let mut step = 0.0_f32;
    let batch_size = 64;
    for epoch in 1..=70 {
        // Fisher-Yates shuffle
        for i in (1..data.len()).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            data.swap(i, j);
        }
        let mut epoch_loss = 0.0;
        let mut batches = 0;
        for chunk in data.chunks(batch_size) {
            step += 1.0;
            epoch_loss += mlp.train_batch_mse(chunk, chunk, 0.012, step);
            batches += 1;
        }
        if epoch == 1 || epoch % 20 == 0 || epoch == 70 {
            println!("[Autoencoder] Epoch {epoch:2}/70 | MSE = {:.6}", epoch_loss / batches as f32);
        }
    }

    let out_path = models_dir.join("telemetry_autoencoder.onnx");
    let bytes = export_mlp_to_onnx(&mlp, "kevbean_telemetry_autoencoder", 8, 8);
    fs::write(&out_path, &bytes)?;

    // Verify with tract-onnx
    let model = tract_onnx::onnx()
        .model_for_path(&out_path)?
        .with_input_fact(0, f32::fact([1, 8]).into())?
        .into_optimized()?
        .into_runnable()?;

    let normal_sample = vec![0.25_f32, 0.55, 0.05, 0.25, 0.22, 0.30, 0.20, 0.40];
    let anomaly_sample = vec![0.98_f32, 0.96, 0.92, 0.95, 0.98, 0.02, 0.99, 0.95];

    let run_mse = |sample: &[f32]| -> anyhow::Result<f32> {
        let input = tract_ndarray::Array2::from_shape_vec((1, 8), sample.to_vec())?;
        let res = model.run(tvec!(input.into_tensor().into()))?;
        let out = res[0].to_array_view::<f32>()?;
        let mse: f32 = sample
            .iter()
            .zip(out.iter())
            .map(|(a, b)| (a - b) * (a - b))
            .sum::<f32>()
            / 8.0;
        Ok(mse)
    };

    let mse_norm = run_mse(&normal_sample)?;
    let mse_anom = run_mse(&anomaly_sample)?;
    println!(
        "Verified {} ({} bytes) | Normal MSE={:.5}, Anomaly MSE={:.5}",
        out_path.display(),
        bytes.len(),
        mse_norm,
        mse_anom
    );
    assert!(mse_anom > mse_norm * 3.0, "Autoencoder should separate anomaly from normal");
    Ok(())
}

fn train_malware_mlp(models_dir: &Path) -> anyhow::Result<()> {
    let mut rng = Rng::new(1337);
    let mut xs = Vec::with_capacity(6000);
    let mut ys = Vec::with_capacity(6000);

    // Benign 1: Normal text / source code / benign scripts (1000)
    for _ in 0..1000 {
        xs.push(vec![
            rng.uniform(0.35, 0.68),
            rng.uniform(0.35, 0.68),
            rng.uniform(0.35, 0.68),
            rng.uniform(0.00, 0.12),
            rng.uniform(0.85, 1.00),
            rng.uniform(0.00, 0.02),
            rng.uniform(0.00, 0.05),
            rng.uniform(0.00, 0.08),
            rng.uniform(0.15, 0.65),
            0.0,
            0.0,
            rng.bernoulli(0.15),
            0.0,
            0.0,
            rng.bernoulli(0.20),
            rng.uniform(0.00, 0.10),
        ]);
        ys.push(0.0);
    }
    // Benign 2: Legitimate compressed archives / media / Office docs (1000)
    for _ in 0..1000 {
        xs.push(vec![
            rng.uniform(0.88, 0.99),
            rng.uniform(0.82, 0.99),
            rng.uniform(0.85, 0.99),
            rng.uniform(0.00, 0.12),
            rng.uniform(0.28, 0.45),
            rng.uniform(0.00, 0.04),
            rng.uniform(0.45, 0.56),
            rng.uniform(0.45, 0.98),
            rng.uniform(0.40, 0.95),
            0.0,
            0.0,
            0.0,
            1.0, // known archive/media
            0.0,
            rng.bernoulli(0.40),
            0.0,
        ]);
        ys.push(0.0);
    }
    // Benign 3: Standard unpacked PE/ELF binaries (1000)
    for _ in 0..1000 {
        xs.push(vec![
            rng.uniform(0.55, 0.84),
            rng.uniform(0.45, 0.78),
            rng.uniform(0.40, 0.80),
            rng.uniform(0.02, 0.20),
            rng.uniform(0.25, 0.55),
            rng.uniform(0.05, 0.30),
            rng.uniform(0.15, 0.45),
            rng.uniform(0.01, 0.20),
            rng.uniform(0.45, 0.90),
            1.0,
            0.0,
            0.0,
            0.0,
            0.0,
            rng.bernoulli(0.15),
            rng.uniform(0.00, 0.15),
        ]);
        ys.push(0.0);
    }
    // Malicious 1: Packed/obfuscated PE executables (1000)
    for _ in 0..1000 {
        xs.push(vec![
            rng.uniform(0.90, 0.995),
            rng.uniform(0.75, 0.99),
            rng.uniform(0.90, 0.995),
            rng.uniform(0.02, 0.25),
            rng.uniform(0.25, 0.45),
            rng.uniform(0.00, 0.06),
            rng.uniform(0.42, 0.56),
            rng.uniform(0.40, 0.98),
            rng.uniform(0.35, 0.80),
            1.0,
            1.0,
            0.0,
            0.0,
            rng.bernoulli(0.35),
            rng.bernoulli(0.75),
            rng.uniform(0.25, 1.00),
        ]);
        ys.push(1.0);
    }
    // Malicious 2: Obfuscated script / dropper (1000)
    for _ in 0..1000 {
        xs.push(vec![
            rng.uniform(0.55, 0.85),
            rng.uniform(0.55, 0.85),
            rng.uniform(0.50, 0.85),
            rng.uniform(0.00, 0.15),
            rng.uniform(0.75, 1.00),
            rng.uniform(0.00, 0.02),
            rng.uniform(0.00, 0.10),
            rng.uniform(0.00, 0.15),
            rng.uniform(0.20, 0.65),
            0.0,
            0.0,
            1.0,
            0.0,
            rng.bernoulli(0.50),
            rng.bernoulli(0.75),
            rng.uniform(0.45, 1.00),
        ]);
        ys.push(1.0);
    }
    // Malicious 3: Unknown high-entropy encrypted ransomware blob / masqueraded file (1000)
    for _ in 0..1000 {
        xs.push(vec![
            rng.uniform(0.95, 0.999),
            rng.uniform(0.94, 0.999),
            rng.uniform(0.94, 0.999),
            rng.uniform(0.00, 0.04),
            rng.uniform(0.32, 0.42),
            rng.uniform(0.00, 0.02),
            rng.uniform(0.47, 0.54),
            rng.uniform(0.65, 0.99),
            rng.uniform(0.30, 0.85),
            0.0,
            0.0,
            0.0,
            0.0,
            rng.bernoulli(0.55),
            rng.bernoulli(0.60),
            rng.uniform(0.00, 0.30),
        ]);
        ys.push(1.0);
    }

    let mut mlp = Mlp {
        layers: vec![
            DenseLayer::new(16, 24, Act::Relu, &mut rng),
            DenseLayer::new(24, 12, Act::Relu, &mut rng),
            DenseLayer::new(12, 1, Act::Sigmoid, &mut rng),
        ],
    };

    let mut order: Vec<usize> = (0..xs.len()).collect();
    let mut step = 0.0_f32;
    let batch_size = 64;
    for epoch in 1..=55 {
        for i in (1..order.len()).rev() {
            let j = (rng.next_u64() as usize) % (i + 1);
            order.swap(i, j);
        }
        let mut epoch_loss = 0.0;
        let mut batches = 0;
        for chunk in order.chunks(batch_size) {
            let bx: Vec<Vec<f32>> = chunk.iter().map(|&idx| xs[idx].clone()).collect();
            let by: Vec<f32> = chunk.iter().map(|&idx| ys[idx]).collect();
            step += 1.0;
            epoch_loss += mlp.train_batch_bce(&bx, &by, 0.008, step);
            batches += 1;
        }
        if epoch == 1 || epoch % 15 == 0 || epoch == 55 {
            let correct = xs
                .iter()
                .zip(ys.iter())
                .filter(|(x, &y)| ((mlp.predict(x)[0] >= 0.5) as u8) == (y as u8))
                .count();
            let acc = (correct as f32 / xs.len() as f32) * 100.0;
            println!(
                "[MalwareMLP]  Epoch {epoch:2}/55 | BCE = {:.5} | Acc = {acc:.2}%",
                epoch_loss / batches as f32
            );
        }
    }

    let out_path = models_dir.join("malware_static.onnx");
    let bytes = export_mlp_to_onnx(&mlp, "kevbean_malware_static_mlp", 16, 1);
    fs::write(&out_path, &bytes)?;

    // Verify with tract-onnx
    let model = tract_onnx::onnx()
        .model_for_path(&out_path)?
        .with_input_fact(0, f32::fact([1, 16]).into())?
        .into_optimized()?
        .into_runnable()?;

    let run_prob = |sample: &[f32]| -> anyhow::Result<f32> {
        let input = tract_ndarray::Array2::from_shape_vec((1, 16), sample.to_vec())?;
        let res = model.run(tvec!(input.into_tensor().into()))?;
        let out = res[0].to_array_view::<f32>()?;
        Ok(out[[0, 0]])
    };

    // Legitimate .zip archive (high entropy, known_archive_media = 1)
    let benign_zip = vec![0.97, 0.96, 0.97, 0.01, 0.36, 0.01, 0.50, 0.85, 0.70, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0];
    // Packed malware .pdf.exe in Temp with suspicious strings
    let packed_dropper = vec![0.96, 0.92, 0.97, 0.05, 0.34, 0.01, 0.50, 0.80, 0.55, 1.0, 1.0, 0.0, 0.0, 1.0, 1.0, 0.8];

    let p_benign = run_prob(&benign_zip)?;
    let p_mal = run_prob(&packed_dropper)?;
    println!(
        "Verified {} ({} bytes) | Benign ZIP prob={:.4}, Packed Dropper prob={:.4}",
        out_path.display(),
        bytes.len(),
        p_benign,
        p_mal
    );
    assert!(p_benign < 0.15, "Legit ZIP should score benign");
    assert!(p_mal > 0.85, "Packed dropper should score malicious");
    Ok(())
}

fn main() -> anyhow::Result<()> {
    let models_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("models");
    fs::create_dir_all(&models_dir)?;
    train_telemetry_autoencoder(&models_dir)?;
    train_malware_mlp(&models_dir)?;
    Ok(())
}
