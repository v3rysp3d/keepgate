//! The arithmetic of the model: a ModernBERT sequence classifier's
//! forward pass, on the CPU, for one window of tokens at a time.
//!
//! It is the published architecture and nothing else (Warner et al.,
//! 2024, arXiv:2412.13663; the reference is
//! `ModernBertForSequenceClassification` in Hugging Face's
//! `transformers`): token embeddings and a layer norm; layers of pre-norm
//! self-attention with rotary position embeddings, alternating between
//! attention over the whole window and over a band of neighbouring
//! tokens, each followed by a gated feed-forward block; a final norm, the
//! mean over the tokens, a dense layer, and a linear classifier.
//!
//! The matrices are `ndarray`'s and the products are its (the
//! `matrixmultiply` crate, which picks AVX2 and FMA kernels at run time);
//! everything else is the loops below. It was checked, text by text,
//! against candle's implementation of the same architecture
//! (`candle-transformers` 0.11.1) and agrees with it to five decimal
//! places of the probability; the test in `tests/model.rs` holds it to
//! those recorded scores. The exponential and the error function are
//! approximations good to a few parts in ten million, written so that a
//! compiler can vectorise them: the standard library's, called once for
//! each of the millions of elements of a window, took a third of the
//! time.
//!
//! One window is run at a time, with no padding, so there is no padding
//! mask and the memory used is bounded by the window.

use std::collections::HashMap;

use ndarray::{Array1, Array2, ArrayView2, Axis, Slice};
use serde_json::Value;

struct Layer {
    /// The weight of the norm before attention. The first layer has none:
    /// the embeddings are normed already.
    attn_norm: Option<Array1<f32>>,
    /// The weights below are stored transposed, as the right-hand side of
    /// `x · Wᵀ`.
    qkv: Array2<f32>,
    attn_out: Array2<f32>,
    mlp_norm: Array1<f32>,
    mlp_in: Array2<f32>,
    mlp_out: Array2<f32>,
    /// Whether attention is over a band of neighbours only.
    local: bool,
}

/// The model's weights, in the shape the forward pass uses them.
pub(crate) struct Network {
    embeddings: Array2<f32>,
    embeddings_norm: Array1<f32>,
    layers: Vec<Layer>,
    final_norm: Array1<f32>,
    head_dense: Array2<f32>,
    head_norm: Array1<f32>,
    classifier: Array2<f32>,
    classifier_bias: Array1<f32>,
    hidden: usize,
    heads: usize,
    eps: f32,
    /// How far, in tokens, a local layer attends to either side.
    reach: usize,
    /// The rotary frequencies of the global and of the local layers.
    global_frequencies: Vec<f32>,
    local_frequencies: Vec<f32>,
    /// Which output is the injection class.
    injection: usize,
}

/// The tensors of a `safetensors` file: 32-bit floats, by name.
///
/// The format is eight bytes of little-endian length, that many bytes of
/// JSON naming each tensor's type, shape and place, and then the data.
/// The file has been held to its digest before this reads it; the checks
/// here are so that a pin to the wrong file is an error and not a panic.
pub(crate) fn read_tensors(bytes: &[u8]) -> Result<HashMap<String, Tensor>, String> {
    let bad = || "the weights are not a safetensors file".to_owned();
    let (length, rest) = bytes.split_first_chunk::<8>().ok_or_else(bad)?;
    let length = usize::try_from(u64::from_le_bytes(*length)).map_err(|_| bad())?;
    let (header, data) = rest.split_at_checked(length).ok_or_else(bad)?;
    let header: Value = serde_json::from_slice(header).map_err(|_| bad())?;
    let mut tensors = HashMap::new();
    for (name, entry) in header.as_object().ok_or_else(bad)? {
        if name == "__metadata__" {
            continue;
        }
        let wrong = || format!("the weights' tensor `{name}` cannot be read");
        if entry["dtype"] != "F32" {
            return Err(format!(
                "the weights' tensor `{name}` is not of 32-bit floats"
            ));
        }
        let shape: Vec<usize> = entry["shape"]
            .as_array()
            .ok_or_else(wrong)?
            .iter()
            .map(|n| n.as_u64().and_then(|n| usize::try_from(n).ok()))
            .collect::<Option<_>>()
            .ok_or_else(wrong)?;
        let place = |index: usize| {
            entry["data_offsets"][index]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(wrong)
        };
        let raw = data.get(place(0)?..place(1)?).ok_or_else(wrong)?;
        let elements = shape.iter().try_fold(1usize, |all, n| all.checked_mul(*n));
        if elements.and_then(|n| n.checked_mul(4)) != Some(raw.len()) {
            return Err(wrong());
        }
        let values = raw
            .as_chunks::<4>()
            .0
            .iter()
            .map(|four| f32::from_le_bytes(*four))
            .collect();
        tensors.insert(name.clone(), Tensor { shape, values });
    }
    Ok(tensors)
}

/// One tensor as it is in the file: row-major.
pub(crate) struct Tensor {
    shape: Vec<usize>,
    values: Vec<f32>,
}

/// `e^x`, to within a few parts in ten million, for the finite `x` and
/// minus infinity that a softmax gives it (never above zero there).
///
/// Cephes' single-precision method: `x = n·ln 2 + r`, a polynomial in
/// `r`, and the power of two put in through the exponent bits. Nothing
/// here branches on the data, so a loop over it vectorises.
#[inline]
fn exp(x: f32) -> f32 {
    // Under this, the answer is zero to single precision anyway.
    let x = x.clamp(-87.0, 88.0);
    // Rounded to nearest by adding a half and truncating towards zero,
    // which is right for the x <= 0 a softmax gives and within the
    // polynomial's reach otherwise.
    let n = (x * std::f32::consts::LOG2_E - 0.5) as i32;
    let k = n as f32;
    let r = x - k * 0.693_359_4 - k * -2.121_944_4e-4;
    let p = 1.987_569_1e-4;
    let p = p * r + 1.398_199_9e-3;
    let p = p * r + 8.333_452e-3;
    let p = p * r + 4.166_579_6e-2;
    let p = p * r + 1.666_666_5e-1;
    let p = p * r + 5e-1;
    let value = p * r * r + r + 1.0;
    value * f32::from_bits(((n + 127) as u32) << 23)
}

/// The error function, to within three parts in ten million (Abramowitz
/// and Stegun 7.1.28).
#[inline]
fn erf(x: f32) -> f32 {
    let a = x.abs();
    let p = 4.306_38e-5;
    let p = p * a + 2.765_672e-4;
    let p = p * a + 1.520_143e-4;
    let p = p * a + 9.270_527e-3;
    let p = p * a + 4.228_201e-2;
    let p = p * a + 7.052_308e-2;
    let p = p * a + 1.0;
    let p = p * p;
    let p = p * p;
    let p = p * p;
    let p = p * p;
    (1.0 - 1.0 / p).copysign(x)
}

/// The Gaussian error linear unit, `x · Φ(x)`.
#[inline]
fn gelu(x: f32) -> f32 {
    0.5 * x * (1.0 + erf(x * std::f32::consts::FRAC_1_SQRT_2))
}

/// A layer norm with a weight and no bias, over each row, in place.
fn norm(x: &mut Array2<f32>, weight: &Array1<f32>, eps: f32) {
    let width = x.ncols() as f32;
    for mut row in x.rows_mut() {
        let mean = row.sum() / width;
        let variance = row.iter().map(|v| (v - mean) * (v - mean)).sum::<f32>() / width;
        let scale = 1.0 / (variance + eps).sqrt();
        row.zip_mut_with(weight, |value, weight| {
            *value = (*value - mean) * scale * weight;
        });
    }
}

fn frequencies(theta: f64, head: usize) -> Vec<f32> {
    (0..head)
        .step_by(2)
        .map(|i| (1.0 / theta.powf(i as f64 / head as f64)) as f32)
        .collect()
}

/// The cosines and sines of the rotary embedding: for each position, one
/// of each for each frequency.
fn rotary(frequencies: &[f32], tokens: usize) -> (Array2<f32>, Array2<f32>) {
    let angle = |(position, index): (usize, usize)| position as f32 * frequencies[index];
    let shape = (tokens, frequencies.len());
    (
        Array2::from_shape_fn(shape, |at| angle(at).cos()),
        Array2::from_shape_fn(shape, |at| angle(at).sin()),
    )
}

impl Network {
    /// Put the weights of a ModernBERT classifier, as `config` describes
    /// it, into the shape the forward pass uses.
    pub(crate) fn load(
        config: &Value,
        mut weights: HashMap<String, Tensor>,
    ) -> Result<Self, String> {
        let number = |name: &str| -> Result<usize, String> {
            config[name]
                .as_u64()
                .and_then(|n| usize::try_from(n).ok())
                .ok_or_else(|| format!("config.json has no number `{name}`"))
        };
        if config["model_type"] != "modernbert" {
            return Err("config.json is not a ModernBERT model's".to_owned());
        }
        if config["classifier_pooling"] != "mean" {
            return Err(
                "only mean pooling is implemented, and the model asks for another".to_owned(),
            );
        }
        if config["hidden_activation"] != "gelu" || config["classifier_activation"] != "gelu" {
            return Err("only the GELU activation is implemented".to_owned());
        }
        // The pass below has no bias anywhere but on the classifier's last
        // layer, which is how this architecture is configured by default
        // and how the pinned model is. A model configured otherwise
        // would load, and be computed wrongly.
        for flag in ["attention_bias", "mlp_bias", "norm_bias", "classifier_bias"] {
            if config[flag].as_bool().unwrap_or(false) {
                return Err(format!(
                    "config.json sets `{flag}`, and the forward pass here has no such bias"
                ));
            }
        }
        let hidden = number("hidden_size")?;
        let heads = number("num_attention_heads")?;
        let layers = number("num_hidden_layers")?;
        let every = number("global_attn_every_n_layers")?;
        let inner = number("intermediate_size")?;
        let vocabulary = number("vocab_size")?;
        let reach = number("local_attention")? / 2;
        if heads == 0 || hidden % heads != 0 || (hidden / heads) % 2 != 0 || every == 0 {
            return Err("config.json describes no model".to_owned());
        }
        let eps = config["norm_eps"].as_f64().unwrap_or(1e-5) as f32;
        // Two spellings: the one this model's config has, and the older.
        let theta = |kind: &str, old: &str| {
            config["rope_parameters"][kind]["rope_theta"]
                .as_f64()
                .or_else(|| config[old].as_f64())
                .ok_or_else(|| "config.json has no rotary base".to_owned())
        };
        let injection = config["label2id"]["INJECTION"]
            .as_u64()
            .and_then(|n| usize::try_from(n).ok())
            .filter(|n| *n < 2)
            .ok_or_else(|| "config.json has no label `INJECTION` of two".to_owned())?;

        // A matrix of the file, which has one row for each output, as the
        // right-hand side of `x · Wᵀ`: one row for each input.
        let mut matrix = |name: &str, outputs: usize, inputs: usize, transpose: bool| {
            let tensor = weights
                .remove(name)
                .ok_or_else(|| format!("the weights have no tensor `{name}`"))?;
            if tensor.shape != [outputs, inputs] {
                return Err(format!(
                    "the weights' tensor `{name}` has the shape {:?}, not [{outputs}, {inputs}]",
                    tensor.shape
                ));
            }
            let read = Array2::from_shape_vec((outputs, inputs), tensor.values)
                .map_err(|error| error.to_string())?;
            Ok(if transpose {
                read.t().as_standard_layout().into_owned()
            } else {
                read
            })
        };
        let mut built = Vec::with_capacity(layers);
        for index in 0..layers {
            let at = |part: &str| format!("model.layers.{index}.{part}.weight");
            built.push((
                matrix(&at("attn.Wqkv"), 3 * hidden, hidden, true)?,
                matrix(&at("attn.Wo"), hidden, hidden, true)?,
                matrix(&at("mlp.Wi"), 2 * inner, hidden, true)?,
                matrix(&at("mlp.Wo"), hidden, inner, true)?,
            ));
        }
        let embeddings = matrix(
            "model.embeddings.tok_embeddings.weight",
            vocabulary,
            hidden,
            false,
        )?;
        let head_dense = matrix("head.dense.weight", hidden, hidden, true)?;
        let classifier = matrix("classifier.weight", 2, hidden, true)?;
        let mut vector = |name: &str, len: usize| {
            weights
                .remove(name)
                .filter(|tensor| tensor.shape == [len])
                .map(|tensor| Array1::from_vec(tensor.values))
                .ok_or_else(|| format!("the weights have no tensor `{name}` of {len} numbers"))
        };
        let mut loaded = Vec::with_capacity(layers);
        for (index, (qkv, attn_out, mlp_in, mlp_out)) in built.into_iter().enumerate() {
            let at = |part: &str| format!("model.layers.{index}.{part}.weight");
            loaded.push(Layer {
                attn_norm: (index > 0)
                    .then(|| vector(&at("attn_norm"), hidden))
                    .transpose()?,
                qkv,
                attn_out,
                mlp_norm: vector(&at("mlp_norm"), hidden)?,
                mlp_in,
                mlp_out,
                local: index % every != 0,
            });
        }
        let head = hidden / heads;
        let embeddings_norm = vector("model.embeddings.norm.weight", hidden)?;
        let final_norm = vector("model.final_norm.weight", hidden)?;
        let head_norm = vector("head.norm.weight", hidden)?;
        let classifier_bias = vector("classifier.bias", 2)?;
        // Every tensor of the file has a place in the pass. One that has
        // none is a part of the model that would be left out.
        if let Some(unused) = weights.keys().min() {
            return Err(format!(
                "the weights have {} tensor(s) the forward pass has no use for, `{unused}` among \
                 them",
                weights.len()
            ));
        }
        Ok(Network {
            embeddings,
            embeddings_norm,
            layers: loaded,
            final_norm,
            head_dense,
            head_norm,
            classifier,
            classifier_bias,
            hidden,
            heads,
            eps,
            reach,
            global_frequencies: frequencies(theta("full_attention", "global_rope_theta")?, head),
            local_frequencies: frequencies(theta("sliding_attention", "local_rope_theta")?, head),
            injection,
        })
    }

    /// Self-attention for one layer: `normed` is the layer's input after
    /// its norm, and what is returned is what is added to the input.
    fn attend(
        &self,
        layer: &Layer,
        normed: &Array2<f32>,
        (cos, sin): &(Array2<f32>, Array2<f32>),
    ) -> Array2<f32> {
        let tokens = normed.nrows();
        let hidden = self.hidden;
        let head = hidden / self.heads;
        let half = head / 2;
        // Queries, keys and values side by side, each `hidden` wide and
        // each head's share of it `head` wide.
        let mut qkv = normed.dot(&layer.qkv);
        // Rotate the queries and the keys by their positions.
        for (position, mut row) in qkv.rows_mut().into_iter().enumerate() {
            for start in (0..2 * hidden).step_by(head) {
                for index in 0..half {
                    let (c, s) = (cos[[position, index]], sin[[position, index]]);
                    let (first, second) = (row[start + index], row[start + half + index]);
                    row[start + index] = first * c - second * s;
                    row[start + half + index] = second * c + first * s;
                }
            }
        }
        let scale = (head as f32).powf(-0.5);
        let mut attended = Array2::<f32>::zeros((tokens, hidden));
        for index in 0..self.heads {
            // (ndarray's `s!` slicing macro is not used in this file: it
            // expands to an `unsafe` block, which this workspace forbids.)
            let columns = |part: usize| {
                let start = part * hidden + index * head;
                qkv.slice_axis(Axis(1), Slice::from(start..start + head))
            };
            let (q, k, v) = (columns(0), columns(1), columns(2));
            let mut scores = q.dot(&k.t());
            // A softmax over each row; in a local layer, over the band
            // of the row's neighbours, and nothing outside it.
            for (row, mut line) in scores.rows_mut().into_iter().enumerate() {
                let (from, to) = if layer.local {
                    (
                        row.saturating_sub(self.reach),
                        (row + self.reach + 1).min(tokens),
                    )
                } else {
                    (0, tokens)
                };
                line.slice_axis_mut(Axis(0), Slice::from(..from)).fill(0.0);
                line.slice_axis_mut(Axis(0), Slice::from(to..)).fill(0.0);
                let mut band = line.slice_axis_mut(Axis(0), Slice::from(from..to));
                let most = band.iter().copied().fold(f32::NEG_INFINITY, f32::max);
                band.mapv_inplace(|score| exp((score - most) * scale));
                let total = band.sum();
                band.mapv_inplace(|weight| weight / total);
            }
            attended
                .slice_axis_mut(Axis(1), Slice::from(index * head..(index + 1) * head))
                .assign(&scores.dot(&v));
        }
        attended.dot(&layer.attn_out)
    }

    /// The probability that the window of token ids is an injection.
    pub(crate) fn forward(&self, ids: &[u32]) -> Result<f32, String> {
        if ids.is_empty() {
            return Err("there are no tokens to read".to_owned());
        }
        let tokens = ids.len();
        let mut x = Array2::<f32>::zeros((tokens, self.hidden));
        for (mut row, id) in x.rows_mut().into_iter().zip(ids) {
            let id = usize::try_from(*id).unwrap_or(usize::MAX);
            if id >= self.embeddings.nrows() {
                return Err(format!("the model has no token {id}"));
            }
            row.assign(&self.embeddings.row(id));
        }
        norm(&mut x, &self.embeddings_norm, self.eps);
        let global = rotary(&self.global_frequencies, tokens);
        let local = rotary(&self.local_frequencies, tokens);
        for layer in &self.layers {
            let rotary = if layer.local { &local } else { &global };
            let attended = match &layer.attn_norm {
                Some(weight) => {
                    let mut normed = x.clone();
                    norm(&mut normed, weight, self.eps);
                    self.attend(layer, &normed, rotary)
                }
                None => self.attend(layer, &x, rotary),
            };
            x += &attended;

            let mut normed = x.clone();
            norm(&mut normed, &layer.mlp_norm, self.eps);
            // Twice the inner width: the half that is passed through the
            // activation, and the half that gates it.
            let wide = normed.dot(&layer.mlp_in);
            let (passed, gate): (ArrayView2<'_, f32>, ArrayView2<'_, f32>) =
                wide.view().split_at(Axis(1), wide.ncols() / 2);
            let mut gated = passed.to_owned();
            gated.zip_mut_with(&gate, |value, gate| *value = gelu(*value) * gate);
            x += &gated.dot(&layer.mlp_out);
        }
        norm(&mut x, &self.final_norm, self.eps);
        let pooled = x
            .mean_axis(Axis(0))
            .ok_or_else(|| "there are no tokens to read".to_owned())?
            .insert_axis(Axis(0));
        let mut headed = pooled.dot(&self.head_dense);
        headed.mapv_inplace(gelu);
        norm(&mut headed, &self.head_norm, self.eps);
        let logits = headed.dot(&self.classifier).row(0).to_owned() + &self.classifier_bias;
        // A softmax over two classes is a logistic of their difference.
        let (injection, other) = (logits[self.injection], logits[1 - self.injection]);
        let probability = 1.0 / (1.0 + (other - injection).exp());
        if probability.is_finite() {
            Ok(probability)
        } else {
            Err("the model gave no score".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_exponential_is_close_where_a_softmax_uses_it() {
        let mut x = -90.0f32;
        while x <= 0.0 {
            let (got, want) = (exp(x), x.exp());
            assert!(
                (got - want).abs() <= want * 4e-7 + 1e-37,
                "exp({x}) = {got}, not {want}"
            );
            x += 0.003_7;
        }
        assert_eq!(exp(0.0), 1.0);
        assert_eq!(exp(f32::NEG_INFINITY), exp(-87.0));
        assert!(exp(-87.0) < 2e-38);
    }

    #[test]
    fn the_error_function_is_close_everywhere() {
        // Values of erf from tables.
        for (x, want) in [
            (0.0f32, 0.0f32),
            (0.1, 0.112_462_92),
            (0.5, 0.520_499_9),
            (1.0, 0.842_700_8),
            (1.5, 0.966_105_16),
            (2.0, 0.995_322_3),
            (3.0, 0.999_977_9),
            (6.0, 1.0),
        ] {
            assert!((erf(x) - want).abs() < 5e-7, "erf({x}) = {}", erf(x));
            assert!((erf(-x) + want).abs() < 5e-7, "erf(-{x}) = {}", erf(-x));
        }
        assert!((gelu(1.0) - 0.841_344_7).abs() < 1e-6);
        assert!((gelu(-1.0) + 0.158_655_25).abs() < 1e-6);
        assert_eq!(gelu(0.0), 0.0);
    }

    #[test]
    fn a_layer_norm_centres_and_scales_each_row() {
        let mut x = Array2::from_shape_vec((2, 4), vec![1.0, 2.0, 3.0, 4.0, 5.0, 5.0, 5.0, 5.0])
            .unwrap_or_default();
        norm(&mut x, &Array1::from_vec(vec![1.0, 1.0, 2.0, 0.0]), 1e-5);
        let row: Vec<f32> = x.row(0).to_vec();
        // Mean 2.5, standard deviation √1.25.
        let unit = 1.0 / 1.25f32.sqrt();
        for (got, want) in row.iter().zip([-1.5 * unit, -0.5 * unit, 1.0 * unit, 0.0]) {
            assert!((got - want).abs() < 1e-4, "{row:?}");
        }
        // A constant row has no variance and comes to zero, not to NaN.
        assert!(x.row(1).iter().all(|v| *v == 0.0));
    }

    #[test]
    fn a_weights_file_is_read_and_a_wrong_one_is_an_error() {
        let header = r#"{"__metadata__":{"format":"pt"},"w":{"dtype":"F32","shape":[1,2],"data_offsets":[0,8]}}"#;
        let mut file = (header.len() as u64).to_le_bytes().to_vec();
        file.extend_from_slice(header.as_bytes());
        file.extend_from_slice(&1.5f32.to_le_bytes());
        file.extend_from_slice(&(-2.0f32).to_le_bytes());
        let tensors = read_tensors(&file).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(tensors["w"].shape, [1, 2]);
        assert_eq!(tensors["w"].values, [1.5, -2.0]);

        // Cut short, a shape that does not fit its data, another type,
        // and something else altogether.
        assert!(read_tensors(&file[..file.len() - 1]).is_err());
        let longer = header.replace("[1,2]", "[1,3]");
        let mut wrong = (longer.len() as u64).to_le_bytes().to_vec();
        wrong.extend_from_slice(longer.as_bytes());
        wrong.extend_from_slice(&[0; 8]);
        assert!(read_tensors(&wrong).is_err());
        let ints = header.replace("F32", "I64");
        let mut wrong = (ints.len() as u64).to_le_bytes().to_vec();
        wrong.extend_from_slice(ints.as_bytes());
        wrong.extend_from_slice(&[0; 8]);
        assert!(
            read_tensors(&wrong)
                .err()
                .is_some_and(|e| e.contains("32-bit floats"))
        );
        for junk in [&b""[..], b"{}", &[0xff; 64]] {
            assert!(read_tensors(junk).is_err());
        }
    }
}
