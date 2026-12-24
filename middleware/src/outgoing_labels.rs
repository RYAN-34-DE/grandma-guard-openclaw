//! For `tests/no_weaker.sh` only. It gives two builds of the guard the same labels, so that both judge the same bytes.
use super::{issued, squash};

/// Remember a label as if the guard had just handed it out.
pub(crate) fn remember(label: &str) {
    let plain = squash(label);
    let mut issued = issued().lock().expect("label lock");
    issued.known.insert(plain[plain.len() - 6..].to_string());
    issued.known.insert(plain.clone());
    issued.order.push_back(plain);
}
