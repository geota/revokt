// SPDX header.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Role {
    Issuer,
    EndEntity,
}

// SPKI SEQUENCE contents (without tag/length) that should invalidate any path containing them.
pub(crate) const DISTRUSTED_SPKIS: &[&[u8]] = &[
    include_bytes!("data/a.der"),
    include_bytes!("data/a.der"),
];

#[cfg(test)]
mod tests {
    const S: &str = "/* not a comment */";
    const C: char = '{';
}
