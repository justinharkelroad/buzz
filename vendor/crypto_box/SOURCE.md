# Source provenance

This directory preserves the published Rust sources and licenses of
[crypto_box 0.9.1](https://crates.io/crates/crypto_box/0.9.1).
The crates.io archive SHA-256 is `16182b4f39a82ec8a6851155cc4c0cda3065bb1db33651726a29e1951de0f009`.
The package records upstream commit
`91078b60b1cacf674885c1dc86bd00b97adaf828` and path `crypto_box`.

The only dependency change to the Cargo manifest is the curve25519-dalek
constraint from 4 to 5.1. The Rust sources are byte-identical to the published
package. Remove this override when upstream publishes a compatible release
with the maintained dependency.
