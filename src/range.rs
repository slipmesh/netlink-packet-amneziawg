// SPDX-License-Identifier: MIT

/// A range of values the AmneziaWG 3.0 kernel module holds for an attribute,
/// both ends included. Most uses draw a value out of it, not every use: some
/// read one end, such as the low end of the rekey timeout and both ends of
/// the keepalive timeout. One value `v` is the range from `v` to `v`, which
/// [`From`] builds.
///
/// On the wire the two ends share one integer, the low end in the low half:
/// `u32` ends in a `u64` for the magic headers, `u16` ends in a `u32` for the
/// other range attributes.
///
/// The module does not check that `lo <= hi` and neither does this type, so
/// that a range read back from the module is the one it holds. A magic
/// header range with `lo > hi` contains no value, and no packet of its type
/// matches it.
///
/// For a `u16` attribute the zero range, which [`Default`] gives, is the
/// module's "not set": its own constant for a timing attribute and for the
/// attempt count, the padding a data packet gets without
/// `ContentPaddingAddition`, no persistent keepalive. Only the range from 0
/// to 0 is that: out of one from 0 to `n` the module can draw 0. For a magic
/// header it is the value 0.
#[derive(Default, Clone, Copy, Debug, PartialEq, Eq)]
pub struct AmneziaWireguardRange<T> {
    pub lo: T,
    pub hi: T,
}

impl<T: Copy> From<T> for AmneziaWireguardRange<T> {
    fn from(value: T) -> Self {
        Self {
            lo: value,
            hi: value,
        }
    }
}

impl AmneziaWireguardRange<u16> {
    pub(crate) fn to_wire(self) -> u32 {
        ((self.hi as u32) << 16) | (self.lo as u32)
    }

    pub(crate) fn from_wire(wire: u32) -> Self {
        Self {
            lo: wire as u16,
            hi: (wire >> 16) as u16,
        }
    }
}

impl AmneziaWireguardRange<u32> {
    pub(crate) fn to_wire(self) -> u64 {
        ((self.hi as u64) << 32) | (self.lo as u64)
    }

    pub(crate) fn from_wire(wire: u64) -> Self {
        Self {
            lo: wire as u32,
            hi: (wire >> 32) as u32,
        }
    }
}
