#![no_std]

extern crate alloc;

pub mod assembler;
pub mod error;
pub mod isa;
pub mod macro_dsl;
pub mod vm;

pub use assembler::{Assembler, Program};
pub use error::{AssembleError, VmError};
pub use isa::{
    AluOp, Ancillary, Cond, Instruction, Size, Src, Target, BPF_MAXINSNS, BPF_MEMWORDS, SKF_AD_OFF,
};
pub use vm::PacketMeta;

/// Classic BPF instruction (`struct sock_filter` in `<linux/filter.h>`).
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

impl SockFilter {
    #[inline]
    pub const fn stmt(code: u16, k: u32) -> Self {
        Self { code, jt: 0, jf: 0, k }
    }

    #[inline]
    pub const fn jump(code: u16, k: u32, jt: u8, jf: u8) -> Self {
        Self { code, jt, jf, k }
    }
}

#[cfg(feature = "libc")]
impl From<SockFilter> for libc::sock_filter {
    #[inline]
    fn from(f: SockFilter) -> Self {
        libc::sock_filter {
            code: f.code,
            jt: f.jt,
            jf: f.jf,
            k: f.k,
        }
    }
}
