/// Maximum number of cBPF instructions allowed by the Linux kernel (`BPF_MAXINSNS`).
pub const BPF_MAXINSNS: usize = 4096;
/// Number of scratch memory words `M[0..15]` (`BPF_MEMWORDS`).
pub const BPF_MEMWORDS: usize = 16;

/// Virtual base offset for Linux socket ancillary data (`SKF_AD_OFF = -0x1000`).
pub const SKF_AD_OFF: u32 = 0xffff_f000;

/// Width of a packet load operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Size {
    /// 32-bit word (`BPF_W = 0x00`).
    Word = 0x00,
    /// 16-bit half-word (`BPF_H = 0x08`).
    Half = 0x08,
    /// 8-bit byte (`BPF_B = 0x10`).
    Byte = 0x10,
}

/// Source operand for ALU and conditional jump instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Src {
    /// 32-bit immediate constant (`BPF_K`).
    K(u32),
    /// Index register `X` (`BPF_X`).
    X,
}

/// Arithmetic and bitwise operations on accumulator `A`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum AluOp {
    Add = 0x00,
    Sub = 0x10,
    Mul = 0x20,
    Div = 0x30,
    Or = 0x40,
    And = 0x50,
    Lsh = 0x60,
    Rsh = 0x70,
    Mod = 0x90,
    Xor = 0xa0,
}

/// Branch conditions for `BPF_JMP`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum Cond {
    /// `A == src` (`BPF_JEQ`).
    Eq = 0x10,
    /// `A > src` (`BPF_JGT`).
    Gt = 0x20,
    /// `A >= src` (`BPF_JGE`).
    Ge = 0x30,
    /// `(A & src) != 0` (`BPF_JSET`).
    Set = 0x40,
}

/// Jump target for conditional branch instructions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target<'a> {
    /// Named symbolic label.
    Label(&'a str),
    /// Fallthrough to the immediately following instruction (`offset = 0`).
    Next,
}

/// Linux kernel `sk_buff` ancillary metadata fields (`SKF_AD_*`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum Ancillary {
    Protocol = 0x00,
    PktType = 0x04,
    IfIndex = 0x08,
    NlAttr = 0x0c,
    NlAttrNest = 0x10,
    Mark = 0x14,
    Queue = 0x18,
    HatType = 0x1c,
    RxHash = 0x20,
    Cpu = 0x24,
    AluXorX = 0x28,
    VlanTag = 0x2c,
    VlanTagPresent = 0x30,
    PayOffset = 0x34,
    Random = 0x38,
    VlanTpid = 0x3c,
}

impl Ancillary {
    #[inline]
    pub const fn raw_offset(self) -> u32 {
        SKF_AD_OFF.wrapping_add(self as u32)
    }
}

/// Typed intermediate representation of a classic BPF instruction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Instruction<'a> {
    /// Symbolic label pseudo-instruction (emits no bytecode).
    Label(&'a str),

    /// `A = pkt[offset..offset+size]` (`BPF_LD | size | BPF_ABS`).
    LdAbs { size: Size, offset: u32 },
    /// `A = pkt[X + offset..X + offset + size]` (`BPF_LD | size | BPF_IND`).
    LdInd { size: Size, offset: u32 },
    /// Load `sk_buff` metadata into `A` (`BPF_LD | BPF_W | BPF_ABS`, `k = SKF_AD_OFF + reg`).
    LdAncillary(Ancillary),
    /// `A = k` (`BPF_LD | BPF_IMM`).
    LdImm(u32),
    /// `X = k` (`BPF_LDX | BPF_IMM`).
    LdxImm(u32),
    /// `A = skb->len` (`BPF_LD | BPF_W | BPF_LEN`).
    LdLen,
    /// `X = skb->len` (`BPF_LDX | BPF_W | BPF_LEN`).
    LdxLen,
    /// `X = 4 * (pkt[offset] & 0x0f)` (`BPF_LDX | BPF_B | BPF_MSH`).
    LdxMsh { offset: u32 },
    /// `A = M[idx]` (`BPF_LD | BPF_MEM`).
    LdMem(u8),
    /// `X = M[idx]` (`BPF_LDX | BPF_MEM`).
    LdxMem(u8),
    /// `M[idx] = A` (`BPF_ST`).
    St(u8),
    /// `M[idx] = X` (`BPF_STX`).
    Stx(u8),

    /// `A = A <op> src` (`BPF_ALU | op | src`).
    Alu { op: AluOp, src: Src },
    /// `A = -A` (`BPF_ALU | BPF_NEG`).
    Neg,

    /// `X = A` (`BPF_MISC | BPF_TAX`).
    Tax,
    /// `A = X` (`BPF_MISC | BPF_TXA`).
    Txa,

    /// Unconditional jump to label (`BPF_JMP | BPF_JA`).
    Ja(&'a str),
    /// Conditional branch (`BPF_JMP | cond | src`).
    Jmp {
        cond: Cond,
        src: Src,
        jt: Target<'a>,
        jf: Target<'a>,
    },

    /// Return immediate constant (`BPF_RET | BPF_K`).
    RetK(u32),
    /// Return accumulator value `A` (`BPF_RET | BPF_A`).
    RetA,
}
